#include "crypto.hpp"
#include "mailer.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <crow.h>
#include <crow/middlewares/cors.h>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <openssl/rand.h>
#include <optional>
#include <pqxx/pqxx>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

struct AuthClaims {
    std::string user_id;
    std::string tenant_id;
    std::string role;
};

static std::string get_env_or(const char* name, const std::string& fallback) {
    const char* val = std::getenv(name);
    return (val != nullptr && *val != '\0') ? std::string(val) : fallback;
}

static bool is_valid_role(const std::string& role) {
    return role == "admin" || role == "lawyer";
}

static std::string extract_email_domain(const std::string& email) {
    const auto at = email.find('@');
    if (at == std::string::npos || at + 1 >= email.size()) return "";
    std::string domain = email.substr(at + 1);
    std::transform(domain.begin(), domain.end(), domain.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return domain;
}

static std::string generate_random_hex(std::size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        throw std::runtime_error("Error generando entropia criptografica");
    }
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2);
    for (unsigned char b : buf) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

static std::optional<AuthClaims> require_auth(const crow::request& req, const std::string& jwt_secret) {
    const std::string auth = req.get_header_value("Authorization");
    static constexpr std::string_view kPrefix = "Bearer ";
    if (auth.size() <= kPrefix.size() || auth.compare(0, kPrefix.size(), kPrefix) != 0) {
        return std::nullopt;
    }

    try {
        const std::string token = auth.substr(kPrefix.size());
        const std::string payload_str = boveda::crypto::jwt_verify_hs256(token, jwt_secret);
        auto payload = crow::json::load(payload_str);
        if (!payload || !payload.has("sub") || !payload.has("tid") || !payload.has("exp")) {
            return std::nullopt;
        }

        const long long exp = payload["exp"].i();
        if (exp <= static_cast<long long>(std::time(nullptr))) {
            return std::nullopt;
        }

        AuthClaims claims;
        claims.user_id = payload["sub"].s();
        claims.tenant_id = payload["tid"].s();
        claims.role = payload.has("role") ? std::string(payload["role"].s()) : "lawyer";
        return claims;
    } catch (...) {
        return std::nullopt;
    }
}

static std::string build_audit_canonical(
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& action,
    const std::string& target_type,
    const std::string& target_id,
    const std::string& prev_hash
) {
    return tenant_id + "|" + actor_id + "|" + action + "|" + target_type + "|" + target_id + "|" + prev_hash;
}

static void append_audit_event(
    pqxx::work& tx,
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& action,
    const std::string& target_type,
    const std::string& target_id
) {
    tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);
    tx.exec_params("SELECT pg_advisory_xact_lock(hashtext($1))", tenant_id);

    auto prev_res = tx.exec_params(
        "SELECT entry_hash FROM audit_logs "
        "WHERE tenant_id = $1::uuid "
        "ORDER BY id DESC LIMIT 1",
        tenant_id
    );

    const std::string prev_hash = prev_res.empty()
        ? std::string(64, '0')
        : prev_res[0][0].as<std::string>();

    const std::string canonical =
        build_audit_canonical(tenant_id, actor_id, action, target_type, target_id, prev_hash);
    const std::string entry_hash = boveda::crypto::sha256_hex(canonical);

    tx.exec_params(
        "INSERT INTO audit_logs (tenant_id, actor_id, action, target_type, target_id, prev_hash, entry_hash) "
        "VALUES ($1::uuid, NULLIF($2, '')::uuid, $3, $4, $5, $6, $7)",
        tenant_id, actor_id, action, target_type, target_id, prev_hash, entry_hash
    );
}

static bool dispatch_single_deadline_alert(
    const std::string& conn_str,
    const boveda::mailer::SmtpConfig& smtp_cfg,
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& deadline_id,
    const std::string& dl_title,
    const std::string& due_at,
    const std::string& case_title,
    const std::string& raw_recipient
) {
    pqxx::connection conn(conn_str);
    pqxx::work tx(conn);
    tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

    // Bloquea la fila y garantiza idempotencia si dos hilos o el botón manual compiten
    auto locked = tx.exec_params(
        "SELECT 1 FROM deadlines "
        "WHERE id = $1::uuid AND status = 'pending' AND notified_at IS NULL "
        "FOR UPDATE SKIP LOCKED",
        deadline_id
    );
    if (locked.empty()) {
        tx.commit();
        return false;
    }

    const std::string recipient = raw_recipient.empty() ? "admin@boveda.local" : raw_recipient;
    const std::string subject = "[ALERTA PLAZO] " + dl_title + " - " + case_title;
    const std::string mail_body =
        "Recordatorio de vencimiento procesal:\r\n\r\n"
        "Expediente: " + case_title + "\r\n"
        "Plazo: " + dl_title + "\r\n"
        "Vence: " + due_at + "\r\n"
        "ID: " + deadline_id + "\r\n";

    boveda::mailer::send_mail(smtp_cfg, recipient, subject, mail_body);

    tx.exec_params("UPDATE deadlines SET notified_at = now() WHERE id = $1::uuid", deadline_id);
    append_audit_event(tx, tenant_id, actor_id, "deadline.alert_sent", "deadline", deadline_id);
    tx.commit();
    return true;
}

static long long run_alert_worker_cycle(
    const std::string& conn_str,
    const boveda::mailer::SmtpConfig& smtp_cfg,
    int window_hours
) {
    pqxx::connection conn(conn_str);
    pqxx::work tx(conn);
    auto rows = tx.exec_params(
        "SELECT deadline_id::text, tenant_id::text, title, due_at::text, case_title, recipient_email "
        "FROM fetch_due_deadlines_for_worker($1::int)",
        window_hours
    );
    
    tx.commit();

    long long sent = 0;
    for (const auto& r : rows) {
        const std::string deadline_id = r[0].as<std::string>();
        const std::string tenant_id = r[1].as<std::string>();
        const std::string dl_title = r[2].as<std::string>();
        const std::string due_at = r[3].as<std::string>();
        const std::string case_title = r[4].as<std::string>();
        const std::string recipient = r[5].as<std::string>();

        try {
            if (dispatch_single_deadline_alert(
                    conn_str, smtp_cfg, tenant_id, "", deadline_id, dl_title, due_at, case_title, recipient)) {
                ++sent;
            }
        } catch (const std::exception& ex) {
            std::cerr << "[WORKER][ERROR] Fallo enviando alerta para plazo " << deadline_id
                      << ": " << ex.what() << "\n";
        }
    }
    return sent;
}

int main() {
    const std::string conn_str = get_env_or(
        "DATABASE_URL",
        "host=127.0.0.1 port=5432 dbname=boveda_db user=boveda_app password=boveda_app_dev_password"
    );

    const char* env_master_key = std::getenv("BOVEDA_MASTER_KEY");
    std::string master_key_hex;
    if (env_master_key != nullptr && *env_master_key != '\0') {
        master_key_hex = env_master_key;
    } else {
        std::cerr << "[WARN] BOVEDA_MASTER_KEY no definida: usando clave fija SOLO PARA DESARROLLO.\n";
        master_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    }
    const auto master_key = boveda::crypto::parse_key_hex(master_key_hex);

    const char* env_jwt_secret = std::getenv("BOVEDA_JWT_SECRET");
    std::string jwt_secret;
    if (env_jwt_secret != nullptr && *env_jwt_secret != '\0') {
        jwt_secret = env_jwt_secret;
    } else {
        std::cerr << "[WARN] BOVEDA_JWT_SECRET no definida: usando secreto fijo SOLO PARA DESARROLLO.\n";
        jwt_secret = "dev_jwt_secret_cambiar_en_produccion_por_32_bytes_aleatorios";
    }

    const fs::path vault_dir = get_env_or("VAULT_DIR", "./vault_storage");
    fs::create_directories(vault_dir);

    boveda::mailer::SmtpConfig smtp_cfg;
    smtp_cfg.host = get_env_or("SMTP_HOST", "127.0.0.1");
    smtp_cfg.port = std::stoi(get_env_or("SMTP_PORT", "1025"));
    smtp_cfg.from = get_env_or("SMTP_FROM", "alertas@boveda.local");

    const int worker_interval_sec = std::max(5, std::stoi(get_env_or("ALERT_WORKER_INTERVAL_SEC", "60")));
    const int worker_window_hours = std::max(1, std::stoi(get_env_or("ALERT_WINDOW_HOURS", "48")));

    std::atomic<bool> stop_worker{false};
    std::mutex worker_mtx;
    std::condition_variable worker_cv;

    std::thread alert_worker([&]() {
        std::cout << "[WORKER] Vigilante de plazos iniciado (cada " << worker_interval_sec
                  << "s, ventana " << worker_window_hours << "h)\n";
        while (!stop_worker.load()) {
            try {
                const long long sent = run_alert_worker_cycle(conn_str, smtp_cfg, worker_window_hours);
                if (sent > 0) {
                    std::cout << "[WORKER] Despachadas " << sent << " alerta(s) automaticas.\n";
                }
            } catch (const std::exception& ex) {
                std::cerr << "[WORKER][ERROR] Ciclo fallido: " << ex.what() << "\n";
            }

            std::unique_lock<std::mutex> lock(worker_mtx);
            worker_cv.wait_for(
                lock,
                std::chrono::seconds(worker_interval_sec),
                [&]() { return stop_worker.load(); }
            );
        }
        std::cout << "[WORKER] Vigilante de plazos detenido limpiamente.\n";
    });

    crow::App<crow::CORSHandler> app;
    auto& cors = app.get_middleware<crow::CORSHandler>();
    cors.global()
        .origin("*")
        .headers("Authorization", "Content-Type", "X-Filename")
        .methods(
            crow::HTTPMethod::GET,
            crow::HTTPMethod::POST,
            crow::HTTPMethod::PATCH,
            crow::HTTPMethod::OPTIONS
        );

    CROW_ROUTE(app, "/health")([conn_str]() {
        try {
            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);
            auto row = tx.exec1("SELECT 1");
            tx.commit();

            crow::json::wvalue res;
            res["status"] = "ok";
            res["db"] = row[0].as<int>();
            return crow::response(200, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["status"] = "error";
            err["detail"] = ex.what();
            return crow::response(500, err);
        }
    });

    CROW_ROUTE(app, "/auth/register").methods(crow::HTTPMethod::POST)([conn_str](const crow::request& req) {
        if (get_env_or("ALLOW_PUBLIC_REGISTER", "0") != "1") {
            return crow::response(403, R"({"error":"Registro publico deshabilitado. Solicita una invitacion a tu administrador."})");
        }

        auto body = crow::json::load(req.body);
        if (!body || !body.has("tenant_id") || !body.has("email") || !body.has("password")) {
            return crow::response(400, R"({"error":"Faltan tenant_id, email o password"})");
        }

        const std::string tenant_id = body["tenant_id"].s();
        const std::string email = body["email"].s();
        const std::string password = body["password"].s();
        const std::string role = body.has("role") ? std::string(body["role"].s()) : "lawyer";

        if (!is_valid_role(role)) {
            return crow::response(400, R"({"error":"Rol invalido: use 'admin' o 'lawyer'"})");
        }
        if (password.size() < 10) {
            return crow::response(400, R"({"error":"La password debe tener al menos 10 caracteres"})");
        }

        try {
            const std::string pw_hash = boveda::crypto::hash_password(password);

            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);
            tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

            auto inserted = tx.exec_params1(
                "INSERT INTO users (tenant_id, email, password_hash, role) "
                "VALUES ($1::uuid, lower($2), $3, $4) RETURNING id::text",
                tenant_id, email, pw_hash, role
            );

            const std::string user_id = inserted[0].as<std::string>();
            append_audit_event(tx, tenant_id, user_id, "user.registered", "user", user_id);
            tx.commit();

            crow::json::wvalue res;
            res["id"] = user_id;
            res["tenant_id"] = tenant_id;
            res["email"] = email;
            res["role"] = role;
            return crow::response(201, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(400, err);
        }
    });

    CROW_ROUTE(app, "/auth/login").methods(crow::HTTPMethod::POST)([conn_str, jwt_secret](const crow::request& req) {
        auto body = crow::json::load(req.body);
        if (!body || !body.has("email") || !body.has("password")) {
            return crow::response(400, R"({"error":"Faltan email o password"})");
        }

        const std::string email = body["email"].s();
        const std::string password = body["password"].s();

        try {
            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);

            auto rows = tx.exec_params(
                "SELECT id::text, tenant_id::text, password_hash, role "
                "FROM auth_lookup_user($1)",
                email
            );
            tx.commit();

            if (rows.empty() || !boveda::crypto::verify_password(password, rows[0][2].as<std::string>())) {
                return crow::response(401, R"({"error":"Credenciales invalidas"})");
            }

            const std::string user_id = rows[0][0].as<std::string>();
            const std::string tenant_id = rows[0][1].as<std::string>();
            const std::string role = rows[0][3].as<std::string>();

            const long long now = static_cast<long long>(std::time(nullptr));
            crow::json::wvalue claims;
            claims["sub"] = user_id;
            claims["tid"] = tenant_id;
            claims["role"] = role;
            claims["iat"] = now;
            claims["exp"] = now + 3600;

            const std::string token = boveda::crypto::jwt_sign_hs256(claims.dump(), jwt_secret);

            crow::json::wvalue res;
            res["token"] = token;
            res["role"] = role;
            res["expires_in"] = 3600;
            return crow::response(200, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(500, err);
        }
    });

    CROW_ROUTE(app, "/auth/accept-invite").methods(crow::HTTPMethod::POST)([conn_str](const crow::request& req) {
        auto body = crow::json::load(req.body);
        if (!body || !body.has("token") || !body.has("password")) {
            return crow::response(400, R"({"error":"Faltan campos token o password"})");
        }

        const std::string raw_token = body["token"].s();
        const std::string password = body["password"].s();
        if (password.size() < 10) {
            return crow::response(400, R"({"error":"La password debe tener al menos 10 caracteres"})");
        }

        try {
            const std::string token_hash = boveda::crypto::sha256_hex(raw_token);

            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);

            auto inv = tx.exec_params(
                "SELECT id::text, tenant_id::text, email, role "
                "FROM resolve_invitation_by_hash($1)",
                token_hash
            );
            if (inv.empty()) {
                return crow::response(400, R"({"error":"Invitacion invalida, expirada o ya utilizada"})");
            }

            const std::string inv_id = inv[0][0].as<std::string>();
            const std::string tenant_id = inv[0][1].as<std::string>();
            const std::string email = inv[0][2].as<std::string>();
            const std::string role = inv[0][3].as<std::string>();

            tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

            const std::string pw_hash = boveda::crypto::hash_password(password);

            auto inserted = tx.exec_params1(
                "INSERT INTO users (tenant_id, email, password_hash, role) "
                "VALUES ($1::uuid, lower($2), $3, $4) RETURNING id::text",
                tenant_id, email, pw_hash, role
            );

            const std::string user_id = inserted[0].as<std::string>();
            tx.exec_params("UPDATE invitations SET accepted_at = NOW() WHERE id = $1::uuid", inv_id);
            append_audit_event(tx, tenant_id, user_id, "user.activated", "user", user_id);
            tx.commit();

            crow::json::wvalue res;
            res["user_id"] = user_id;
            res["email"] = email;
            res["role"] = role;
            return crow::response(201, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(400, err);
        }
    });

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, smtp_cfg](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            if (claims->role != "admin") {
                return crow::response(403, R"({"error":"Permisos insuficientes: solo administradores pueden invitar usuarios"})");
            }

            auto body = crow::json::load(req.body);
            if (!body || !body.has("email")) {
                return crow::response(400, R"({"error":"Falta el campo email"})");
            }

            std::string email = body["email"].s();
            std::transform(email.begin(), email.end(), email.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            const std::string role = body.has("role") ? std::string(body["role"].s()) : "lawyer";

            if (!is_valid_role(role)) {
                return crow::response(400, R"({"error":"Rol invalido: use 'admin' o 'lawyer'"})");
            }

            const std::string domain = extract_email_domain(email);
            if (domain.empty()) {
                return crow::response(400, R"({"error":"Formato de correo invalido"})");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto dom_check = tx.exec_params(
                    "SELECT 1 FROM tenants WHERE id = $1::uuid AND $2 = ANY(allowed_domains)",
                    claims->tenant_id, domain
                );
                if (dom_check.empty()) {
                    return crow::response(403, R"({"error":"El dominio del correo no esta autorizado para este estudio"})");
                }

                const std::string raw_token = generate_random_hex(32);
                const std::string token_hash = boveda::crypto::sha256_hex(raw_token);

                auto inserted = tx.exec_params1(
                    "INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at) "
                    "VALUES ($1::uuid, $2, $3, $4, $5::uuid, NOW() + INTERVAL '48 hours') "
                    "RETURNING id::text, expires_at::text",
                    claims->tenant_id, email, role, token_hash, claims->user_id
                );

                const std::string inv_id = inserted[0].as<std::string>();
                const std::string expires_at = inserted[1].as<std::string>();

                append_audit_event(tx, claims->tenant_id, claims->user_id, "user.invited", "invitation", inv_id);

                const std::string app_url = get_env_or("FRONTEND_URL", "http://localhost:5173");
                const std::string invite_link = app_url + "/?invite=" + raw_token;

                const std::string mail_body =
                    "Fuiste invitado a Boveda Legal con rol " + role + ".\r\n\r\n"
                    "Activa tu cuenta en las proximas 48 horas desde este enlace:\r\n" +
                    invite_link + "\r\n";

                boveda::mailer::send_mail(
                    smtp_cfg,
                    email,
                    "[Boveda Legal] Invitacion de acceso institucional",
                    mail_body
                );

                tx.commit();

                crow::json::wvalue res;
                res["id"] = inv_id;
                res["email"] = email;
                res["role"] = role;
                res["expires_at"] = expires_at;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            if (claims->role != "admin") {
                return crow::response(403, R"({"error":"Permisos insuficientes: se requiere rol admin"})");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec(
                    "SELECT id::text, email, role, expires_at::text, COALESCE(accepted_at::text, ''), "
                    "       (accepted_at IS NULL AND expires_at <= NOW()) AS expired "
                    "FROM invitations "
                    "ORDER BY created_at DESC"
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["email"] = r[1].as<std::string>();
                    item["role"] = r[2].as<std::string>();
                    item["expires_at"] = r[3].as<std::string>();
                    item["accepted_at"] = r[4].as<std::string>();
                    item["expired"] = r[5].as<bool>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["invitations"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(500, err);
            }
        }
    );

    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::GET)([conn_str, jwt_secret](const crow::request& req) {
        const auto claims = require_auth(req, jwt_secret);
        if (!claims) {
            return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
        }

        try {
            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);
            tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

            auto rows = tx.exec(
                "SELECT id::text, title, COALESCE(reference_code, ''), created_at::text "
                "FROM cases "
                "ORDER BY created_at DESC"
            );
            tx.commit();

            std::vector<crow::json::wvalue> items;
            items.reserve(rows.size());
            for (const auto& r : rows) {
                crow::json::wvalue item;
                item["id"] = r[0].as<std::string>();
                item["title"] = r[1].as<std::string>();
                item["reference_code"] = r[2].as<std::string>();
                item["created_at"] = r[3].as<std::string>();
                items.push_back(std::move(item));
            }

            crow::json::wvalue res;
            res["tenant_id"] = claims->tenant_id;
            res["count"] = static_cast<long long>(items.size());
            res["cases"] = std::move(items);
            return crow::response(200, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(400, err);
        }
    });

    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::POST)([conn_str, jwt_secret](const crow::request& req) {
        const auto claims = require_auth(req, jwt_secret);
        if (!claims) {
            return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
        }
        const std::string& tenant_id = claims->tenant_id;
        const std::string& actor_id = claims->user_id;

        auto body = crow::json::load(req.body);
        if (!body || !body.has("title")) {
            return crow::response(400, R"({"error":"JSON invalido o falta campo title"})");
        }

        const std::string title = body["title"].s();
        const std::string ref_code = body.has("reference_code") ? std::string(body["reference_code"].s()) : "";

        try {
            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);
            tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

            auto inserted = tx.exec_params1(
                "INSERT INTO cases (tenant_id, title, reference_code) "
                "VALUES ($1::uuid, $2, NULLIF($3, '')) "
                "RETURNING id::text",
                tenant_id, title, ref_code
            );

            const std::string case_id = inserted[0].as<std::string>();
            append_audit_event(tx, tenant_id, actor_id, "case.created", "case", case_id);
            tx.commit();

            crow::json::wvalue res;
            res["id"] = case_id;
            res["tenant_id"] = tenant_id;
            res["title"] = title;
            return crow::response(201, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(400, err);
        }
    });

    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto case_check = tx.exec_params("SELECT 1 FROM cases WHERE id = $1::uuid", case_id);
                if (case_check.empty()) {
                    return crow::response(404, R"({"error":"Expediente no encontrado para este estudio"})");
                }

                auto rows = tx.exec_params(
                    "SELECT id::text, filename, mime_type, size_bytes, sha256_plaintext, created_at::text "
                    "FROM documents "
                    "WHERE case_id = $1::uuid "
                    "ORDER BY created_at DESC",
                    case_id
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["filename"] = r[1].as<std::string>();
                    item["mime_type"] = r[2].as<std::string>();
                    item["size_bytes"] = r[3].as<long long>();
                    item["sha256"] = r[4].as<std::string>();
                    item["created_at"] = r[5].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["count"] = static_cast<long long>(items.size());
                res["documents"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::POST)(
        [conn_str, master_key, vault_dir, jwt_secret](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            if (req.body.empty()) {
                return crow::response(400, R"({"error":"El cuerpo del documento esta vacio"})");
            }

            std::string filename = req.get_header_value("X-Filename");
            if (filename.empty()) filename = "documento.bin";

            std::string mime_type = req.get_header_value("Content-Type");
            if (mime_type.empty()) mime_type = "application/octet-stream";

            try {
                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = tenant_id + "|" + case_id;
                const auto sealed = boveda::crypto::envelope_encrypt(master_key, req.body, aad);

                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto case_check = tx.exec_params("SELECT 1 FROM cases WHERE id = $1::uuid", case_id);
                if (case_check.empty()) {
                    return crow::response(404, R"({"error":"Expediente no encontrado para este estudio"})");
                }

                auto inserted = tx.exec_params1(
                    "INSERT INTO documents ("
                    "  tenant_id, case_id, filename, mime_type, size_bytes, sha256_plaintext, "
                    "  wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag"
                    ") VALUES ("
                    "  $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11"
                    ") RETURNING id::text",
                    tenant_id, case_id, filename, mime_type,
                    static_cast<long long>(req.body.size()), sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex
                );

                const std::string doc_id = inserted[0].as<std::string>();

                const fs::path tenant_dir = vault_dir / tenant_id;
                fs::create_directories(tenant_dir);
                const fs::path blob_path = tenant_dir / (doc_id + ".enc");

                std::ofstream out(blob_path, std::ios::binary | std::ios::trunc);
                if (!out) {
                    throw std::runtime_error("No se pudo escribir el archivo cifrado en la boveda");
                }
                out.write(reinterpret_cast<const char*>(sealed.ciphertext.data()),
                          static_cast<std::streamsize>(sealed.ciphertext.size()));
                out.close();

                append_audit_event(tx, tenant_id, actor_id, "document.uploaded", "document", doc_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["case_id"] = case_id;
                res["filename"] = filename;
                res["size_bytes"] = static_cast<long long>(req.body.size());
                res["sha256"] = sha256_plain;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::GET)(
        [conn_str, master_key, vault_dir, jwt_secret](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT case_id::text, filename, mime_type, sha256_plaintext, "
                    "       wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag "
                    "FROM documents WHERE id = $1::uuid",
                    doc_id
                );

                if (rows.empty()) {
                    return crow::response(404, R"({"error":"Documento no encontrado"})");
                }

                const auto& r = rows[0];
                const std::string case_id = r[0].as<std::string>();
                const std::string filename = r[1].as<std::string>();
                const std::string mime_type = r[2].as<std::string>();
                const std::string expected_sha256 = r[3].as<std::string>();

                const fs::path blob_path = vault_dir / tenant_id / (doc_id + ".enc");
                std::ifstream in(blob_path, std::ios::binary | std::ios::ate);
                if (!in) {
                    return crow::response(500, R"({"error":"Blob cifrado ausente en disco"})");
                }
                const auto size = in.tellg();
                in.seekg(0, std::ios::beg);
                std::vector<unsigned char> ciphertext(static_cast<std::size_t>(size));
                if (size > 0) {
                    in.read(reinterpret_cast<char*>(ciphertext.data()), size);
                }

                const std::string aad = tenant_id + "|" + case_id;
                const auto plaintext = boveda::crypto::envelope_decrypt(
                    master_key,
                    ciphertext,
                    r[7].as<std::string>(),
                    r[8].as<std::string>(),
                    r[4].as<std::string>(),
                    r[5].as<std::string>(),
                    r[6].as<std::string>(),
                    aad
                );

                const std::string actual_sha256 = boveda::crypto::sha256_hex(
                    std::string_view(reinterpret_cast<const char*>(plaintext.data()), plaintext.size())
                );
                if (actual_sha256 != expected_sha256) {
                    return crow::response(500, R"({"error":"Fallo de integridad SHA-256 tras descifrado"})");
                }

                append_audit_event(tx, tenant_id, actor_id, "document.downloaded", "document", doc_id);
                tx.commit();

                crow::response res(200);
                res.set_header("Content-Type", mime_type);
                res.set_header("Content-Disposition", "attachment; filename=\"" + filename + "\"");
                res.set_header("X-Document-SHA256", actual_sha256);
                res.body.assign(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
                return res;
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/audit/verify").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            if (claims->role != "admin") {
                return crow::response(403, R"({"error":"Permisos insuficientes: se requiere rol admin"})");
            }
            const std::string& tenant_id = claims->tenant_id;

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT id, COALESCE(actor_id::text, ''), action, target_type, target_id, prev_hash, entry_hash "
                    "FROM audit_logs "
                    "WHERE tenant_id = $1::uuid "
                    "ORDER BY id ASC",
                    tenant_id
                );
                tx.commit();

                std::string expected_prev(64, '0');
                long long checked = 0;

                for (const auto& row : rows) {
                    const long long row_id = row[0].as<long long>();
                    const std::string actor_id = row[1].as<std::string>();
                    const std::string action = row[2].as<std::string>();
                    const std::string target_type = row[3].as<std::string>();
                    const std::string target_id = row[4].as<std::string>();
                    const std::string prev_hash = row[5].as<std::string>();
                    const std::string entry_hash = row[6].as<std::string>();

                    if (prev_hash != expected_prev) {
                        crow::json::wvalue res;
                        res["valid"] = false;
                        res["checked_entries"] = checked;
                        res["broken_at_id"] = row_id;
                        res["reason"] = "prev_hash no coincide con el entry_hash anterior";
                        res["expected_prev_hash"] = expected_prev;
                        res["actual_prev_hash"] = prev_hash;
                        return crow::response(409, res);
                    }

                    const std::string canonical =
                        build_audit_canonical(tenant_id, actor_id, action, target_type, target_id, prev_hash);
                    const std::string recomputed = boveda::crypto::sha256_hex(canonical);

                    if (recomputed != entry_hash) {
                        crow::json::wvalue res;
                        res["valid"] = false;
                        res["checked_entries"] = checked;
                        res["broken_at_id"] = row_id;
                        res["reason"] = "entry_hash adulterado: no coincide con el contenido o actor de la fila";
                        res["expected_entry_hash"] = recomputed;
                        res["actual_entry_hash"] = entry_hash;
                        return crow::response(409, res);
                    }

                    expected_prev = entry_hash;
                    ++checked;
                }

                crow::json::wvalue res;
                res["valid"] = true;
                res["tenant_id"] = tenant_id;
                res["checked_entries"] = checked;
                res["head_hash"] = checked > 0 ? expected_prev : std::string(64, '0');
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/deadlines").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }

            auto body = crow::json::load(req.body);
            if (!body || !body.has("title") || !body.has("due_at")) {
                return crow::response(400, R"({"error":"Faltan campos title o due_at ISO-8601"})");
            }

            const std::string title = body["title"].s();
            const std::string due_at = body["due_at"].s();

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto case_check = tx.exec_params("SELECT 1 FROM cases WHERE id = $1::uuid", case_id);
                if (case_check.empty()) {
                    return crow::response(404, R"({"error":"Expediente no encontrado para este estudio"})");
                }

                auto inserted = tx.exec_params1(
                    "INSERT INTO deadlines (tenant_id, case_id, created_by, title, due_at) "
                    "VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::timestamptz) "
                    "RETURNING id::text, due_at::text",
                    claims->tenant_id, case_id, claims->user_id, title, due_at
                );

                const std::string deadline_id = inserted[0].as<std::string>();
                append_audit_event(tx, claims->tenant_id, claims->user_id, "deadline.created", "deadline", deadline_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = deadline_id;
                res["case_id"] = case_id;
                res["title"] = title;
                res["due_at"] = inserted[1].as<std::string>();
                res["status"] = "pending";
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/deadlines").methods(crow::HTTPMethod::GET)([conn_str, jwt_secret](const crow::request& req) {
        const auto claims = require_auth(req, jwt_secret);
        if (!claims) {
            return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
        }

        try {
            pqxx::connection conn(conn_str);
            pqxx::work tx(conn);
            tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

            auto rows = tx.exec(
                "SELECT d.id::text, d.case_id::text, c.title, d.title, d.due_at::text, d.status, "
                "       COALESCE(d.notified_at::text, '') "
                "FROM deadlines d "
                "JOIN cases c ON c.id = d.case_id "
                "ORDER BY d.due_at ASC"
            );
            tx.commit();

            std::vector<crow::json::wvalue> items;
            items.reserve(rows.size());
            for (const auto& r : rows) {
                crow::json::wvalue item;
                item["id"] = r[0].as<std::string>();
                item["case_id"] = r[1].as<std::string>();
                item["case_title"] = r[2].as<std::string>();
                item["title"] = r[3].as<std::string>();
                item["due_at"] = r[4].as<std::string>();
                item["status"] = r[5].as<std::string>();
                item["notified_at"] = r[6].as<std::string>();
                items.push_back(std::move(item));
            }

            crow::json::wvalue res;
            res["count"] = static_cast<long long>(items.size());
            res["deadlines"] = std::move(items);
            return crow::response(200, res);
        } catch (const std::exception& ex) {
            crow::json::wvalue err;
            err["error"] = ex.what();
            return crow::response(400, err);
        }
    });

    CROW_ROUTE(app, "/deadlines/<string>/complete").methods(crow::HTTPMethod::PATCH)(
        [conn_str, jwt_secret](const crow::request& req, const std::string& deadline_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto updated = tx.exec_params(
                    "UPDATE deadlines SET status = 'completed' "
                    "WHERE id = $1::uuid AND status = 'pending' "
                    "RETURNING id::text",
                    deadline_id
                );

                if (updated.empty()) {
                    return crow::response(404, R"({"error":"Plazo no encontrado o ya completado"})");
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "deadline.completed", "deadline", deadline_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = deadline_id;
                res["status"] = "completed";
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(400, err);
            }
        }
    );

    CROW_ROUTE(app, "/deadlines/dispatch-alerts").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, smtp_cfg](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return crow::response(401, R"({"error":"Token Bearer ausente, invalido o expirado"})");
            }
            if (claims->role != "admin") {
                return crow::response(403, R"({"error":"Permisos insuficientes: se requiere rol admin"})");
            }

            int hours = 48;
            if (!req.body.empty()) {
                auto body = crow::json::load(req.body);
                if (body && body.has("hours") && body["hours"].i() > 0) {
                    hours = static_cast<int>(body["hours"].i());
                }
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d.id::text, d.title, d.due_at::text, c.title, COALESCE(u.email, '') "
                    "FROM deadlines d "
                    "JOIN cases c ON c.id = d.case_id "
                    "LEFT JOIN users u ON u.id = d.created_by "
                    "WHERE d.status = 'pending' "
                    "  AND d.notified_at IS NULL "
                    "  AND d.due_at <= now() + make_interval(hours => $1) "
                    "ORDER BY d.due_at ASC",
                    hours
                );
                tx.commit();

                long long sent_count = 0;
                for (const auto& r : rows) {
                    if (dispatch_single_deadline_alert(
                            conn_str,
                            smtp_cfg,
                            claims->tenant_id,
                            claims->user_id,
                            r[0].as<std::string>(),
                            r[1].as<std::string>(),
                            r[2].as<std::string>(),
                            r[3].as<std::string>(),
                            r[4].as<std::string>())) {
                        ++sent_count;
                    }
                }

                crow::json::wvalue res;
                res["window_hours"] = hours;
                res["alerts_sent"] = sent_count;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                crow::json::wvalue err;
                err["error"] = ex.what();
                return crow::response(500, err);
            }
        }
    );

    std::cout << "Servidor escuchando en http://127.0.0.1:8080\n";
    app.port(8080).multithreaded().run();

    stop_worker.store(true);
    worker_cv.notify_all();
    if (alert_worker.joinable()) {
        alert_worker.join();
    }
    return 0;
}