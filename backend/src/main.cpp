#include "crypto.hpp"
#include "mailer.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <crow.h>
#include <crow/middlewares/cors.h>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <openssl/rand.h>
#include <optional>
#include <pqxx/pqxx>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

struct AuthClaims {
    std::string user_id;
    std::string tenant_id;
    std::string role;
};

struct WatermarkConfig {
    bool enabled = true;
    std::string python_bin = "python3";
    std::string script_path = "./scripts/watermark_pdf.py";
};

// =========================================================================
// HELPERS GENERALES, SEGURIDAD Y VALIDACION
// =========================================================================

static std::string get_env_or(const char* name, const std::string& fallback) {
    const char* val = std::getenv(name);
    return (val != nullptr && *val != '\0') ? std::string(val) : fallback;
}

static std::string trim_copy(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

static std::string to_lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

static bool is_valid_uuid(const std::string& s) {
    if (s.size() != 36) return false;
    for (std::size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else {
            if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
        }
    }
    return true;
}

static std::optional<std::string> json_opt_string(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    if (body[key].t() != crow::json::type::String) return std::nullopt;
    return std::string(body[key].s());
}

static std::optional<long long> json_opt_int(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    if (body[key].t() != crow::json::type::Number) return std::nullopt;
    try {
        return body[key].i();
    } catch (...) {
        return std::nullopt;
    }
}

static crow::response json_error(int status, const std::string& message) {
    crow::json::wvalue err;
    err["error"] = message;
    crow::response res(status, err);
    res.set_header("Content-Type", "application/json; charset=utf-8");
    return res;
}

static crow::response handle_exception(
    int status,
    const char* context,
    const std::exception& ex,
    bool is_prod,
    const std::string& public_msg = "No se pudo completar la operacion"
) {
    std::cerr << "[ERROR] " << context << ": " << ex.what() << "\n";
    return json_error(status, is_prod ? public_msg : ex.what());
}

static std::string sanitize_filename_header(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '"' || c == '\\' || c == '/' || c == '\r' || c == '\n' || c < 0x20 || c == 0x7F) {
            out.push_back('_');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out.empty() ? "documento.bin" : out;
}

static std::string sanitize_stored_filename(const std::string& raw) {
    // Elimina rutas tipo ../../archivo.pdf o C:\ruta\archivo.pdf
    const std::size_t pos = raw.find_last_of("/\\");
    std::string base = (pos == std::string::npos) ? raw : raw.substr(pos + 1);
    base = trim_copy(base);

    std::string clean;
    clean.reserve(std::min<std::size_t>(base.size(), 200));
    for (unsigned char c : base) {
        if (clean.size() >= 200) break;
        if (c < 0x20 || c == 0x7F || c == '"' || c == '\\' || c == '/') {
            clean.push_back('_');
        } else {
            clean.push_back(static_cast<char>(c));
        }
    }
    if (clean.empty() || clean == "." || clean == "..") {
        return "documento.bin";
    }
    return clean;
}

static std::string extract_client_ip(const crow::request& req) {
    const std::string xff = req.get_header_value("X-Forwarded-For");
    if (!xff.empty()) {
        const auto comma = xff.find(',');
        const std::string first = trim_copy(comma == std::string::npos ? xff : xff.substr(0, comma));
        if (!first.empty()) return first;
    }
    return req.remote_ip_address.empty() ? "unknown" : req.remote_ip_address;
}

class SimpleRateLimiter {
public:
    SimpleRateLimiter(std::size_t max_hits, std::chrono::seconds window)
        : max_hits_(max_hits), window_(window) {}

    bool allow(const std::string& key) {
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard<std::mutex> lock(mtx_);

        if (buckets_.size() > 4096) {
            for (auto it = buckets_.begin(); it != buckets_.end();) {
                prune(it->second, now);
                if (it->second.empty()) {
                    it = buckets_.erase(it);
                } else {
                    ++it;
                }
            }
        }

        auto& hits = buckets_[key];
        prune(hits, now);
        if (hits.size() >= max_hits_) {
            return false;
        }
        hits.push_back(now);
        return true;
    }

private:
    void prune(std::vector<std::chrono::steady_clock::time_point>& hits,
               std::chrono::steady_clock::time_point now) const {
        const auto cutoff = now - window_;
        hits.erase(
            std::remove_if(hits.begin(), hits.end(),
                           [cutoff](const auto& tp) { return tp < cutoff; }),
            hits.end()
        );
    }

    std::size_t max_hits_;
    std::chrono::seconds window_;
    std::mutex mtx_;
    std::unordered_map<std::string, std::vector<std::chrono::steady_clock::time_point>> buckets_;
};

static bool is_valid_role(const std::string& role) {
    return role == "admin" || role == "lawyer";
}

static bool can_write_case(const std::string& access_level) {
    return access_level == "owner" || access_level == "editor" || access_level == "emergency_owner";
}

static std::string resolve_case_access(
    pqxx::work& tx,
    const std::string& case_id,
    const std::string& user_id
) {
    auto res = tx.exec_params1(
        "SELECT resolve_case_access($1::uuid, $2::uuid)",
        case_id, user_id
    );
    return res[0].as<std::string>();
}

static std::string extract_email_domain(const std::string& email) {
    const auto at = email.find('@');
    if (at == std::string::npos || at == 0 || at + 1 >= email.size()) return "";
    if (email.find('@', at + 1) != std::string::npos) return "";
    return to_lower_copy(email.substr(at + 1));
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

static fs::path write_temp_blob(const fs::path& dest_dir, const std::string& prefix,
                                const unsigned char* data, std::size_t size) {
    fs::create_directories(dest_dir);
    const fs::path tmp_path = dest_dir / (prefix + ".tmp." + generate_random_hex(8));
    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("No se pudo crear archivo temporal en la boveda");
    }
    if (size > 0) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    }
    out.flush();
    if (!out) {
        out.close();
        std::error_code ec;
        fs::remove(tmp_path, ec);
        throw std::runtime_error("Fallo escribiendo archivo cifrado en la boveda");
    }
    return tmp_path;
}

static std::string utc_timestamp_now() {
    const std::time_t now = std::time(nullptr);
    std::tm utc_tm{};
    gmtime_r(&now, &utc_tm);
    std::ostringstream oss;
    oss << std::put_time(&utc_tm, "%Y-%m-%d %H:%M UTC");
    return oss.str();
}

// =========================================================================
// MARCA DE AGUA DINAMICA EN PDF (ITEM 19)
// =========================================================================

class ScopedTempFile {
public:
    explicit ScopedTempFile(const std::string& prefix = "/tmp/lacre_wm_") {
        std::string tmpl = prefix + "XXXXXX";
        const int fd = ::mkstemp(tmpl.data());
        if (fd < 0) {
            throw std::runtime_error("No se pudo crear archivo temporal seguro para marca de agua");
        }
        ::close(fd);
        path_ = tmpl;
    }

    ~ScopedTempFile() {
        if (!path_.empty()) {
            std::error_code ec;
            fs::remove(path_, ec);
        }
    }

    ScopedTempFile(const ScopedTempFile&) = delete;
    ScopedTempFile& operator=(const ScopedTempFile&) = delete;

    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

static bool is_pdf_bytes(const std::vector<unsigned char>& data) {
    return data.size() >= 5 && std::memcmp(data.data(), "%PDF-", 5) == 0;
}

static std::optional<std::vector<unsigned char>> apply_pdf_watermark(
    const WatermarkConfig& cfg,
    const std::vector<unsigned char>& pdf_bytes,
    const std::string& tenant_name,
    const std::string& actor_label,
    const std::string& doc_id,
    const std::string& actor_dni
) {
    if (!cfg.enabled || !is_pdf_bytes(pdf_bytes)) {
        return std::nullopt;
    }
    if (cfg.script_path.empty() || !fs::exists(cfg.script_path)) {
        return std::nullopt;
    }

    try {
        ScopedTempFile in_file;
        ScopedTempFile out_file;

        {
            std::ofstream out(in_file.path(), std::ios::binary | std::ios::trunc);
            if (!out) return std::nullopt;
            out.write(reinterpret_cast<const char*>(pdf_bytes.data()),
                      static_cast<std::streamsize>(pdf_bytes.size()));
            if (!out) return std::nullopt;
        }

        const std::string ts = utc_timestamp_now();
        std::string arg_py = cfg.python_bin;
        std::string arg_script = cfg.script_path;
        std::string arg_in = in_file.path().string();
        std::string arg_out = out_file.path().string();
        std::string arg_tenant = tenant_name;
        std::string arg_actor = actor_label;
        std::string arg_ts = ts;
        std::string arg_doc = doc_id;

        const pid_t pid = ::fork();
        if (pid < 0) {
            std::cerr << "[WATERMARK][WARN] fork() fallo, entregando PDF original.\n";
            return std::nullopt;
        }
        if (pid == 0) {
            std::string arg_actor_dni = actor_dni;
            std::string arg_doc = doc_id;
            char* argv[] = {
                arg_py.data(),
                arg_script.data(),
                arg_in.data(),
                arg_out.data(),
                arg_tenant.data(),
                arg_actor.data(),
                arg_ts.data(),
                arg_doc.data(),
                arg_actor_dni.data(),
                nullptr
            };
            ::execvp(arg_py.c_str(), argv);
            ::_exit(127);
        }

        int status = 0;
        while (::waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                return std::nullopt;
            }
        }

        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            std::cerr << "[WATERMARK][WARN] Helper finalizo con codigo "
                      << (WIFEXITED(status) ? WEXITSTATUS(status) : -1)
                      << " para doc " << doc_id << "; usando fallback sin marca.\n";
            return std::nullopt;
        }

        std::ifstream in(out_file.path(), std::ios::binary | std::ios::ate);
        if (!in) return std::nullopt;
        const auto sz = in.tellg();
        if (sz <= 5) return std::nullopt;
        in.seekg(0, std::ios::beg);
        std::vector<unsigned char> stamped(static_cast<std::size_t>(sz));
        in.read(reinterpret_cast<char*>(stamped.data()), sz);
        if (!in || !is_pdf_bytes(stamped)) {
            return std::nullopt;
        }
        return stamped;
    } catch (const std::exception& ex) {
        std::cerr << "[WATERMARK][WARN] Excepcion estampando PDF " << doc_id
                  << ": " << ex.what() << "\n";
        return std::nullopt;
    }
}

// =========================================================================
// AUTENTICACION, AUDITORIA Y WORKER DE PLAZOS
// =========================================================================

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
        if (!payload) return std::nullopt;

        const auto sub = json_opt_string(payload, "sub");
        const auto tid = json_opt_string(payload, "tid");
        const auto exp = json_opt_int(payload, "exp");
        if (!sub || !tid || !exp || !is_valid_uuid(*sub) || !is_valid_uuid(*tid)) {
            return std::nullopt;
        }

        if (*exp <= static_cast<long long>(std::time(nullptr))) {
            return std::nullopt;
        }

        AuthClaims claims;
        claims.user_id = *sub;
        claims.tenant_id = *tid;
        claims.role = json_opt_string(payload, "role").value_or("lawyer");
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

    const std::string recipient = raw_recipient.empty() ? "admin@lacre.local" : raw_recipient;
    const std::string subject = "[Lacre - Alerta de Plazo] " + dl_title + " - " + case_title;
    const std::string mail_body =
        "Recordatorio de vencimiento procesal en Lacre:\r\n\r\n"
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

static std::string normalize_domain(std::string raw) {
    raw = trim_copy(raw);
    if (!raw.empty() && raw[0] == '@') {
        raw.erase(0, 1);
    }
    return to_lower_copy(std::move(raw));
}

static bool is_valid_domain(const std::string& d) {
    if (d.size() < 3 || d.size() > 253) return false;
    if (d.front() == '.' || d.back() == '.' || d.front() == '-' || d.back() == '-') return false;
    if (d.find('.') == std::string::npos || d.find("..") != std::string::npos) return false;
    for (char c : d) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        if (!ok) return false;
    }
    return true;
}

int main() {
    const std::string app_env = get_env_or("BOVEDA_ENV", "development");
    const bool is_prod = (app_env == "production" || app_env == "prod");
    const int port = std::clamp(std::stoi(get_env_or("PORT", "8080")), 1, 65535);
    const std::size_t max_upload_bytes = static_cast<std::size_t>(
        std::max<long long>(1024 * 1024, std::stoll(get_env_or("MAX_UPLOAD_BYTES", "26214400")))
    );

    const std::string conn_str = get_env_or(
        "DATABASE_URL",
        "host=127.0.0.1 port=5432 dbname=boveda_db user=boveda_app password=boveda_app_dev_password"
    );

    if (is_prod && conn_str.find("boveda_app_dev_password") != std::string::npos) {
        std::cerr << "[FATAL] BOVEDA_ENV=production no permite usar la contrasena de desarrollo de PostgreSQL.\n";
        return 1;
    }

    const char* env_master_key = std::getenv("BOVEDA_MASTER_KEY");
    std::string master_key_hex;
    if (env_master_key != nullptr && *env_master_key != '\0') {
        master_key_hex = env_master_key;
    } else if (is_prod) {
        std::cerr << "[FATAL] Falta BOVEDA_MASTER_KEY (64 caracteres hex) en modo production.\n";
        return 1;
    } else {
        master_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::cerr << "[WARN] Usando BOVEDA_MASTER_KEY de desarrollo (solo permitido fuera de production).\n";
    }

    decltype(boveda::crypto::parse_key_hex(master_key_hex)) master_key{};
    try {
        master_key = boveda::crypto::parse_key_hex(master_key_hex);
    } catch (const std::exception& ex) {
        std::cerr << "[FATAL] BOVEDA_MASTER_KEY invalida: " << ex.what() << "\n";
        return 1;
    }

    const char* env_jwt_secret = std::getenv("BOVEDA_JWT_SECRET");
    std::string jwt_secret;
    if (env_jwt_secret != nullptr && *env_jwt_secret != '\0') {
        jwt_secret = env_jwt_secret;
    } else if (is_prod) {
        std::cerr << "[FATAL] Falta BOVEDA_JWT_SECRET en modo production.\n";
        return 1;
    } else {
        jwt_secret = "dev-jwt-secret-change-in-production";
        std::cerr << "[WARN] Usando BOVEDA_JWT_SECRET de desarrollo (solo permitido fuera de production).\n";
    }

    if (is_prod && jwt_secret.size() < 32) {
        std::cerr << "[FATAL] BOVEDA_JWT_SECRET debe tener al menos 32 caracteres en modo production.\n";
        return 1;
    }

    const fs::path vault_dir = get_env_or("VAULT_DIR", "./vault_storage");
    fs::create_directories(vault_dir);

    WatermarkConfig wm_cfg;
    wm_cfg.enabled = (get_env_or("PDF_WATERMARK_ENABLED", "1") != "0");
    wm_cfg.python_bin = get_env_or("PDF_WATERMARK_PYTHON", "python3");
    wm_cfg.script_path = get_env_or("PDF_WATERMARK_SCRIPT", "./scripts/watermark_pdf.py");

    boveda::mailer::SmtpConfig smtp_cfg;
    smtp_cfg.host = get_env_or("SMTP_HOST", "127.0.0.1");
    smtp_cfg.port = std::stoi(get_env_or("SMTP_PORT", "1025"));
    smtp_cfg.from = get_env_or("SMTP_FROM", "alertas@lacre.local");
    smtp_cfg.user = get_env_or("SMTP_USER", "");
    smtp_cfg.pass = get_env_or("SMTP_PASS", "");
    smtp_cfg.use_tls = (get_env_or("SMTP_USE_TLS", "0") == "1");
    if (is_prod && !smtp_cfg.use_tls) {
        std::cerr << "[WARN] SMTP_USE_TLS=0 en modo production: el correo saldra sin cifrado TLS.\n";
    }

    const int worker_interval_sec = std::max(5, std::stoi(get_env_or("ALERT_WORKER_INTERVAL_SEC", "60")));
    const int worker_window_hours = std::max(1, std::stoi(get_env_or("ALERT_WINDOW_HOURS", "48")));

    SimpleRateLimiter login_limiter(15, std::chrono::seconds(300));
    SimpleRateLimiter auth_write_limiter(10, std::chrono::seconds(600));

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
    const std::string cors_origin = get_env_or(
        "CORS_ORIGIN",
        is_prod ? get_env_or("FRONTEND_URL", "http://localhost:5173") : "*"
    );
    auto& cors = app.get_middleware<crow::CORSHandler>();
    cors.global()
        .origin(cors_origin)
        .headers("Authorization", "Content-Type", "X-Filename")
        .methods(
            crow::HTTPMethod::GET,
            crow::HTTPMethod::POST,
            crow::HTTPMethod::PUT,
            crow::HTTPMethod::PATCH,
            crow::HTTPMethod::DELETE,
            crow::HTTPMethod::OPTIONS
        );

    CROW_ROUTE(app, "/health")([conn_str, is_prod]() {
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
            std::cerr << "[ERROR] /health: " << ex.what() << "\n";
            crow::json::wvalue err;
            err["status"] = "error";
            if (!is_prod) {
                err["detail"] = ex.what();
            }
            return crow::response(500, err);
        }
    });

    // =========================================================================
    // AUTENTICACION
    // =========================================================================

    CROW_ROUTE(app, "/auth/register").methods(crow::HTTPMethod::POST)(
        [conn_str, is_prod, &auth_write_limiter](const crow::request& req) {
            if (get_env_or("ALLOW_PUBLIC_REGISTER", "0") != "1") {
                return json_error(403, "Registro publico deshabilitado. Solicita una invitacion a tu administrador.");
            }
            if (!auth_write_limiter.allow("register:" + extract_client_ip(req))) {
                return json_error(429, "Demasiados intentos. Espera unos minutos antes de reintentar.");
            }

            auto body = crow::json::load(req.body);
            const auto tenant_id_opt = json_opt_string(body, "tenant_id");
            const auto email_opt = json_opt_string(body, "email");
            const auto password_opt = json_opt_string(body, "password");
            if (!tenant_id_opt || !email_opt || !password_opt) {
                return json_error(400, "Faltan tenant_id, email o password validos");
            }

            const std::string tenant_id = trim_copy(*tenant_id_opt);
            const std::string email = to_lower_copy(trim_copy(*email_opt));
            const std::string password = *password_opt;
            const std::string role = json_opt_string(body, "role").value_or("lawyer");

            if (!is_valid_uuid(tenant_id)) {
                return json_error(400, "tenant_id invalido");
            }
            if (extract_email_domain(email).empty()) {
                return json_error(400, "Formato de correo invalido");
            }
            if (!is_valid_role(role)) {
                return json_error(400, "Rol invalido: use 'admin' o 'lawyer'");
            }
            if (password.size() < 10) {
                return json_error(400, "La password debe tener al menos 10 caracteres");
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
                return handle_exception(400, "POST /auth/register", ex, is_prod, "No se pudo registrar el usuario");
            }
        }
    );

    CROW_ROUTE(app, "/auth/login").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod, &login_limiter](const crow::request& req) {
            auto body = crow::json::load(req.body);
            const auto email_opt = json_opt_string(body, "email");
            const auto password_opt = json_opt_string(body, "password");
            if (!email_opt || !password_opt) {
                return json_error(400, "Faltan email o password validos");
            }

            const std::string email = to_lower_copy(trim_copy(*email_opt));
            const std::string password = *password_opt;
            const std::string rate_key = "login:" + extract_client_ip(req) + ":" + email;
            if (!login_limiter.allow(rate_key)) {
                return json_error(429, "Demasiados intentos de inicio de sesion. Espera 5 minutos.");
            }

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
                    return json_error(401, "Credenciales invalidas");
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
                res["user_id"] = user_id;
                res["role"] = role;
                res["expires_in"] = 3600;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "POST /auth/login", ex, is_prod, "Error interno de autenticacion");
            }
        }
    );

    CROW_ROUTE(app, "/auth/accept-invite").methods(crow::HTTPMethod::POST)(
        [conn_str, is_prod, &auth_write_limiter](const crow::request& req) {
            if (!auth_write_limiter.allow("invite:" + extract_client_ip(req))) {
                return json_error(429, "Demasiados intentos. Espera unos minutos antes de reintentar.");
            }

            auto body = crow::json::load(req.body);
            const auto token_opt = json_opt_string(body, "token");
            const auto password_opt = json_opt_string(body, "password");
            if (!token_opt || !password_opt) {
                return json_error(400, "Faltan campos token o password validos");
            }

            const std::string raw_token = trim_copy(*token_opt);
            const std::string password = *password_opt;
            if (raw_token.empty()) {
                return json_error(400, "Token de invitacion vacio");
            }
            if (password.size() < 10) {
                return json_error(400, "La password debe tener al menos 10 caracteres");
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
                    return json_error(400, "Invitacion invalida, expirada o ya utilizada");
                }

                const std::string inv_id = inv[0][0].as<std::string>();
                const std::string tenant_id = inv[0][1].as<std::string>();
                const std::string email = inv[0][2].as<std::string>();
                const std::string role = inv[0][3].as<std::string>();

                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto existing = tx.exec_params("SELECT 1 FROM users WHERE lower(email) = lower($1)", email);
                if (!existing.empty()) {
                    return json_error(409, "Ya existe una cuenta registrada para ese correo");
                }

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
                return handle_exception(400, "POST /auth/accept-invite", ex, is_prod, "No se pudo activar la invitacion");
            }
        }
    );

    // =========================================================================
    // MI CUENTA Y DIRECTORIO DE EQUIPO
    // =========================================================================

    CROW_ROUTE(app, "/account/me").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT u.id::text, u.email, u.role, u.created_at::text, t.name, "
                    "       COALESCE(u.full_name, ''), COALESCE(u.avatar_data, '') COALESCE(u.dni, '')"
                    "FROM users u "
                    "JOIN tenants t ON t.id = u.tenant_id "
                    "WHERE u.id = $1::uuid",
                    claims->user_id
                );
                tx.commit();

                if (rows.empty()) {
                    return json_error(404, "Usuario no encontrado");
                }

                const auto& r = rows[0];
                crow::json::wvalue res;
                res["id"] = r[0].as<std::string>();
                res["email"] = r[1].as<std::string>();
                res["role"] = r[2].as<std::string>();
                res["created_at"] = r[3].as<std::string>();
                res["tenant_id"] = claims->tenant_id;
                res["tenant_name"] = r[4].as<std::string>();
                res["full_name"] = r[5].as<std::string>();
                res["avatar_data"] = r[6].as<std::string>();
                res["dni"] = r[7].as<std::string>();
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /account/me", ex, is_prod, "No se pudo consultar la cuenta");
            }
        }
    );

    CROW_ROUTE(app, "/account/profile").methods(crow::HTTPMethod::PATCH)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            auto body = crow::json::load(req.body);
            if (!body) {
                return json_error(400, "JSON invalido");
            }

            const bool has_name = body.has("full_name");
            const bool has_avatar = body.has("avatar_data");
            if (!has_name && !has_avatar) {
                return json_error(400, "Envia al menos full_name o avatar_data");
            }

            std::string full_name;
            if (has_name) {
                const auto name_opt = json_opt_string(body, "full_name");
                if (!name_opt) return json_error(400, "full_name debe ser texto");
                full_name = trim_copy(*name_opt);
                if (full_name.size() > 120) {
                    return json_error(400, "El nombre no puede superar los 120 caracteres");
                }
            }

            std::string avatar_data;
            if (has_avatar) {
                const auto avatar_opt = json_opt_string(body, "avatar_data");
                if (!avatar_opt) return json_error(400, "avatar_data debe ser texto");
                avatar_data = trim_copy(*avatar_opt);
                if (!avatar_data.empty()) {
                    if (avatar_data.size() > 250000) {
                        return json_error(400, "La imagen excede el limite permitido");
                    }
                    const bool valid_mime =
                        avatar_data.rfind("data:image/jpeg;base64,", 0) == 0 ||
                        avatar_data.rfind("data:image/png;base64,", 0) == 0 ||
                        avatar_data.rfind("data:image/webp;base64,", 0) == 0;
                    if (!valid_mime) {
                        return json_error(400, "Formato de imagen invalido: usa JPG, PNG o WebP");
                    }
                }
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (has_name) {
                    tx.exec_params(
                        "UPDATE users SET full_name = NULLIF($1, '') WHERE id = $2::uuid",
                        full_name, claims->user_id
                    );
                }
                if (has_avatar) {
                    tx.exec_params(
                        "UPDATE users SET avatar_data = NULLIF($1, '') WHERE id = $2::uuid",
                        avatar_data, claims->user_id
                    );
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "user.profile_updated", "user", claims->user_id);

                auto updated = tx.exec_params1(
                    "SELECT COALESCE(full_name, ''), COALESCE(avatar_data, '') "
                    "FROM users WHERE id = $1::uuid",
                    claims->user_id
                );
                tx.commit();

                crow::json::wvalue res;
                res["status"] = "ok";
                res["full_name"] = updated[0].as<std::string>();
                res["avatar_data"] = updated[1].as<std::string>();
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "PATCH /account/profile", ex, is_prod, "No se pudo actualizar el perfil");
            }
        }
    );

    CROW_ROUTE(app, "/account/password").methods(crow::HTTPMethod::PATCH)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            auto body = crow::json::load(req.body);
            const auto current_opt = json_opt_string(body, "current_password");
            const auto new_opt = json_opt_string(body, "new_password");
            if (!current_opt || !new_opt) {
                return json_error(400, "Faltan current_password o new_password validos");
            }

            if (new_opt->size() < 10) {
                return json_error(400, "La nueva password debe tener al menos 10 caracteres");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT password_hash FROM users WHERE id = $1::uuid",
                    claims->user_id
                );
                if (rows.empty()) {
                    return json_error(404, "Usuario no encontrado");
                }

                if (!boveda::crypto::verify_password(*current_opt, rows[0][0].as<std::string>())) {
                    return json_error(401, "La password actual es incorrecta");
                }

                const std::string new_hash = boveda::crypto::hash_password(*new_opt);
                tx.exec_params(
                    "UPDATE users SET password_hash = $1 WHERE id = $2::uuid",
                    new_hash, claims->user_id
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "user.password_changed", "user", claims->user_id);
                tx.commit();

                crow::json::wvalue res;
                res["status"] = "ok";
                res["message"] = "Password actualizada correctamente";
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "PATCH /account/password", ex, is_prod, "No se pudo actualizar la password");
            }
        }
    );

    CROW_ROUTE(app, "/team/members").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec(
                    "SELECT id::text, email, role, created_at::text, "
                    "       COALESCE(full_name, ''), COALESCE(avatar_data, '') "
                    "FROM users "
                    "ORDER BY (role = 'admin') DESC, email ASC"
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["email"] = r[1].as<std::string>();
                    item["role"] = r[2].as<std::string>();
                    item["created_at"] = r[3].as<std::string>();
                    item["full_name"] = r[4].as<std::string>();
                    item["avatar_data"] = r[5].as<std::string>();
                    item["is_self"] = (r[0].as<std::string>() == claims->user_id);
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["members"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /team/members", ex, is_prod, "No se pudo obtener el equipo");
            }
        }
    );

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec(
                    "SELECT id::text, email, role, expires_at::text, "
                    "       COALESCE(accepted_at::text, ''), created_at::text "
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
                    item["created_at"] = r[5].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["invitations"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /team/invitations", ex, is_prod, "No se pudieron listar invitaciones");
            }
        }
    );

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, smtp_cfg, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden invitar nuevos miembros");
            }

            auto body = crow::json::load(req.body);
            const auto email_opt = json_opt_string(body, "email");
            if (!email_opt) {
                return json_error(400, "Falta el campo email valido");
            }

            const std::string email = to_lower_copy(trim_copy(*email_opt));
            const std::string role = json_opt_string(body, "role").value_or("lawyer");

            if (!is_valid_role(role)) {
                return json_error(400, "Rol invalido: use 'admin' o 'lawyer'");
            }

            const std::string domain = extract_email_domain(email);
            if (domain.empty()) {
                return json_error(400, "Formato de correo invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto tenant_check = tx.exec_params1(
                    "SELECT name, ($2 = ANY(allowed_domains)) FROM tenants WHERE id = $1::uuid",
                    claims->tenant_id, domain
                );
                const std::string tenant_name = tenant_check[0].as<std::string>();
                const bool domain_allowed = tenant_check[1].as<bool>();

                if (!domain_allowed) {
                    return json_error(403, "El dominio del correo no esta autorizado para este estudio");
                }

                auto existing_user = tx.exec_params(
                    "SELECT 1 FROM users WHERE lower(email) = lower($1)",
                    email
                );
                if (!existing_user.empty()) {
                    return json_error(409, "Ya existe un usuario registrado con ese correo");
                }

                const std::string raw_token = generate_random_hex(32);
                const std::string token_hash = boveda::crypto::sha256_hex(raw_token);

                auto inserted = tx.exec_params1(
                    "INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at) "
                    "VALUES ($1::uuid, lower($2), $3, $4, $5::uuid, now() + INTERVAL '48 hours') "
                    "RETURNING id::text, expires_at::text",
                    claims->tenant_id, email, role, token_hash, claims->user_id
                );

                const std::string inv_id = inserted[0].as<std::string>();
                const std::string expires_at = inserted[1].as<std::string>();

                const std::string frontend_url = get_env_or("FRONTEND_URL", "http://localhost:5173");
                const std::string invite_link = frontend_url + "/?invite=" + raw_token;

                const std::string mail_body =
                    "Fuiste invitado a unirte a " + tenant_name + " en Lacre.\r\n\r\n"
                    "Rol asignado: " + role + "\r\n"
                    "Activa tu cuenta desde el siguiente enlace (valido por 48 horas, un solo uso):\r\n" +
                    invite_link + "\r\n";

                boveda::mailer::send_mail(
                    smtp_cfg,
                    email,
                    "[Lacre] Invitacion a " + tenant_name,
                    mail_body
                );

                append_audit_event(tx, claims->tenant_id, claims->user_id, "invitation.created", "invitation", inv_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = inv_id;
                res["email"] = email;
                res["role"] = role;
                res["expires_at"] = expires_at;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /team/invitations", ex, is_prod, "No se pudo crear o enviar la invitacion");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden gestionar dominios autorizados");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d FROM tenants, unnest(allowed_domains) AS d "
                    "WHERE id = $1::uuid ORDER BY d ASC",
                    claims->tenant_id
                );
                tx.commit();

                crow::json::wvalue::list domains;
                for (const auto& row : rows) {
                    domains.push_back(row[0].as<std::string>());
                }
                crow::json::wvalue res;
                res["domains"] = std::move(domains);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /admin/allowed-domains", ex, is_prod, "No se pudieron listar dominios");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden gestionar dominios autorizados");
            }

            auto body = crow::json::load(req.body);
            const auto domain_opt = json_opt_string(body, "domain");
            if (!domain_opt) {
                return json_error(400, "Falta el campo domain valido");
            }

            const std::string domain = normalize_domain(*domain_opt);
            if (!is_valid_domain(domain)) {
                return json_error(400, "Formato de dominio invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto exists = tx.exec_params(
                    "SELECT 1 FROM tenants WHERE id = $1::uuid AND $2 = ANY(allowed_domains)",
                    claims->tenant_id, domain
                );
                if (!exists.empty()) {
                    return json_error(409, "Ese dominio ya esta autorizado");
                }

                tx.exec_params(
                    "UPDATE tenants SET allowed_domains = array_append(allowed_domains, $2) "
                    "WHERE id = $1::uuid",
                    claims->tenant_id, domain
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "tenant.domain_added", "tenant", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d FROM tenants, unnest(allowed_domains) AS d "
                    "WHERE id = $1::uuid ORDER BY d ASC",
                    claims->tenant_id
                );
                tx.commit();

                crow::json::wvalue::list domains;
                for (const auto& row : rows) {
                    domains.push_back(row[0].as<std::string>());
                }
                crow::json::wvalue res;
                res["status"] = "ok";
                res["domains"] = std::move(domains);
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "POST /admin/allowed-domains", ex, is_prod, "No se pudo agregar el dominio");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::DELETE)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden gestionar dominios autorizados");
            }

            const char* raw_domain = req.url_params.get("domain");
            if (raw_domain == nullptr || *raw_domain == '\0') {
                return json_error(400, "Falta el parametro query ?domain=");
            }
            const std::string domain = normalize_domain(raw_domain);

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto check = tx.exec_params1(
                    "SELECT COALESCE(array_length(allowed_domains, 1), 0), ($2 = ANY(allowed_domains)) "
                    "FROM tenants WHERE id = $1::uuid",
                    claims->tenant_id, domain
                );
                const int total = check[0].as<int>();
                const bool found = check[1].as<bool>();

                if (!found) {
                    return json_error(404, "El dominio no esta en la lista autorizada");
                }
                if (total <= 1) {
                    return json_error(400, "Debe quedar al menos un dominio autorizado para el estudio");
                }

                tx.exec_params(
                    "UPDATE tenants SET allowed_domains = array_remove(allowed_domains, $2) "
                    "WHERE id = $1::uuid",
                    claims->tenant_id, domain
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "tenant.domain_removed", "tenant", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d FROM tenants, unnest(allowed_domains) AS d "
                    "WHERE id = $1::uuid ORDER BY d ASC",
                    claims->tenant_id
                );
                tx.commit();

                crow::json::wvalue::list domains;
                for (const auto& row : rows) {
                    domains.push_back(row[0].as<std::string>());
                }
                crow::json::wvalue res;
                res["status"] = "ok";
                res["domains"] = std::move(domains);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "DELETE /admin/allowed-domains", ex, is_prod, "No se pudo eliminar el dominio");
            }
        }
    );

    // =========================================================================
    // EXPEDIENTES (ETHICAL WALL + CIERRE + PERMISOS + BREAK-GLASS)
    // =========================================================================

    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT c.id::text, c.title, COALESCE(c.reference_code, ''), c.created_at::text, "
                    "       c.status, COALESCE(c.closed_at::text, ''), c.owner_id::text, u.email, "
                    "       resolve_case_access(c.id, $1::uuid) AS access_level, COALESCE(u.full_name, '') "
                    "FROM cases c "
                    "JOIN users u ON u.id = c.owner_id "
                    "WHERE resolve_case_access(c.id, $1::uuid) <> 'none' "
                    "ORDER BY c.created_at DESC",
                    claims->user_id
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
                    item["status"] = r[4].as<std::string>();
                    item["closed_at"] = r[5].as<std::string>();
                    item["owner_id"] = r[6].as<std::string>();
                    item["owner_email"] = r[7].as<std::string>();
                    item["access_level"] = r[8].as<std::string>();
                    item["owner_name"] = r[9].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["tenant_id"] = claims->tenant_id;
                res["count"] = static_cast<long long>(items.size());
                res["cases"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases", ex, is_prod, "No se pudieron listar expedientes");
            }
        }
    );

    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            auto body = crow::json::load(req.body);
            const auto title_opt = json_opt_string(body, "title");
            if (!title_opt) {
                return json_error(400, "JSON invalido o falta campo title");
            }

            const std::string title = trim_copy(*title_opt);
            if (title.empty() || title.size() > 200) {
                return json_error(400, "El titulo del expediente debe tener entre 1 y 200 caracteres");
            }
            const std::string ref_code = trim_copy(json_opt_string(body, "reference_code").value_or(""));

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto inserted = tx.exec_params1(
                    "INSERT INTO cases (tenant_id, owner_id, title, reference_code) "
                    "VALUES ($1::uuid, $2::uuid, $3, NULLIF($4, '')) "
                    "RETURNING id::text",
                    tenant_id, actor_id, title, ref_code
                );

                const std::string case_id = inserted[0].as<std::string>();
                append_audit_event(tx, tenant_id, actor_id, "case.created", "case", case_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = case_id;
                res["tenant_id"] = tenant_id;
                res["owner_id"] = actor_id;
                res["title"] = title;
                res["status"] = "open";
                res["access_level"] = "owner";
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases", ex, is_prod, "No se pudo crear el expediente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/close").methods(crow::HTTPMethod::PATCH)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (resolve_case_access(tx, case_id, claims->user_id) != "owner") {
                    return json_error(403, "Solo el propietario del expediente puede cerrarlo");
                }

                auto updated = tx.exec_params(
                    "UPDATE cases SET status = 'closed', closed_at = now() "
                    "WHERE id = $1::uuid AND status = 'open' "
                    "RETURNING closed_at::text",
                    case_id
                );
                if (updated.empty()) {
                    return json_error(400, "El expediente ya se encuentra cerrado");
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.closed", "case", case_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = case_id;
                res["status"] = "closed";
                res["closed_at"] = updated[0][0].as<std::string>();
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "PATCH /cases/close", ex, is_prod, "No se pudo cerrar el expediente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (resolve_case_access(tx, case_id, claims->user_id) != "owner") {
                    return json_error(403, "Solo el propietario puede consultar los permisos del expediente");
                }

                auto rows = tx.exec_params(
                    "SELECT p.id::text, p.grantee_id::text, u.email, u.role, p.access_level, "
                    "       p.grant_type, COALESCE(p.expires_at::text, ''), COALESCE(p.revoked_at::text, ''), "
                    "       p.created_at::text, "
                    "       (p.revoked_at IS NULL AND ("
                    "         (p.grant_type = 'until_closed' AND c.status = 'open') OR "
                    "         (p.grant_type = 'temporary' AND p.expires_at > now())"
                    "       )) AS active "
                    "FROM case_permissions p "
                    "JOIN users u ON u.id = p.grantee_id "
                    "JOIN cases c ON c.id = p.case_id "
                    "WHERE p.case_id = $1::uuid "
                    "ORDER BY p.created_at DESC",
                    case_id
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["grantee_id"] = r[1].as<std::string>();
                    item["grantee_email"] = r[2].as<std::string>();
                    item["grantee_role"] = r[3].as<std::string>();
                    item["access_level"] = r[4].as<std::string>();
                    item["grant_type"] = r[5].as<std::string>();
                    item["expires_at"] = r[6].as<std::string>();
                    item["revoked_at"] = r[7].as<std::string>();
                    item["created_at"] = r[8].as<std::string>();
                    item["active"] = r[9].as<bool>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["count"] = static_cast<long long>(items.size());
                res["permissions"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases/permissions", ex, is_prod, "No se pudieron consultar permisos");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto grantee_opt = json_opt_string(body, "grantee_id");
            const auto access_opt = json_opt_string(body, "access_level");
            const auto grant_opt = json_opt_string(body, "grant_type");
            if (!grantee_opt || !access_opt || !grant_opt) {
                return json_error(400, "Faltan grantee_id, access_level o grant_type validos");
            }

            const std::string grantee_id = trim_copy(*grantee_opt);
            const std::string access_level = *access_opt;
            const std::string grant_type = *grant_opt;
            int hours = 24;
            if (const auto h = json_opt_int(body, "hours"); h && *h > 0) {
                hours = static_cast<int>(std::min<long long>(720, *h));
            }

            if (!is_valid_uuid(grantee_id)) {
                return json_error(400, "grantee_id invalido");
            }
            if (access_level != "viewer" && access_level != "editor") {
                return json_error(400, "access_level invalido: use 'viewer' o 'editor'");
            }
            if (grant_type != "temporary" && grant_type != "until_closed") {
                return json_error(400, "grant_type invalido: use 'temporary' o 'until_closed'");
            }
            if (grantee_id == claims->user_id) {
                return json_error(400, "Ya sos el propietario de este expediente");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (resolve_case_access(tx, case_id, claims->user_id) != "owner") {
                    return json_error(403, "Solo el propietario puede otorgar permisos en este expediente");
                }

                auto grantee_check = tx.exec_params(
                    "SELECT email FROM users WHERE id = $1::uuid",
                    grantee_id
                );
                if (grantee_check.empty()) {
                    return json_error(404, "Usuario destinatario no encontrado en este estudio");
                }

                tx.exec_params(
                    "UPDATE case_permissions SET revoked_at = now() "
                    "WHERE case_id = $1::uuid AND grantee_id = $2::uuid AND revoked_at IS NULL",
                    case_id, grantee_id
                );

                pqxx::row inserted;
                if (grant_type == "temporary") {
                    inserted = tx.exec_params1(
                        "INSERT INTO case_permissions ("
                        "  tenant_id, case_id, grantee_id, granted_by, access_level, grant_type, expires_at"
                        ") VALUES ("
                        "  $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'temporary', now() + make_interval(hours => $6::int)"
                        ") RETURNING id::text, COALESCE(expires_at::text, '')",
                        claims->tenant_id, case_id, grantee_id, claims->user_id, access_level, hours
                    );
                } else {
                    inserted = tx.exec_params1(
                        "INSERT INTO case_permissions ("
                        "  tenant_id, case_id, grantee_id, granted_by, access_level, grant_type, expires_at"
                        ") VALUES ("
                        "  $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, 'until_closed', NULL"
                        ") RETURNING id::text, COALESCE(expires_at::text, '')",
                        claims->tenant_id, case_id, grantee_id, claims->user_id, access_level
                    );
                }

                const std::string perm_id = inserted[0].as<std::string>();
                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.permission_granted", "case_permission", perm_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = perm_id;
                res["case_id"] = case_id;
                res["grantee_id"] = grantee_id;
                res["grantee_email"] = grantee_check[0][0].as<std::string>();
                res["access_level"] = access_level;
                res["grant_type"] = grant_type;
                res["expires_at"] = inserted[1].as<std::string>();
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases/permissions", ex, is_prod, "No se pudo otorgar el permiso");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions/<string>").methods(crow::HTTPMethod::DELETE)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id, const std::string& perm_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id) || !is_valid_uuid(perm_id)) {
                return json_error(400, "Identificador UUID invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (resolve_case_access(tx, case_id, claims->user_id) != "owner") {
                    return json_error(403, "Solo el propietario puede revocar permisos");
                }

                auto updated = tx.exec_params(
                    "UPDATE case_permissions SET revoked_at = now() "
                    "WHERE id = $1::uuid AND case_id = $2::uuid AND revoked_at IS NULL "
                    "RETURNING id::text",
                    perm_id, case_id
                );
                if (updated.empty()) {
                    return json_error(404, "Permiso no encontrado o ya revocado");
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.permission_revoked", "case_permission", perm_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = perm_id;
                res["revoked"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /cases/permissions", ex, is_prod, "No se pudo revocar el permiso");
            }
        }
    );

    // Directorio minimo de causas del estudio para Break-Glass (sin documentos ni plazos)
    CROW_ROUTE(app, "/admin/cases/directory").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT c.id::text, c.title, COALESCE(c.reference_code, ''), c.status, "
                    "       c.owner_id::text, u.email, c.created_at::text, "
                    "       resolve_case_access(c.id, $1::uuid) AS access_level, "
                    "       COALESCE(( "
                    "         SELECT e.expires_at::text FROM case_emergency_access e "
                    "         WHERE e.case_id = c.id AND e.admin_id = $1::uuid "
                    "           AND e.ended_at IS NULL AND e.expires_at > now() "
                    "         ORDER BY e.created_at DESC LIMIT 1 "
                    "       ), '') AS emergency_expires_at "
                    "FROM cases c "
                    "JOIN users u ON u.id = c.owner_id "
                    "ORDER BY c.created_at DESC",
                    claims->user_id
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    const std::string em_exp = r[8].as<std::string>();
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["title"] = r[1].as<std::string>();
                    item["reference_code"] = r[2].as<std::string>();
                    item["status"] = r[3].as<std::string>();
                    item["owner_id"] = r[4].as<std::string>();
                    item["owner_email"] = r[5].as<std::string>();
                    item["created_at"] = r[6].as<std::string>();
                    item["access_level"] = r[7].as<std::string>();
                    item["emergency_active"] = !em_exp.empty();
                    item["emergency_expires_at"] = em_exp;
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["cases"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /admin/cases/directory", ex, is_prod, "No se pudo consultar el directorio");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/emergency-access").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, smtp_cfg, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden activar el Modo Emergencia");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto reason_opt = json_opt_string(body, "reason");
            if (!reason_opt) {
                return json_error(400, "Debes ingresar un motivo obligatorio");
            }

            const std::string reason = trim_copy(*reason_opt);
            if (reason.size() < 10) {
                return json_error(400, "El motivo de emergencia debe tener al menos 10 caracteres");
            }

            int hours = 24;
            if (const auto h = json_opt_int(body, "hours"); h && *h > 0) {
                hours = static_cast<int>(std::min<long long>(48, *h));
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto case_rows = tx.exec_params(
                    "SELECT c.title, c.owner_id::text, u.email "
                    "FROM cases c JOIN users u ON u.id = c.owner_id "
                    "WHERE c.id = $1::uuid",
                    case_id
                );
                if (case_rows.empty()) {
                    return json_error(404, "Expediente no encontrado en este estudio");
                }

                const std::string case_title = case_rows[0][0].as<std::string>();
                const std::string owner_id = case_rows[0][1].as<std::string>();
                const std::string owner_email = case_rows[0][2].as<std::string>();

                if (owner_id == claims->user_id) {
                    return json_error(400, "Ya sos el propietario de este expediente");
                }

                auto admin_row = tx.exec_params1(
                    "SELECT email FROM users WHERE id = $1::uuid",
                    claims->user_id
                );
                const std::string admin_email = admin_row[0].as<std::string>();

                auto inserted = tx.exec_params1(
                    "INSERT INTO case_emergency_access (tenant_id, case_id, admin_id, reason, expires_at) "
                    "VALUES ($1::uuid, $2::uuid, $3::uuid, $4, now() + make_interval(hours => $5::int)) "
                    "RETURNING id::text, expires_at::text",
                    claims->tenant_id, case_id, claims->user_id, reason, hours
                );

                const std::string em_id = inserted[0].as<std::string>();
                const std::string expires_at = inserted[1].as<std::string>();

                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.emergency_access_granted", "case_emergency", em_id);

                const std::string mail_body =
                    "AVISO DE SEGURIDAD — MODO EMERGENCIA (BREAK-GLASS) ACTIVADO\r\n\r\n"
                    "Un administrador activo acceso temporal de emergencia sobre un expediente de tu titularidad en Lacre.\r\n\r\n"
                    "Expediente: " + case_title + "\r\n"
                    "Administrador: " + admin_email + "\r\n"
                    "Motivo declarado: " + reason + "\r\n"
                    "Vencimiento automatico: " + expires_at + "\r\n"
                    "Registro de emergencia ID: " + em_id + "\r\n\r\n"
                    "Tu titularidad permanece intacta y toda actividad queda sellada en la cadena de auditoria SHA-256.\r\n";

                boveda::mailer::send_mail(
                    smtp_cfg,
                    owner_email,
                    "[Lacre - ALERTA BREAK-GLASS] Acceso de emergencia a: " + case_title,
                    mail_body
                );

                tx.commit();

                crow::json::wvalue res;
                res["id"] = em_id;
                res["case_id"] = case_id;
                res["reason"] = reason;
                res["expires_at"] = expires_at;
                res["notified_owner"] = owner_email;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases/emergency-access", ex, is_prod, "No se pudo activar el modo emergencia");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/emergency-access/end").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto updated = tx.exec_params(
                    "UPDATE case_emergency_access SET ended_at = now() "
                    "WHERE case_id = $1::uuid AND admin_id = $2::uuid "
                    "  AND ended_at IS NULL AND expires_at > now() "
                    "RETURNING id::text",
                    case_id, claims->user_id
                );
                if (updated.empty()) {
                    return json_error(404, "No tenes un acceso de emergencia activo en este expediente");
                }

                for (const auto& r : updated) {
                    append_audit_event(tx, claims->tenant_id, claims->user_id, "case.emergency_access_ended", "case_emergency", r[0].as<std::string>());
                }
                tx.commit();

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["ended"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases/emergency-access/end", ex, is_prod, "No se pudo finalizar el modo emergencia");
            }
        }
    );

    // =========================================================================
    // DOCUMENTOS CIFRADOS (AES-256-GCM + MARCA DE AGUA PDF + ESCRITURA ATOMICA)
    // =========================================================================

    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                const std::string access = resolve_case_access(tx, case_id, claims->user_id);
                if (access == "none") {
                    return json_error(403, "No tenes permiso para acceder a este expediente");
                }

                // VERIFICAR CON \d documents: unificado a filename y sha256_plaintext
                auto rows = tx.exec_params(
                    "SELECT d.id::text, d.filename, d.mime_type, d.size_bytes, d.sha256_plaintext, "
                    "       d.created_at::text, COALESCE(d.uploaded_by::text, ''), COALESCE(u.email, ''), COALESCE(u.full_name, '') "
                    "FROM documents d "
                    "LEFT JOIN users u ON u.id = d.uploaded_by "
                    "WHERE d.case_id = $1::uuid "
                    "ORDER BY d.created_at DESC",
                    case_id
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    const std::string uploaded_by = r[6].as<std::string>();
                    const bool can_edit = (access == "owner") ||
                                          (can_write_case(access) && uploaded_by == claims->user_id);

                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["filename"] = r[1].as<std::string>();
                    item["mime_type"] = r[2].as<std::string>();
                    item["size_bytes"] = r[3].as<long long>();
                    item["sha256"] = r[4].as<std::string>();
                    item["created_at"] = r[5].as<std::string>();
                    item["uploaded_by"] = uploaded_by;
                    item["uploaded_by_email"] = r[7].as<std::string>();
                    item["can_edit"] = can_edit;
                    item["uploaded_by_name"] = r[8].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["access_level"] = access;
                res["count"] = static_cast<long long>(items.size());
                res["documents"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases/documents", ex, is_prod, "No se pudieron listar documentos");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::POST)(
        [conn_str, master_key, vault_dir, jwt_secret, max_upload_bytes, is_prod](
            const crow::request& req, const std::string& case_id
        ) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }
            if (req.body.empty()) {
                return json_error(400, "El cuerpo del documento esta vacio");
            }
            if (req.body.size() > max_upload_bytes) {
                return json_error(413, "El documento supera el limite maximo permitido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            const std::string filename = sanitize_stored_filename(req.get_header_value("X-Filename"));
            std::string mime_type = trim_copy(req.get_header_value("Content-Type"));
            if (mime_type.empty()) mime_type = "application/octet-stream";

            fs::path tmp_path;
            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                const std::string access = resolve_case_access(tx, case_id, actor_id);
                if (!can_write_case(access)) {
                    return json_error(403, "Solo propietarios, editores o modo emergencia pueden subir documentos");
                }

                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = tenant_id + "|" + case_id;
                const auto sealed = boveda::crypto::envelope_encrypt(master_key, req.body, aad);

                auto inserted = tx.exec_params1(
                    "INSERT INTO documents ("
                    "  tenant_id, case_id, uploaded_by, filename, mime_type, size_bytes, sha256_plaintext, "
                    "  wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag"
                    ") VALUES ("
                    "  $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12"
                    ") RETURNING id::text",
                    tenant_id, case_id, actor_id, filename, mime_type,
                    static_cast<long long>(req.body.size()), sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex
                );

                const std::string doc_id = inserted[0].as<std::string>();
                const fs::path tenant_dir = vault_dir / tenant_id;
                const fs::path blob_path = tenant_dir / (doc_id + ".enc");

                tmp_path = write_temp_blob(tenant_dir, doc_id, sealed.ciphertext.data(), sealed.ciphertext.size());

                append_audit_event(tx, tenant_id, actor_id, "document.uploaded", "document", doc_id);
                tx.commit();

                fs::rename(tmp_path, blob_path);
                tmp_path.clear();

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["case_id"] = case_id;
                res["filename"] = filename;
                res["size_bytes"] = static_cast<long long>(req.body.size());
                res["sha256"] = sha256_plain;
                res["uploaded_by"] = actor_id;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                if (!tmp_path.empty()) {
                    std::error_code ec;
                    fs::remove(tmp_path, ec);
                }
                return handle_exception(400, "POST /cases/documents", ex, is_prod, "No se pudo subir el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::GET)(
        [conn_str, master_key, vault_dir, jwt_secret, wm_cfg, is_prod](
            const crow::request& req, const std::string& doc_id
        ) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d.case_id::text, d.filename, d.mime_type, d.sha256_plaintext, "
                    "       d.wrapped_dek, d.dek_nonce, d.dek_tag, d.doc_nonce, d.doc_tag, t.name "
                    "FROM documents d "
                    "JOIN tenants t ON t.id = d.tenant_id "
                    "WHERE d.id = $1::uuid",
                    doc_id
                );

                if (rows.empty()) {
                    return json_error(404, "Documento no encontrado");
                }

                const auto& r = rows[0];
                const std::string case_id = r[0].as<std::string>();

                if (resolve_case_access(tx, case_id, actor_id) == "none") {
                    return json_error(403, "No tenes permiso para descargar documentos de este expediente");
                }

                auto actor_row = tx.exec_params1(
                    "SELECT email, COALESCE(full_name, '') FROM users WHERE id = $1::uuid",
                    actor_id
                );
                const std::string actor_email = actor_row[0].as<std::string>();
                const std::string actor_name = actor_row[1].as<std::string>();
                const std::string actor_dni = actor_row[2].as<std::string>();
                const std::string actor_label = actor_name.empty() ? actor_email : (actor_name + " (" + actor_email + ")");

                const std::string filename = r[1].as<std::string>();
                const std::string mime_type = r[2].as<std::string>();
                const std::string expected_sha256 = r[3].as<std::string>();
                const std::string tenant_name = r[9].as<std::string>();

                const fs::path blob_path = vault_dir / tenant_id / (doc_id + ".enc");
                std::ifstream in(blob_path, std::ios::binary | std::ios::ate);
                if (!in) {
                    return json_error(500, "Blob cifrado ausente en disco");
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
                    return json_error(500, "Fallo de integridad SHA-256 tras descifrado");
                }

                append_audit_event(tx, tenant_id, actor_id, "document.downloaded", "document", doc_id);
                tx.commit();

                bool watermarked = false;
                const std::vector<unsigned char>* delivery_bytes = &plaintext;
                std::optional<std::vector<unsigned char>> stamped_pdf;

                if (is_pdf_bytes(plaintext)) {
                    stamped_pdf = apply_pdf_watermark(wm_cfg, plaintext, tenant_name, actor_label, doc_id, actor_dni);
                    if (stamped_pdf.has_value()) {
                        delivery_bytes = &(*stamped_pdf);
                        watermarked = true;
                    }
                }

                crow::response res(200);
                res.set_header("Content-Type", mime_type);
                res.set_header("Content-Disposition", "attachment; filename=\"" + sanitize_filename_header(filename) + "\"");
                res.set_header("X-Document-SHA256", actual_sha256);
                res.set_header("X-Document-Watermarked", watermarked ? "true" : "false");
                res.set_header("Access-Control-Expose-Headers", "Content-Disposition, X-Document-SHA256, X-Document-Watermarked");
                res.set_header("Cache-Control", "no-store");
                res.body.assign(reinterpret_cast<const char*>(delivery_bytes->data()), delivery_bytes->size());
                return res;
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /documents", ex, is_prod, "No se pudo descargar el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::PUT)(
        [conn_str, master_key, vault_dir, jwt_secret, max_upload_bytes, is_prod](
            const crow::request& req, const std::string& doc_id
        ) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }
            if (req.body.empty()) {
                return json_error(400, "El cuerpo del documento esta vacio");
            }
            if (req.body.size() > max_upload_bytes) {
                return json_error(413, "El documento supera el limite maximo permitido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            fs::path tmp_path;
            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT case_id::text, COALESCE(uploaded_by::text, ''), filename, mime_type "
                    "FROM documents WHERE id = $1::uuid",
                    doc_id
                );
                if (rows.empty()) {
                    return json_error(404, "Documento no encontrado");
                }

                const std::string case_id = rows[0][0].as<std::string>();
                const std::string uploaded_by = rows[0][1].as<std::string>();
                const std::string access = resolve_case_access(tx, case_id, actor_id);

                const bool allowed = (access == "owner") ||
                                     (can_write_case(access) && uploaded_by == actor_id);
                if (!allowed) {
                    return json_error(403, "Solo podes editar archivos subidos por vos mismo o si sos propietario de la causa");
                }

                std::string raw_filename = req.get_header_value("X-Filename");
                const std::string filename = raw_filename.empty()
                    ? rows[0][2].as<std::string>()
                    : sanitize_stored_filename(raw_filename);

                std::string mime_type = trim_copy(req.get_header_value("Content-Type"));
                if (mime_type.empty()) mime_type = rows[0][3].as<std::string>();

                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = tenant_id + "|" + case_id;
                const auto sealed = boveda::crypto::envelope_encrypt(master_key, req.body, aad);

                tx.exec_params(
                    "UPDATE documents SET "
                    "  filename = $1, mime_type = $2, size_bytes = $3, sha256_plaintext = $4, "
                    "  wrapped_dek = $5, dek_nonce = $6, dek_tag = $7, doc_nonce = $8, doc_tag = $9 "
                    "WHERE id = $10::uuid",
                    filename, mime_type, static_cast<long long>(req.body.size()), sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex, doc_id
                );

                const fs::path tenant_dir = vault_dir / tenant_id;
                const fs::path blob_path = tenant_dir / (doc_id + ".enc");
                tmp_path = write_temp_blob(tenant_dir, doc_id, sealed.ciphertext.data(), sealed.ciphertext.size());

                append_audit_event(tx, tenant_id, actor_id, "document.updated", "document", doc_id);
                tx.commit();

                // Reemplazo atomico tras commit exitoso: evita corromper el blob anterior si falla la transaccion
                fs::rename(tmp_path, blob_path);
                tmp_path.clear();

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["filename"] = filename;
                res["size_bytes"] = static_cast<long long>(req.body.size());
                res["sha256"] = sha256_plain;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                if (!tmp_path.empty()) {
                    std::error_code ec;
                    fs::remove(tmp_path, ec);
                }
                return handle_exception(400, "PUT /documents", ex, is_prod, "No se pudo actualizar el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::DELETE)(
        [conn_str, vault_dir, jwt_secret, is_prod](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT case_id::text, COALESCE(uploaded_by::text, '') FROM documents WHERE id = $1::uuid",
                    doc_id
                );
                if (rows.empty()) {
                    return json_error(404, "Documento no encontrado");
                }

                const std::string case_id = rows[0][0].as<std::string>();
                const std::string uploaded_by = rows[0][1].as<std::string>();
                const std::string access = resolve_case_access(tx, case_id, actor_id);

                const bool allowed = (access == "owner") ||
                                     (can_write_case(access) && uploaded_by == actor_id);
                if (!allowed) {
                    return json_error(403, "Solo podes eliminar archivos subidos por vos mismo o si sos propietario de la causa");
                }

                tx.exec_params("DELETE FROM documents WHERE id = $1::uuid", doc_id);
                append_audit_event(tx, tenant_id, actor_id, "document.deleted", "document", doc_id);
                tx.commit();

                std::error_code ec;
                fs::remove(vault_dir / tenant_id / (doc_id + ".enc"), ec);

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["deleted"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /documents", ex, is_prod, "No se pudo eliminar el documento");
            }
        }
    );

    // =========================================================================
    // AUDITORIA SHA-256
    // =========================================================================

    CROW_ROUTE(app, "/audit/verify").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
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
                return handle_exception(400, "GET /audit/verify", ex, is_prod, "No se pudo verificar la cadena de auditoria");
            }
        }
    );

    CROW_ROUTE(app, "/audit/logs").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            auto get_qparam = [&](const char* key) -> std::string {
                const char* v = req.url_params.get(key);
                return v != nullptr ? trim_copy(std::string(v)) : "";
            };

            int limit = 25;
            int offset = 0;
            try {
                const std::string limit_str = get_qparam("limit");
                if (!limit_str.empty()) limit = std::clamp(std::stoi(limit_str), 1, 100);
                const std::string offset_str = get_qparam("offset");
                if (!offset_str.empty()) offset = std::max(0, std::stoi(offset_str));
            } catch (...) {
                return json_error(400, "Parametros limit u offset invalidos");
            }

            const std::string action_filter = get_qparam("action");
            const std::string actor_filter = get_qparam("actor_id");
            const std::string from_filter = get_qparam("from");
            const std::string to_filter = get_qparam("to");

            if (!actor_filter.empty() && !is_valid_uuid(actor_filter)) {
                return json_error(400, "actor_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto count_row = tx.exec_params1(
                    "SELECT COUNT(*) "
                    "FROM audit_logs a "
                    "WHERE a.tenant_id = $1::uuid "
                    "  AND ($2 = '' OR a.action = $2) "
                    "  AND ($3 = '' OR a.actor_id = NULLIF($3, '')::uuid) "
                    "  AND ($4 = '' OR a.created_at >= NULLIF($4, '')::date) "
                    "  AND ($5 = '' OR a.created_at < (NULLIF($5, '')::date + INTERVAL '1 day'))",
                    claims->tenant_id, action_filter, actor_filter, from_filter, to_filter
                );
                const long long total = count_row[0].as<long long>();

                // VERIFICAR CON \d documents: unificado a d.filename
                auto rows = tx.exec_params(
                    "SELECT a.id, a.created_at::text, COALESCE(a.actor_id::text, ''), "
                    "       COALESCE(u.email, ''), COALESCE(u.full_name, ''), "
                    "       a.action, a.target_type, a.target_id, a.entry_hash, "
                    "       COALESCE(e.reason, ''), "
                    "       COALESCE("
                    "         CASE a.target_type "
                    "           WHEN 'user' THEN "
                    "             CASE WHEN COALESCE(tu.full_name, '') <> '' "
                    "                  THEN tu.full_name || ' (' || tu.email || ')' "
                    "                  ELSE tu.email END "
                    "           WHEN 'invitation' THEN "
                    "             CASE WHEN inv.id IS NOT NULL THEN 'Invitación a ' || inv.email END "
                    "           WHEN 'case' THEN "
                    "             CASE WHEN c.id IS NOT NULL THEN "
                    "               c.title || CASE WHEN COALESCE(c.reference_code, '') <> '' THEN ' · ' || c.reference_code ELSE '' END "
                    "             END "
                    "           WHEN 'document' THEN "
                    "             CASE WHEN d.id IS NOT NULL "
                    "                  THEN d.filename || COALESCE(' — ' || dc.title, '') "
                    "                  ELSE 'Documento eliminado' END "
                    "           WHEN 'deadline' THEN "
                    "             CASE WHEN dl.id IS NOT NULL "
                    "                  THEN dl.title || COALESCE(' — ' || dlc.title, '') END "
                    "           WHEN 'case_permission' THEN "
                    "             CASE WHEN cp.id IS NOT NULL THEN "
                    "               COALESCE(NULLIF(cpu.full_name, ''), cpu.email, 'Integrante') || COALESCE(' en ' || cpc.title, '') "
                    "             END "
                    "           WHEN 'case_emergency' THEN "
                    "             COALESCE(ec.title, 'Expediente') "
                    "         END, "
                    "         ''"
                    "       ) AS target_label "
                    "FROM audit_logs a "
                    "LEFT JOIN users u ON u.id = a.actor_id "
                    "LEFT JOIN users tu ON a.target_type = 'user' AND tu.id::text = a.target_id "
                    "LEFT JOIN invitations inv ON a.target_type = 'invitation' AND inv.id::text = a.target_id "
                    "LEFT JOIN cases c ON a.target_type = 'case' AND c.id::text = a.target_id "
                    "LEFT JOIN documents d ON a.target_type = 'document' AND d.id::text = a.target_id "
                    "LEFT JOIN cases dc ON dc.id = d.case_id "
                    "LEFT JOIN deadlines dl ON a.target_type = 'deadline' AND dl.id::text = a.target_id "
                    "LEFT JOIN cases dlc ON dlc.id = dl.case_id "
                    "LEFT JOIN case_permissions cp ON a.target_type = 'case_permission' AND cp.id::text = a.target_id "
                    "LEFT JOIN cases cpc ON cpc.id = cp.case_id "
                    "LEFT JOIN users cpu ON cpu.id = cp.grantee_id "
                    "LEFT JOIN case_emergency_access e ON a.target_type = 'case_emergency' AND e.id::text = a.target_id "
                    "LEFT JOIN cases ec ON ec.id = e.case_id "
                    "WHERE a.tenant_id = $1::uuid "
                    "  AND ($2 = '' OR a.action = $2) "
                    "  AND ($3 = '' OR a.actor_id = NULLIF($3, '')::uuid) "
                    "  AND ($4 = '' OR a.created_at >= NULLIF($4, '')::date) "
                    "  AND ($5 = '' OR a.created_at < (NULLIF($5, '')::date + INTERVAL '1 day')) "
                    "ORDER BY a.id DESC "
                    "LIMIT $6 OFFSET $7",
                    claims->tenant_id, action_filter, actor_filter, from_filter, to_filter,
                    limit, offset
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<long long>();
                    item["created_at"] = r[1].as<std::string>();
                    item["actor_id"] = r[2].as<std::string>();
                    item["actor_email"] = r[3].as<std::string>();
                    item["actor_name"] = r[4].as<std::string>();
                    item["action"] = r[5].as<std::string>();
                    item["target_type"] = r[6].as<std::string>();
                    item["target_id"] = r[7].as<std::string>();
                    item["entry_hash"] = r[8].as<std::string>();
                    item["detail"] = r[9].as<std::string>();
                    item["target_label"] = r[10].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["total"] = total;
                res["limit"] = limit;
                res["offset"] = offset;
                res["count"] = static_cast<long long>(items.size());
                res["logs"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /audit/logs", ex, is_prod, "No se pudo consultar el historial de auditoria");
            }
        }
    );

    // =========================================================================
    // PLAZOS PROCESALES (FILTRADOS POR ETHICAL WALL)
    // =========================================================================

    CROW_ROUTE(app, "/cases/<string>/deadlines").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto title_opt = json_opt_string(body, "title");
            const auto due_opt = json_opt_string(body, "due_at");
            if (!title_opt || !due_opt) {
                return json_error(400, "Faltan campos title o due_at ISO-8601 validos");
            }

            const std::string title = trim_copy(*title_opt);
            const std::string due_at = trim_copy(*due_opt);
            if (title.empty() || title.size() > 200 || due_at.empty()) {
                return json_error(400, "Titulo o fecha due_at invalidos");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                const std::string access = resolve_case_access(tx, case_id, claims->user_id);
                if (!can_write_case(access)) {
                    return json_error(403, "Solo propietarios, editores o modo emergencia pueden agendar plazos");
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
                return handle_exception(400, "POST /cases/deadlines", ex, is_prod, "No se pudo agendar el plazo");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines").methods(crow::HTTPMethod::GET)(
        [conn_str, jwt_secret, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d.id::text, d.case_id::text, c.title, d.title, d.due_at::text, d.status, "
                    "       COALESCE(d.notified_at::text, ''), resolve_case_access(d.case_id, $1::uuid) AS access_level "
                    "FROM deadlines d "
                    "JOIN cases c ON c.id = d.case_id "
                    "WHERE resolve_case_access(d.case_id, $1::uuid) <> 'none' "
                    "ORDER BY d.due_at ASC",
                    claims->user_id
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
                    item["access_level"] = r[7].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["deadlines"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /deadlines", ex, is_prod, "No se pudieron consultar los plazos");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines/<string>/complete").methods(crow::HTTPMethod::PATCH)(
        [conn_str, jwt_secret, is_prod](const crow::request& req, const std::string& deadline_id) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(deadline_id)) {
                return json_error(400, "deadline_id invalido");
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto dl_rows = tx.exec_params(
                    "SELECT case_id::text FROM deadlines WHERE id = $1::uuid AND status = 'pending'",
                    deadline_id
                );
                if (dl_rows.empty()) {
                    return json_error(404, "Plazo no encontrado o ya completado");
                }

                const std::string access = resolve_case_access(tx, dl_rows[0][0].as<std::string>(), claims->user_id);
                if (!can_write_case(access)) {
                    return json_error(403, "No tenes permiso para modificar plazos de este expediente");
                }

                tx.exec_params(
                    "UPDATE deadlines SET status = 'completed' WHERE id = $1::uuid",
                    deadline_id
                );

                append_audit_event(tx, claims->tenant_id, claims->user_id, "deadline.completed", "deadline", deadline_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = deadline_id;
                res["status"] = "completed";
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "PATCH /deadlines/complete", ex, is_prod, "No se pudo completar el plazo");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines/dispatch-alerts").methods(crow::HTTPMethod::POST)(
        [conn_str, jwt_secret, smtp_cfg, is_prod](const crow::request& req) {
            const auto claims = require_auth(req, jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            int hours = 48;
            if (!req.body.empty()) {
                auto body = crow::json::load(req.body);
                if (const auto h = json_opt_int(body, "hours"); h && *h > 0) {
                    hours = static_cast<int>(std::clamp<long long>(*h, 1, 720));
                }
            }

            try {
                pqxx::connection conn(conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d.id::text, d.title, d.due_at::text, c.title, COALESCE(u.email, o.email, '') "
                    "FROM deadlines d "
                    "JOIN cases c ON c.id = d.case_id "
                    "LEFT JOIN users u ON u.id = d.created_by "
                    "LEFT JOIN users o ON o.id = c.owner_id "
                    "WHERE d.status = 'pending' "
                    "  AND d.notified_at IS NULL "
                    "  AND d.due_at <= now() + make_interval(hours => $1::int) "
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
                return handle_exception(500, "POST /deadlines/dispatch-alerts", ex, is_prod, "No se pudieron despachar las alertas");
            }
        }
    );

    std::cout << "Lacre backend escuchando en http://0.0.0.0:" << port << "\n";
    app.port(static_cast<std::uint16_t>(port)).multithreaded().run();

    stop_worker.store(true);
    worker_cv.notify_all();
    if (alert_worker.joinable()) {
        alert_worker.join();
    }
    return 0;
}