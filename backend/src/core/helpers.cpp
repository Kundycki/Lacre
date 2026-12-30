// TODO: implementar helpers compartidos definidos en helpers.hpp desde backend/src/main.cpp.
// Agregar a target_sources en backend/CMakeLists.txt cuando se active el puente.

#include "core/helpers.hpp"

#include "crypto.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <openssl/rand.h>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace fs = std::filesystem;

std::string get_env_or(const char* name, const std::string& fallback) {
    const char* val = std::getenv(name);
    return (val != nullptr && *val != '\0') ? std::string(val) : fallback;
}

std::string trim_copy(const std::string& s) {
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

std::string to_lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool is_valid_uuid(const std::string& s) {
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

std::optional<std::string> normalize_dni(const std::string& raw) {
    std::string digits;
    digits.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '.' || c == ' ' || c == '-') continue;
        if (!std::isdigit(c)) return std::nullopt;
        digits.push_back(static_cast<char>(c));
    }
    if (digits.empty()) return std::string("");
    if (digits.size() < 7 || digits.size() > 8) return std::nullopt;
    return digits;
}

std::optional<std::string> json_opt_string(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    if (body[key].t() != crow::json::type::String) return std::nullopt;
    return std::string(body[key].s());
}

std::optional<long long> json_opt_int(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    if (body[key].t() != crow::json::type::Number) return std::nullopt;
    try {
        return body[key].i();
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<bool> json_opt_bool(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    const auto t = body[key].t();
    if (t == crow::json::type::True) return true;
    if (t == crow::json::type::False) return false;
    return std::nullopt;
}

crow::response json_error(int status, const std::string& message) {
    crow::json::wvalue err;
    err["error"] = message;
    crow::response res(status, err);
    res.set_header("Content-Type", "application/json; charset=utf-8");
    return res;
}

crow::response handle_exception(
    int status,
    const char* context,
    const std::exception& ex,
    bool is_prod,
    const std::string& public_msg
) {
    std::cerr << "[ERROR] " << context << ": " << ex.what() << "\n";
    return json_error(status, is_prod ? public_msg : ex.what());
}

std::string bytes_to_hex(const std::vector<unsigned char>& buf) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(buf.size() * 2);
    for (unsigned char b : buf) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

std::vector<unsigned char> hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::runtime_error("Cadena hexadecimal de longitud impar");
    }
    auto nibble = [](unsigned char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(static_cast<unsigned char>(hex[i]));
        const int lo = nibble(static_cast<unsigned char>(hex[i + 1]));
        if (hi < 0 || lo < 0) {
            throw std::runtime_error("Caracter hexadecimal invalido");
        }
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return out;
}

std::string sanitize_filename_header(const std::string& raw) {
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

std::string sanitize_stored_filename(const std::string& raw) {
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

std::string extract_client_ip(const crow::request& req) {
    const std::string xff = req.get_header_value("X-Forwarded-For");
    if (!xff.empty()) {
        const auto comma = xff.find(',');
        const std::string first = trim_copy(comma == std::string::npos ? xff : xff.substr(0, comma));
        if (!first.empty()) return first;
    }
    return req.remote_ip_address.empty() ? "unknown" : req.remote_ip_address;
}

std::optional<AppConfig> load_config() {
    AppConfig cfg;
    cfg.app_env = trim_copy(get_env_or("BOVEDA_ENV", "development"));
    cfg.is_prod = (cfg.app_env == "production" || cfg.app_env == "prod");
    cfg.port = std::clamp(std::stoi(get_env_or("PORT", "8080")), 1, 65535);
    cfg.max_upload_bytes = static_cast<std::size_t>(
        std::max<long long>(1024 * 1024, std::stoll(get_env_or("MAX_UPLOAD_BYTES", "26214400")))
    );

    cfg.conn_str = get_env_or(
        "DATABASE_URL",
        "host=127.0.0.1 port=5432 dbname=boveda_db user=boveda_app password=boveda_app_dev_password"
    );

    if (cfg.is_prod && cfg.conn_str.find("boveda_app_dev_password") != std::string::npos) {
        std::cerr << "[FATAL] BOVEDA_ENV=production no permite usar la contrasena de desarrollo de PostgreSQL.\n";
        return std::nullopt;
    }

    const char* env_master_key = std::getenv("BOVEDA_MASTER_KEY");
    std::string master_key_hex;
    if (env_master_key != nullptr && *env_master_key != '\0') {
        master_key_hex = env_master_key;
    } else if (cfg.is_prod) {
        std::cerr << "[FATAL] Falta BOVEDA_MASTER_KEY (64 caracteres hex) en modo production.\n";
        return std::nullopt;
    } else {
        master_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::cerr << "[WARN] Usando BOVEDA_MASTER_KEY de desarrollo (solo permitido fuera de production).\n";
    }

    try {
        cfg.master_key = boveda::crypto::parse_key_hex(master_key_hex);
    } catch (const std::exception& ex) {
        std::cerr << "[FATAL] BOVEDA_MASTER_KEY invalida: " << ex.what() << "\n";
        return std::nullopt;
    }

    const char* env_jwt_secret = std::getenv("BOVEDA_JWT_SECRET");
    if (env_jwt_secret != nullptr && *env_jwt_secret != '\0') {
        cfg.jwt_secret = env_jwt_secret;
    } else if (cfg.is_prod) {
        std::cerr << "[FATAL] Falta BOVEDA_JWT_SECRET en modo production.\n";
        return std::nullopt;
    } else {
        cfg.jwt_secret = "dev-jwt-secret-change-in-production";
        std::cerr << "[WARN] Usando BOVEDA_JWT_SECRET de desarrollo (solo permitido fuera de production).\n";
    }

    if (cfg.is_prod && cfg.jwt_secret.size() < 32) {
        std::cerr << "[FATAL] BOVEDA_JWT_SECRET debe tener al menos 32 caracteres en modo production.\n";
        return std::nullopt;
    }

    cfg.vault_dir = get_env_or("VAULT_DIR", "./vault_storage");
    fs::create_directories(cfg.vault_dir);

    cfg.wm_cfg.enabled = (get_env_or("PDF_WATERMARK_ENABLED", "1") != "0");
    cfg.wm_cfg.python_bin = get_env_or("PDF_WATERMARK_PYTHON", "python3");
    cfg.wm_cfg.script_path = get_env_or("PDF_WATERMARK_SCRIPT", "/app/scripts/watermark_pdf.py");

    cfg.smtp_cfg.host = get_env_or("SMTP_HOST", "127.0.0.1");
    cfg.smtp_cfg.port = std::stoi(get_env_or("SMTP_PORT", "1025"));
    cfg.smtp_cfg.from = get_env_or("SMTP_FROM", "alertas@lacre.local");
    cfg.smtp_cfg.user = get_env_or("SMTP_USER", "");
    cfg.smtp_cfg.pass = get_env_or("SMTP_PASS", "");
    cfg.smtp_cfg.use_tls = (get_env_or("SMTP_USE_TLS", "0") == "1");
    if (cfg.is_prod && !cfg.smtp_cfg.use_tls) {
        std::cerr << "[WARN] SMTP_USE_TLS=0 en modo production: el correo saldra sin cifrado TLS.\n";
    }

    cfg.worker_interval_sec = std::max(5, std::stoi(get_env_or("ALERT_WORKER_INTERVAL_SEC", "60")));
    cfg.worker_window_hours = std::max(1, std::stoi(get_env_or("ALERT_WINDOW_HOURS", "48")));
    cfg.allow_public_register = (get_env_or("ALLOW_PUBLIC_REGISTER", "0") == "1");
    cfg.frontend_url = get_env_or("FRONTEND_URL", "http://localhost:5173");
    cfg.cors_origin = get_env_or("CORS_ORIGIN", cfg.is_prod ? cfg.frontend_url : "*");

    return cfg;
}

bool is_valid_role(const std::string& role) {
    return role == "admin" || role == "lawyer";
}

bool can_write_case(const std::string& access_level) {
    return access_level == "owner" || access_level == "editor" || access_level == "emergency_owner";
}

std::string resolve_case_access(pqxx::work& tx, const std::string& case_id, const std::string& user_id) {
    auto res = tx.exec_params1(
        "SELECT resolve_case_access($1::uuid, $2::uuid)",
        case_id, user_id
    );
    return res[0].as<std::string>();
}

std::string extract_email_domain(const std::string& email) {
    const auto at = email.find('@');
    if (at == std::string::npos || at == 0 || at + 1 >= email.size()) return "";
    if (email.find('@', at + 1) != std::string::npos) return "";
    return to_lower_copy(email.substr(at + 1));
}

std::string normalize_domain(std::string raw) {
    raw = trim_copy(raw);
    if (!raw.empty() && raw[0] == '@') {
        raw.erase(0, 1);
    }
    return to_lower_copy(std::move(raw));
}

bool is_valid_domain(const std::string& d) {
    if (d.size() < 3 || d.size() > 253) return false;
    if (d.front() == '.' || d.back() == '.' || d.front() == '-' || d.back() == '-') return false;
    if (d.find('.') == std::string::npos || d.find("..") != std::string::npos) return false;
    for (char c : d) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::string generate_random_hex(std::size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        throw std::runtime_error("Error generando entropia criptografica");
    }
    return bytes_to_hex(buf);
}

fs::path write_temp_blob(
    const fs::path& dest_dir,
    const std::string& prefix,
    const unsigned char* data,
    std::size_t size
) {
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

std::string utc_timestamp_now() {
    const std::time_t now = std::time(nullptr);
    std::tm utc_tm{};
    gmtime_r(&now, &utc_tm);
    std::ostringstream oss;
    oss << std::put_time(&utc_tm, "%Y-%m-%d %H:%M UTC");
    return oss.str();
}

std::string local_date_dmy() {
    const std::time_t now = std::time(nullptr);
    std::tm loc_tm{};
    localtime_r(&now, &loc_tm);
    std::ostringstream oss;
    oss << std::put_time(&loc_tm, "%d/%m/%Y");
    return oss.str();
}

bool is_pdf_bytes(const std::vector<unsigned char>& data) {
    return data.size() >= 5 && std::memcmp(data.data(), "%PDF-", 5) == 0;
}

std::optional<AuthClaims> require_auth(const crow::request& req, const std::string& jwt_secret) {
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

std::string build_audit_canonical(
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& action,
    const std::string& target_type,
    const std::string& target_id,
    const std::string& prev_hash
) {
    return tenant_id + "|" + actor_id + "|" + action + "|" + target_type + "|" + target_id + "|" + prev_hash;
}

void append_audit_event(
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