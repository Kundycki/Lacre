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
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <openssl/rand.h>
#include <optional>
#include <pqxx/pqxx>
#include <set>
#include <spawn.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <vector>

extern char** environ;

namespace fs = std::filesystem;

using CrowApp = crow::App<crow::CORSHandler>;
using MasterKey = decltype(boveda::crypto::parse_key_hex(std::string{}));

struct AuthClaims {
    std::string user_id;
    std::string tenant_id;
    std::string role;
};

struct WatermarkConfig {
    bool enabled = true;
    std::string python_bin = "python3";
    std::string script_path = "/app/scripts/watermark_pdf.py";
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

static std::optional<std::string> normalize_dni(const std::string& raw) {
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

static std::optional<bool> json_opt_bool(const crow::json::rvalue& body, const char* key) {
    if (!body || !body.has(key)) return std::nullopt;
    const auto t = body[key].t();
    if (t == crow::json::type::True) return true;
    if (t == crow::json::type::False) return false;
    return std::nullopt;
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

static std::string bytes_to_hex(const std::vector<unsigned char>& buf) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(buf.size() * 2);
    for (unsigned char b : buf) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

static std::vector<unsigned char> hex_to_bytes(const std::string& hex) {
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

// =========================================================================
// CONFIGURACION Y CONTEXTO COMPARTIDO (BASE PARA MODULARIZACION)
// =========================================================================

struct AppConfig {
    std::string app_env = "development";
    bool is_prod = false;
    int port = 8080;
    std::size_t max_upload_bytes = 26214400;
    std::string conn_str;
    MasterKey master_key{};
    std::string jwt_secret;
    fs::path vault_dir;
    WatermarkConfig wm_cfg;
    boveda::mailer::SmtpConfig smtp_cfg;
    int worker_interval_sec = 60;
    int worker_window_hours = 48;
    bool allow_public_register = false;
    std::string frontend_url = "http://localhost:5173";
    std::string cors_origin = "*";
};

struct AppContext {
    AppConfig cfg;
    SimpleRateLimiter login_limiter{15, std::chrono::seconds(300)};
    SimpleRateLimiter auth_write_limiter{10, std::chrono::seconds(600)};
    SimpleRateLimiter portal_limiter{60, std::chrono::seconds(300)};

    explicit AppContext(AppConfig config) : cfg(std::move(config)) {}
};

static std::optional<AppConfig> load_config() {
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
    return bytes_to_hex(buf);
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

static std::string local_date_dmy() {
    const std::time_t now = std::time(nullptr);
    std::tm loc_tm{};
    localtime_r(&now, &loc_tm);
    std::ostringstream oss;
    oss << std::put_time(&loc_tm, "%d/%m/%Y");
    return oss.str();
}

// =========================================================================
// PLANTILLAS DETERMINISTAS (ITEM 18)
// =========================================================================

static std::vector<std::string> extract_template_variables(const std::string& content) {
    std::set<std::string> found;
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t open = content.find("{{", pos);
        if (open == std::string::npos) break;
        const std::size_t close = content.find("}}", open + 2);
        if (close == std::string::npos) break;
        const std::string key = to_lower_copy(trim_copy(content.substr(open + 2, close - (open + 2))));
        if (!key.empty() && key.size() <= 64) {
            bool valid = true;
            for (unsigned char c : key) {
                if (!(std::isalnum(c) || c == '_' || c == '-')) {
                    valid = false;
                    break;
                }
            }
            if (valid) found.insert(key);
        }
        pos = close + 2;
    }
    return std::vector<std::string>(found.begin(), found.end());
}

static std::string render_template_text(
    const std::string& content,
    const std::unordered_map<std::string, std::string>& vars,
    std::vector<std::string>& unresolved_out
) {
    std::set<std::string> unresolved;
    std::string out;
    out.reserve(content.size() + 256);

    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t open = content.find("{{", pos);
        if (open == std::string::npos) {
            out.append(content, pos, std::string::npos);
            break;
        }
        out.append(content, pos, open - pos);
        const std::size_t close = content.find("}}", open + 2);
        if (close == std::string::npos) {
            out.append(content, open, std::string::npos);
            break;
        }
        const std::string key = to_lower_copy(trim_copy(content.substr(open + 2, close - (open + 2))));
        const auto it = vars.find(key);
        if (it != vars.end() && !it->second.empty()) {
            out.append(it->second);
        } else {
            out.append(content, open, (close + 2) - open);
            if (!key.empty()) unresolved.insert(key);
        }
        pos = close + 2;
    }

    unresolved_out.assign(unresolved.begin(), unresolved.end());
    return out;
}

// =========================================================================
// MARCA DE AGUA DINAMICA EN PDF (ITEM 19) - SIN DEADLOCK POR FORK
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
        std::string arg_dni = actor_dni;

        char* argv[] = {
            arg_py.data(),
            arg_script.data(),
            arg_in.data(),
            arg_out.data(),
            arg_tenant.data(),
            arg_actor.data(),
            arg_ts.data(),
            arg_doc.data(),
            arg_dni.data(),
            nullptr
        };

        pid_t pid = 0;
        const int spawn_rc = ::posix_spawnp(&pid, arg_py.c_str(), nullptr, nullptr, argv, environ);
        if (spawn_rc != 0) {
            std::cerr << "[WATERMARK][WARN] posix_spawnp() fallo (" << spawn_rc
                      << "), entregando PDF original.\n";
            return std::nullopt;
        }

        int status = 0;
        bool finished = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (true) {
            const pid_t wp = ::waitpid(pid, &status, WNOHANG);
            if (wp == pid) {
                finished = true;
                break;
            }
            if (wp < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                std::cerr << "[WATERMARK][WARN] Timeout estampando PDF " << doc_id
                          << "; matando proceso y usando fallback.\n";
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                return std::nullopt;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }

        if (!finished || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            std::cerr << "[WATERMARK][WARN] Helper finalizo con codigo "
                      << (finished && WIFEXITED(status) ? WEXITSTATUS(status) : -1)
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

struct DocxHelperResult {
    bool ok = false;
    std::vector<std::string> variables;
    std::vector<std::string> unresolved;
    std::string rendered_bytes;
    std::string error;
};

static DocxHelperResult run_docx_template_helper(
    const std::string& mode, // "inspect" o "render"
    const std::string& input_docx_bytes,
    const std::unordered_map<std::string, std::string>& vars = {}
) {
    DocxHelperResult res;
    const std::string script_path = "/app/scripts/docx_template.py";
    if (!fs::exists(script_path)) {
        res.error = "Helper docx_template.py no disponible en el servidor";
        return res;
    }

    try {
        ScopedTempFile in_file;
        ScopedTempFile out_file;
        ScopedTempFile vars_file;
        ScopedTempFile stdout_file;
        ScopedTempFile stderr_file;

        {
            std::ofstream out(in_file.path(), std::ios::binary | std::ios::trunc);
            if (!out) {
                res.error = "No se pudo preparar archivo temporal de entrada";
                return res;
            }
            out.write(input_docx_bytes.data(), static_cast<std::streamsize>(input_docx_bytes.size()));
            if (!out) {
                res.error = "Error escribiendo plantilla .docx temporal";
                return res;
            }
        }

        if (mode == "render") {
            std::string vars_str = "{}";
            if (!vars.empty()) {
                crow::json::wvalue vars_obj;
                for (const auto& kv : vars) {
                    vars_obj[kv.first] = kv.second;
                }
                vars_str = vars_obj.dump();
            }
            std::ofstream vf(vars_file.path(), std::ios::binary | std::ios::trunc);
            vf.write(vars_str.data(), static_cast<std::streamsize>(vars_str.size()));
            if (!vf) {
                res.error = "No se pudo escribir contexto JSON de variables";
                return res;
            }
        }

        std::string arg_py = "python3";
        std::string arg_script = script_path;
        std::string arg_mode = mode;
        std::string arg_in = in_file.path().string();
        std::string arg_out = out_file.path().string();
        std::string arg_vars = vars_file.path().string();

        std::vector<char*> argv;
        argv.push_back(arg_py.data());
        argv.push_back(arg_script.data());
        argv.push_back(arg_mode.data());
        argv.push_back(arg_in.data());
        if (mode == "render") {
            argv.push_back(arg_out.data());
            argv.push_back(arg_vars.data());
        }
        argv.push_back(nullptr);

        posix_spawn_file_actions_t actions;
        ::posix_spawn_file_actions_init(&actions);
        ::posix_spawn_file_actions_addopen(
            &actions, STDOUT_FILENO, stdout_file.path().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600
        );
        ::posix_spawn_file_actions_addopen(
            &actions, STDERR_FILENO, stderr_file.path().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600
        );

        pid_t pid = 0;
        const int spawn_rc = ::posix_spawnp(&pid, arg_py.c_str(), &actions, nullptr, argv.data(), environ);
        ::posix_spawn_file_actions_destroy(&actions);
        if (spawn_rc != 0) {
            res.error = "No se pudo ejecutar el procesador de plantillas Word";
            return res;
        }

        int status = 0;
        bool finished = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (true) {
            const pid_t wp = ::waitpid(pid, &status, WNOHANG);
            if (wp == pid) {
                finished = true;
                break;
            }
            if (wp < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                res.error = "Tiempo agotado al procesar la plantilla Word";
                return res;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }

        auto read_all = [](const fs::path& p) -> std::string {
            std::ifstream f(p, std::ios::binary);
            if (!f) return "";
            std::ostringstream oss;
            oss << f.rdbuf();
            return oss.str();
        };

        const std::string out_json_str = read_all(stdout_file.path());
        const std::string err_json_str = read_all(stderr_file.path());

        if (!finished || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            auto err_parsed = crow::json::load(err_json_str);
            if (err_parsed && err_parsed.has("error") && err_parsed["error"].t() == crow::json::type::String) {
                res.error = std::string(err_parsed["error"].s());
            } else {
                res.error = "El archivo .docx no pudo procesarse correctamente";
            }
            return res;
        }

        auto parsed = crow::json::load(out_json_str);
        if (!parsed || !parsed.has("ok") || !parsed["ok"].b()) {
            res.error = "Respuesta invalida del procesador de plantillas Word";
            return res;
        }

        if (parsed.has("variables") && parsed["variables"].t() == crow::json::type::List) {
            for (const auto& v : parsed["variables"]) {
                if (v.t() == crow::json::type::String) res.variables.push_back(std::string(v.s()));
            }
        }
        if (parsed.has("unresolved_variables") && parsed["unresolved_variables"].t() == crow::json::type::List) {
            for (const auto& u : parsed["unresolved_variables"]) {
                if (u.t() == crow::json::type::String) res.unresolved.push_back(std::string(u.s()));
            }
        }

        if (mode == "render") {
            res.rendered_bytes = read_all(out_file.path());
            if (res.rendered_bytes.empty()) {
                res.error = "No se genero el archivo .docx de salida";
                return res;
            }
        }

        res.ok = true;
        return res;
    } catch (const std::exception& ex) {
        res.error = std::string("Error interno procesando .docx: ") + ex.what();
        return res;
    }
}

struct ScopedTempDir {
    fs::path dir;
    ScopedTempDir() {
        char tmpl[] = "/tmp/lacre_lo_XXXXXX";
        char* created = ::mkdtemp(tmpl);
        if (!created) throw std::runtime_error("No se pudo crear directorio temporal para PDF");
        dir = created;
    }
    ~ScopedTempDir() {
        std::error_code ec;
        if (!dir.empty()) fs::remove_all(dir, ec);
    }
};

static std::optional<std::vector<unsigned char>> convert_docx_to_pdf(const std::string& docx_bytes) {
    try {
        ScopedTempDir tmp;
        const fs::path in_docx = tmp.dir / "input.docx";
        const fs::path out_pdf = tmp.dir / "input.pdf";
        const fs::path profile_dir = tmp.dir / "profile";
        fs::create_directories(profile_dir);

        {
            std::ofstream out(in_docx, std::ios::binary | std::ios::trunc);
            if (!out) return std::nullopt;
            out.write(docx_bytes.data(), static_cast<std::streamsize>(docx_bytes.size()));
            if (!out) return std::nullopt;
        }

        std::string arg_bin = "soffice";
        std::string arg_headless = "--headless";
        std::string arg_nologo = "--nologo";
        std::string arg_nofirst = "--nofirststartwizard";
        std::string arg_norestore = "--norestore";
        std::string arg_env = "-env:UserInstallation=file://" + profile_dir.string();
        std::string arg_conv = "--convert-to";
        std::string arg_fmt = "pdf";
        std::string arg_outdir_flag = "--outdir";
        std::string arg_outdir = tmp.dir.string();
        std::string arg_in = in_docx.string();

        char* argv[] = {
            arg_bin.data(), arg_headless.data(), arg_nologo.data(),
            arg_nofirst.data(), arg_norestore.data(), arg_env.data(),
            arg_conv.data(), arg_fmt.data(), arg_outdir_flag.data(),
            arg_outdir.data(), arg_in.data(), nullptr
        };

        pid_t pid = 0;
        const int rc = ::posix_spawnp(&pid, arg_bin.c_str(), nullptr, nullptr, argv, environ);
        if (rc != 0) {
            std::cerr << "[DOCX2PDF][WARN] posix_spawnp(soffice) fallo (" << rc << ")\n";
            return std::nullopt;
        }

        int status = 0;
        bool finished = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(25);
        while (true) {
            const pid_t wp = ::waitpid(pid, &status, WNOHANG);
            if (wp == pid) {
                finished = true;
                break;
            }
            if (wp < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                ::kill(pid, SIGKILL);
                ::waitpid(pid, &status, 0);
                std::cerr << "[DOCX2PDF][WARN] Timeout convirtiendo .docx a PDF\n";
                return std::nullopt;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }

        if (!finished || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || !fs::exists(out_pdf)) {
            return std::nullopt;
        }

        std::ifstream in(out_pdf, std::ios::binary | std::ios::ate);
        if (!in) return std::nullopt;
        const auto sz = in.tellg();
        if (sz <= 5) return std::nullopt;
        in.seekg(0, std::ios::beg);
        std::vector<unsigned char> pdf_bytes(static_cast<size_t>(sz));
        in.read(reinterpret_cast<char*>(pdf_bytes.data()), sz);
        if (!in || !is_pdf_bytes(pdf_bytes)) return std::nullopt;

        return pdf_bytes;
    } catch (const std::exception& ex) {
        std::cerr << "[DOCX2PDF][WARN] Excepcion convirtiendo .docx a PDF: " << ex.what() << "\n";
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

// === FIN TANDA 1 (pegar Tanda 2 justo debajo de esta linea) ===
// =========================================================================
// RUTAS: HEALTH Y AUTENTICACION
// =========================================================================

static void register_health_and_auth_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/health")([&ctx]() {
        try {
            pqxx::connection conn(ctx.cfg.conn_str);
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
            if (!ctx.cfg.is_prod) {
                err["detail"] = ex.what();
            }
            return crow::response(500, err);
        }
    });

    CROW_ROUTE(app, "/auth/register").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            if (!ctx.cfg.allow_public_register) {
                return json_error(403, "Registro publico deshabilitado. Solicita una invitacion a tu administrador.");
            }
            if (!ctx.auth_write_limiter.allow("register:" + extract_client_ip(req))) {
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

                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "POST /auth/register", ex, ctx.cfg.is_prod, "No se pudo registrar el usuario");
            }
        }
    );

    CROW_ROUTE(app, "/auth/login").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            auto body = crow::json::load(req.body);
            const auto email_opt = json_opt_string(body, "email");
            const auto password_opt = json_opt_string(body, "password");
            if (!email_opt || !password_opt) {
                return json_error(400, "Faltan email o password validos");
            }

            const std::string email = to_lower_copy(trim_copy(*email_opt));
            const std::string password = *password_opt;
            const std::string rate_key = "login:" + extract_client_ip(req) + ":" + email;
            if (!ctx.login_limiter.allow(rate_key)) {
                return json_error(429, "Demasiados intentos de inicio de sesion. Espera 5 minutos.");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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

                const std::string token = boveda::crypto::jwt_sign_hs256(claims.dump(), ctx.cfg.jwt_secret);

                crow::json::wvalue res;
                res["token"] = token;
                res["user_id"] = user_id;
                res["role"] = role;
                res["expires_in"] = 3600;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "POST /auth/login", ex, ctx.cfg.is_prod, "Error interno de autenticacion");
            }
        }
    );

    CROW_ROUTE(app, "/auth/accept-invite").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            if (!ctx.auth_write_limiter.allow("invite:" + extract_client_ip(req))) {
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

                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "POST /auth/accept-invite", ex, ctx.cfg.is_prod, "No se pudo activar la invitacion");
            }
        }
    );
}

// =========================================================================
// RUTAS: MI CUENTA, EQUIPO Y DOMINIOS AUTORIZADOS
// =========================================================================

static void register_account_and_team_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/account/me").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT u.id::text, u.email, u.role, u.created_at::text, t.name, "
                    "       COALESCE(u.full_name, ''), COALESCE(u.avatar_data, ''), COALESCE(u.dni, '') "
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
                return handle_exception(500, "GET /account/me", ex, ctx.cfg.is_prod, "No se pudo consultar la cuenta");
            }
        }
    );

    CROW_ROUTE(app, "/account/profile").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            auto body = crow::json::load(req.body);
            if (!body) {
                return json_error(400, "JSON invalido");
            }

            const bool has_name = body.has("full_name");
            const bool has_avatar = body.has("avatar_data");
            const bool has_dni = body.has("dni");
            if (!has_name && !has_avatar && !has_dni) {
                return json_error(400, "Envia al menos full_name, avatar_data o dni");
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

            std::string dni;
            if (has_dni) {
                const auto dni_opt = json_opt_string(body, "dni");
                if (!dni_opt) return json_error(400, "dni debe ser texto");
                const auto norm = normalize_dni(*dni_opt);
                if (!norm) {
                    return json_error(400, "El DNI debe contener entre 7 y 8 numeros (sin letras)");
                }
                dni = *norm;
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                if (has_dni) {
                    tx.exec_params(
                        "UPDATE users SET dni = NULLIF($1, '') WHERE id = $2::uuid",
                        dni, claims->user_id
                    );
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "user.profile_updated", "user", claims->user_id);

                auto updated = tx.exec_params1(
                    "SELECT COALESCE(full_name, ''), COALESCE(avatar_data, ''), COALESCE(dni, '') "
                    "FROM users WHERE id = $1::uuid",
                    claims->user_id
                );
                tx.commit();

                crow::json::wvalue res;
                res["status"] = "ok";
                res["full_name"] = updated[0].as<std::string>();
                res["avatar_data"] = updated[1].as<std::string>();
                res["dni"] = updated[2].as<std::string>();
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "PATCH /account/profile", ex, ctx.cfg.is_prod, "No se pudo actualizar el perfil");
            }
        }
    );

    CROW_ROUTE(app, "/account/password").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "PATCH /account/password", ex, ctx.cfg.is_prod, "No se pudo actualizar la password");
            }
        }
    );

    CROW_ROUTE(app, "/team/members").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec(
                    "SELECT id::text, email, role, created_at::text, "
                    "       COALESCE(full_name, ''), COALESCE(avatar_data, ''), COALESCE(dni, '') "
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
                    item["dni"] = r[6].as<std::string>();
                    item["is_self"] = (r[0].as<std::string>() == claims->user_id);
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["members"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /team/members", ex, ctx.cfg.is_prod, "No se pudo obtener el equipo");
            }
        }
    );

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "GET /team/invitations", ex, ctx.cfg.is_prod, "No se pudieron listar invitaciones");
            }
        }
    );

    CROW_ROUTE(app, "/team/invitations").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                const std::string invite_link = ctx.cfg.frontend_url + "/?invite=" + raw_token;

                const std::string mail_body =
                    "Fuiste invitado a unirte a " + tenant_name + " en Lacre.\r\n\r\n"
                    "Rol asignado: " + role + "\r\n"
                    "Activa tu cuenta desde el siguiente enlace (valido por 48 horas, un solo uso):\r\n" +
                    invite_link + "\r\n";

                boveda::mailer::send_mail(
                    ctx.cfg.smtp_cfg,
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
                return handle_exception(400, "POST /team/invitations", ex, ctx.cfg.is_prod, "No se pudo crear o enviar la invitacion");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden gestionar dominios autorizados");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "GET /admin/allowed-domains", ex, ctx.cfg.is_prod, "No se pudieron listar dominios");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "POST /admin/allowed-domains", ex, ctx.cfg.is_prod, "No se pudo agregar el dominio");
            }
        }
    );

    CROW_ROUTE(app, "/admin/allowed-domains").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "DELETE /admin/allowed-domains", ex, ctx.cfg.is_prod, "No se pudo eliminar el dominio");
            }
        }
    );
}

// =========================================================================
// RUTAS: EXPEDIENTES (ETHICAL WALL, PERMISOS Y MODO EMERGENCIA)
// =========================================================================

static void register_case_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT c.id::text, c.title, COALESCE(c.reference_code, ''), c.created_at::text, "
                    "       c.status, COALESCE(c.closed_at::text, ''), c.owner_id::text, u.email, "
                    "       resolve_case_access(c.id, $1::uuid) AS access_level, COALESCE(u.full_name, ''), "
                    "       COALESCE(c.client_status_note, 'En tramite') "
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
                    item["client_status_note"] = r[10].as<std::string>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["tenant_id"] = claims->tenant_id;
                res["count"] = static_cast<long long>(items.size());
                res["cases"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases", ex, ctx.cfg.is_prod, "No se pudieron listar expedientes");
            }
        }
    );

    CROW_ROUTE(app, "/cases").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
            const std::string raw_note = trim_copy(json_opt_string(body, "client_status_note").value_or("En tramite"));
            if (raw_note.size() > 500) {
                return json_error(400, "client_status_note no puede superar 500 caracteres");
            }
            const std::string status_note = raw_note.empty() ? "En tramite" : raw_note;

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto inserted = tx.exec_params1(
                    "INSERT INTO cases (tenant_id, owner_id, title, reference_code, client_status_note) "
                    "VALUES ($1::uuid, $2::uuid, $3, NULLIF($4, ''), $5) "
                    "RETURNING id::text",
                    tenant_id, actor_id, title, ref_code, status_note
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
                res["client_status_note"] = status_note;
                res["access_level"] = "owner";
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases", ex, ctx.cfg.is_prod, "No se pudo crear el expediente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/client-status").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto note_opt = json_opt_string(body, "client_status_note");
            if (!note_opt) {
                return json_error(400, "Falta client_status_note valido");
            }
            const std::string note = trim_copy(*note_opt);
            if (note.empty() || note.size() > 500) {
                return json_error(400, "El estado para el cliente debe tener entre 1 y 500 caracteres");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (!can_write_case(resolve_case_access(tx, case_id, claims->user_id))) {
                    return json_error(403, "No tenes permiso para actualizar el estado visible de este expediente");
                }

                tx.exec_params(
                    "UPDATE cases SET client_status_note = $1 WHERE id = $2::uuid",
                    note, case_id
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.client_status_updated", "case", case_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = case_id;
                res["client_status_note"] = note;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "PATCH /cases/client-status", ex, ctx.cfg.is_prod, "No se pudo actualizar el estado del cliente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/close").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "PATCH /cases/close", ex, ctx.cfg.is_prod, "No se pudo cerrar el expediente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "GET /cases/permissions", ex, ctx.cfg.is_prod, "No se pudieron consultar permisos");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "POST /cases/permissions", ex, ctx.cfg.is_prod, "No se pudo otorgar el permiso");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/permissions/<string>").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req, const std::string& case_id, const std::string& perm_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id) || !is_valid_uuid(perm_id)) {
                return json_error(400, "Identificador UUID invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "DELETE /cases/permissions", ex, ctx.cfg.is_prod, "No se pudo revocar el permiso");
            }
        }
    );

    CROW_ROUTE(app, "/admin/cases/directory").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(500, "GET /admin/cases/directory", ex, ctx.cfg.is_prod, "No se pudo consultar el directorio");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/emergency-access").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                    "AVISO DE SEGURIDAD - MODO EMERGENCIA (BREAK-GLASS) ACTIVADO\r\n\r\n"
                    "Un administrador activo acceso temporal de emergencia sobre un expediente de tu titularidad en Lacre.\r\n\r\n"
                    "Expediente: " + case_title + "\r\n"
                    "Administrador: " + admin_email + "\r\n"
                    "Motivo declarado: " + reason + "\r\n"
                    "Vencimiento automatico: " + expires_at + "\r\n"
                    "Registro de emergencia ID: " + em_id + "\r\n\r\n"
                    "Tu titularidad permanece intacta y toda actividad queda sellada en la cadena de auditoria SHA-256.\r\n";

                boveda::mailer::send_mail(
                    ctx.cfg.smtp_cfg,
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
                return handle_exception(400, "POST /cases/emergency-access", ex, ctx.cfg.is_prod, "No se pudo activar el modo emergencia");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/emergency-access/end").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "POST /cases/emergency-access/end", ex, ctx.cfg.is_prod, "No se pudo finalizar el modo emergencia");
            }
        }
    );
}

// === FIN TANDA 2 (pegar Tanda 3 justo debajo de esta linea) ===
// =========================================================================
// RUTAS: PORTAL DE CLIENTE "CERO FRICCION" — MAGIC LINKS (ITEM 16)
// =========================================================================

static void register_portal_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases/<string>/magic-links").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (resolve_case_access(tx, case_id, claims->user_id) == "none") {
                    return json_error(403, "No tenes permiso para acceder a este expediente");
                }

                auto rows = tx.exec_params(
                    "SELECT id::text, COALESCE(client_name, ''), COALESCE(client_dni, ''), "
                    "       expires_at::text, COALESCE(revoked_at::text, ''), "
                    "       COALESCE(last_accessed_at::text, ''), access_count, created_at::text, "
                    "       (revoked_at IS NULL AND expires_at > now()) AS active "
                    "FROM case_magic_links "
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
                    item["client_name"] = r[1].as<std::string>();
                    item["client_dni"] = r[2].as<std::string>();
                    item["expires_at"] = r[3].as<std::string>();
                    item["revoked_at"] = r[4].as<std::string>();
                    item["last_accessed_at"] = r[5].as<std::string>();
                    item["access_count"] = r[6].as<long long>();
                    item["created_at"] = r[7].as<std::string>();
                    item["active"] = r[8].as<bool>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["count"] = static_cast<long long>(items.size());
                res["magic_links"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases/magic-links", ex, ctx.cfg.is_prod, "No se pudieron listar enlaces de cliente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/magic-links").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            auto body = crow::json::load(req.body);
            const std::string client_name = trim_copy(json_opt_string(body, "client_name").value_or("Cliente"));
            if (client_name.empty() || client_name.size() > 120) {
                return json_error(400, "client_name debe tener entre 1 y 120 caracteres");
            }

            std::string client_dni;
            if (body && body.has("client_dni")) {
                const auto dni_opt = json_opt_string(body, "client_dni");
                if (!dni_opt) return json_error(400, "client_dni debe ser texto");
                const auto norm = normalize_dni(*dni_opt);
                if (!norm) {
                    return json_error(400, "El DNI del cliente debe contener entre 7 y 8 numeros");
                }
                client_dni = *norm;
            }

            int hours = 72;
            if (const auto h = json_opt_int(body, "hours"); h && *h > 0) {
                hours = static_cast<int>(std::clamp<long long>(*h, 1, 720));
            }

            const auto status_note_opt = json_opt_string(body, "client_status_note");
            const auto send_email_opt = json_opt_string(body, "send_to_email");
            const std::string send_email = send_email_opt ? to_lower_copy(trim_copy(*send_email_opt)) : "";
            if (!send_email.empty() && extract_email_domain(send_email).empty()) {
                return json_error(400, "Formato de correo send_to_email invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (!can_write_case(resolve_case_access(tx, case_id, claims->user_id))) {
                    return json_error(403, "No tenes permiso para generar enlaces de cliente en este expediente");
                }

                auto case_info = tx.exec_params(
                    "SELECT c.title, t.name FROM cases c JOIN tenants t ON t.id = c.tenant_id WHERE c.id = $1::uuid",
                    case_id
                );
                if (case_info.empty()) {
                    return json_error(404, "Expediente no encontrado");
                }
                const std::string case_title = case_info[0][0].as<std::string>();
                const std::string tenant_name = case_info[0][1].as<std::string>();

                if (status_note_opt) {
                    const std::string note = trim_copy(*status_note_opt);
                    if (!note.empty() && note.size() <= 500) {
                        tx.exec_params("UPDATE cases SET client_status_note = $1 WHERE id = $2::uuid", note, case_id);
                    }
                }

                const std::string raw_token = generate_random_hex(32);
                const std::string token_hash = boveda::crypto::sha256_hex(raw_token);

                auto inserted = tx.exec_params1(
                    "INSERT INTO case_magic_links ("
                    "  tenant_id, case_id, created_by, token_hash, client_name, client_dni, expires_at"
                    ") VALUES ("
                    "  $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, now() + make_interval(hours => $7::int)"
                    ") RETURNING id::text, expires_at::text",
                    claims->tenant_id, case_id, claims->user_id, token_hash, client_name, client_dni, hours
                );

                const std::string link_id = inserted[0].as<std::string>();
                const std::string expires_at = inserted[1].as<std::string>();
                const std::string portal_url = ctx.cfg.frontend_url + "/?portal=" + raw_token;

                if (!send_email.empty()) {
                    const std::string mail_body =
                        "Hola " + client_name + ",\r\n\r\n" +
                        tenant_name + " compartio el estado y la documentacion autorizada de tu expediente (" + case_title + ").\r\n"
                        "Podes ingresar sin contrasena desde el siguiente enlace seguro (valido hasta " + expires_at + "):\r\n" +
                        portal_url + "\r\n";
                    boveda::mailer::send_mail(
                        ctx.cfg.smtp_cfg,
                        send_email,
                        "[Lacre] Acceso seguro a tu expediente - " + tenant_name,
                        mail_body
                    );
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "portal.link_created", "magic_link", link_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = link_id;
                res["case_id"] = case_id;
                res["client_name"] = client_name;
                res["client_dni"] = client_dni;
                res["token"] = raw_token;
                res["portal_url"] = portal_url;
                res["expires_at"] = expires_at;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /cases/magic-links", ex, ctx.cfg.is_prod, "No se pudo crear el enlace para cliente");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/magic-links/<string>").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req, const std::string& case_id, const std::string& link_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id) || !is_valid_uuid(link_id)) {
                return json_error(400, "Identificador UUID invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                if (!can_write_case(resolve_case_access(tx, case_id, claims->user_id))) {
                    return json_error(403, "No tenes permiso para revocar enlaces en este expediente");
                }

                auto updated = tx.exec_params(
                    "UPDATE case_magic_links SET revoked_at = now() "
                    "WHERE id = $1::uuid AND case_id = $2::uuid AND revoked_at IS NULL "
                    "RETURNING id::text",
                    link_id, case_id
                );
                if (updated.empty()) {
                    return json_error(404, "Enlace no encontrado o ya revocado");
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "portal.link_revoked", "magic_link", link_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = link_id;
                res["revoked"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /cases/magic-links", ex, ctx.cfg.is_prod, "No se pudo revocar el enlace");
            }
        }
    );

    CROW_ROUTE(app, "/portal/<string>").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& raw_token) {
            if (!ctx.portal_limiter.allow("portal:" + extract_client_ip(req))) {
                return json_error(429, "Demasiadas consultas al portal. Intenta nuevamente en unos minutos.");
            }
            const std::string token = trim_copy(raw_token);
            if (token.size() < 32 || token.size() > 128) {
                return json_error(404, "Enlace invalido, revocado o expirado");
            }

            try {
                const std::string token_hash = boveda::crypto::sha256_hex(token);
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);

                auto link_rows = tx.exec_params(
                    "SELECT link_id::text, tenant_id::text, case_id::text, "
                    "       COALESCE(client_name, ''), COALESCE(client_dni, ''), expires_at::text "
                    "FROM resolve_magic_link_by_hash($1)",
                    token_hash
                );
                if (link_rows.empty()) {
                    return json_error(404, "Enlace invalido, revocado o expirado");
                }

                const std::string link_id = link_rows[0][0].as<std::string>();
                const std::string tenant_id = link_rows[0][1].as<std::string>();
                const std::string case_id = link_rows[0][2].as<std::string>();
                const std::string client_name = link_rows[0][3].as<std::string>();
                const std::string expires_at = link_rows[0][5].as<std::string>();

                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);
                tx.exec_params(
                    "UPDATE case_magic_links SET last_accessed_at = now(), access_count = access_count + 1 "
                    "WHERE id = $1::uuid",
                    link_id
                );

                auto case_rows = tx.exec_params(
                    "SELECT c.title, COALESCE(c.reference_code, ''), c.status, "
                    "       COALESCE(c.client_status_note, 'En tramite'), COALESCE(t.name, '') "
                    "FROM cases c JOIN tenants t ON t.id = c.tenant_id "
                    "WHERE c.id = $1::uuid",
                    case_id
                );
                if (case_rows.empty()) {
                    return json_error(404, "Expediente no disponible");
                }

                auto doc_rows = tx.exec_params(
                    "SELECT id::text, COALESCE(filename, 'documento.bin'), "
                    "       COALESCE(mime_type, 'application/octet-stream'), COALESCE(size_bytes, 0), "
                    "       created_at::text "
                    "FROM documents "
                    "WHERE case_id = $1::uuid AND client_visible = true "
                    "ORDER BY created_at DESC",
                    case_id
                );

                append_audit_event(tx, tenant_id, "", "portal.accessed", "magic_link", link_id);
                tx.commit();

                std::vector<crow::json::wvalue> docs;
                docs.reserve(doc_rows.size());
                for (const auto& d : doc_rows) {
                    crow::json::wvalue item;
                    item["id"] = d[0].as<std::string>();
                    item["filename"] = d[1].as<std::string>();
                    item["mime_type"] = d[2].as<std::string>();
                    item["size_bytes"] = d[3].as<long long>();
                    item["created_at"] = d[4].as<std::string>();
                    docs.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["tenant_name"] = case_rows[0][4].as<std::string>();
                res["client_name"] = client_name;
                res["expires_at"] = expires_at;
                res["case"]["title"] = case_rows[0][0].as<std::string>();
                res["case"]["reference_code"] = case_rows[0][1].as<std::string>();
                res["case"]["status"] = case_rows[0][2].as<std::string>();
                res["case"]["client_status_note"] = case_rows[0][3].as<std::string>();
                res["count"] = static_cast<long long>(docs.size());
                res["documents"] = std::move(docs);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /portal", ex, ctx.cfg.is_prod, "No se pudo abrir el portal del cliente");
            }
        }
    );

    CROW_ROUTE(app, "/portal/<string>/documents/<string>").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& raw_token, const std::string& doc_id) {
            if (!ctx.portal_limiter.allow("portal_dl:" + extract_client_ip(req))) {
                return json_error(429, "Demasiadas descargas. Espera unos minutos.");
            }
            const std::string token = trim_copy(raw_token);
            if (token.size() < 32 || token.size() > 128 || !is_valid_uuid(doc_id)) {
                return json_error(404, "Documento o enlace invalido");
            }

            try {
                const std::string token_hash = boveda::crypto::sha256_hex(token);
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);

                auto link_rows = tx.exec_params(
                    "SELECT link_id::text, tenant_id::text, case_id::text, "
                    "       COALESCE(client_name, ''), COALESCE(client_dni, '') "
                    "FROM resolve_magic_link_by_hash($1)",
                    token_hash
                );
                if (link_rows.empty()) {
                    return json_error(404, "Enlace invalido, revocado o expirado");
                }

                const std::string tenant_id = link_rows[0][1].as<std::string>();
                const std::string case_id = link_rows[0][2].as<std::string>();
                const std::string client_name = link_rows[0][3].as<std::string>();
                const std::string client_dni = link_rows[0][4].as<std::string>();

                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT COALESCE(d.filename, 'documento.bin'), COALESCE(d.mime_type, 'application/octet-stream'), "
                    "       COALESCE(d.sha256_plaintext, ''), COALESCE(d.wrapped_dek, ''), COALESCE(d.dek_nonce, ''), "
                    "       COALESCE(d.dek_tag, ''), COALESCE(d.doc_nonce, ''), COALESCE(d.doc_tag, ''), COALESCE(t.name, '') "
                    "FROM documents d "
                    "JOIN tenants t ON t.id = d.tenant_id "
                    "WHERE d.id = $1::uuid AND d.case_id = $2::uuid AND d.client_visible = true",
                    doc_id, case_id
                );
                if (rows.empty()) {
                    return json_error(404, "Documento no habilitado para vista de cliente");
                }

                const auto& r = rows[0];
                const std::string filename = r[0].as<std::string>();
                const std::string mime_type = r[1].as<std::string>();
                const std::string expected_sha256 = r[2].as<std::string>();
                const std::string wrapped_dek = r[3].as<std::string>();
                const std::string dek_nonce = r[4].as<std::string>();
                const std::string dek_tag = r[5].as<std::string>();
                const std::string doc_nonce = r[6].as<std::string>();
                const std::string doc_tag = r[7].as<std::string>();
                const std::string tenant_name = r[8].as<std::string>();

                if (wrapped_dek.empty() || dek_nonce.empty() || dek_tag.empty() || doc_nonce.empty() || doc_tag.empty()) {
                    return json_error(500, "Metadatos criptograficos incompletos para este documento");
                }

                const fs::path blob_path = ctx.cfg.vault_dir / tenant_id / (doc_id + ".enc");
                std::ifstream in(blob_path, std::ios::binary | std::ios::ate);
                if (!in) {
                    return json_error(500, "Blob cifrado ausente en disco");
                }
                const auto size = in.tellg();
                if (size < 0) {
                    return json_error(500, "No se pudo leer el tamano del blob cifrado");
                }
                in.seekg(0, std::ios::beg);
                std::vector<unsigned char> ciphertext(static_cast<std::size_t>(size));
                if (size > 0) {
                    in.read(reinterpret_cast<char*>(ciphertext.data()), size);
                    if (!in) {
                        return json_error(500, "Error leyendo el blob cifrado desde disco");
                    }
                }

                const std::string aad = tenant_id + "|" + case_id;
                const auto plaintext = boveda::crypto::envelope_decrypt(
                    ctx.cfg.master_key, ciphertext, doc_nonce, doc_tag, wrapped_dek, dek_nonce, dek_tag, aad
                );

                const std::string actual_sha256 = boveda::crypto::sha256_hex(
                    std::string_view(reinterpret_cast<const char*>(plaintext.data()), plaintext.size())
                );
                if (!expected_sha256.empty() && actual_sha256 != expected_sha256) {
                    return json_error(500, "Fallo de integridad SHA-256 tras descifrado");
                }

                append_audit_event(tx, tenant_id, "", "portal.document_downloaded", "document", doc_id);
                tx.commit();

                const std::string actor_label = client_name.empty() ? "Cliente Portal" : ("Cliente: " + client_name);
                bool watermarked = false;
                const std::vector<unsigned char>* delivery_bytes = &plaintext;
                std::optional<std::vector<unsigned char>> stamped_pdf;
                if (is_pdf_bytes(plaintext)) {
                    stamped_pdf = apply_pdf_watermark(ctx.cfg.wm_cfg, plaintext, tenant_name, actor_label, doc_id, client_dni);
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
                return handle_exception(400, "GET /portal/documents", ex, ctx.cfg.is_prod, "No se pudo descargar el documento");
            }
        }
    );
}

// =========================================================================
// RUTAS: DOCUMENTOS CIFRADOS (AES-256-GCM + MARCA DE AGUA PDF + ATOMIC WRITE)
// =========================================================================

static void register_document_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                const std::string access = resolve_case_access(tx, case_id, claims->user_id);
                if (access == "none") {
                    return json_error(403, "No tenes permiso para acceder a este expediente");
                }

                auto rows = tx.exec_params(
                    "SELECT d.id::text, COALESCE(d.filename, 'documento.bin'), "
                    "       COALESCE(d.mime_type, 'application/octet-stream'), COALESCE(d.size_bytes, 0), "
                    "       COALESCE(d.sha256_plaintext, ''), d.created_at::text, "
                    "       COALESCE(d.uploaded_by::text, ''), COALESCE(u.email, ''), COALESCE(u.full_name, ''), "
                    "       COALESCE(d.client_visible, false) "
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
                    item["client_visible"] = r[9].as<bool>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["case_id"] = case_id;
                res["access_level"] = access;
                res["count"] = static_cast<long long>(items.size());
                res["documents"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /cases/documents", ex, ctx.cfg.is_prod, "No se pudieron listar documentos");
            }
        }
    );

    CROW_ROUTE(app, "/cases/<string>/documents").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }
            if (req.body.empty()) {
                return json_error(400, "El cuerpo del documento esta vacio");
            }
            if (req.body.size() > ctx.cfg.max_upload_bytes) {
                return json_error(413, "El documento supera el limite maximo permitido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            const std::string filename = sanitize_stored_filename(req.get_header_value("X-Filename"));
            std::string mime_type = trim_copy(req.get_header_value("Content-Type"));
            if (mime_type.empty()) mime_type = "application/octet-stream";

            fs::path tmp_path;
            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                const std::string access = resolve_case_access(tx, case_id, actor_id);
                if (!can_write_case(access)) {
                    return json_error(403, "Solo propietarios, editores o modo emergencia pueden subir documentos");
                }

                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = tenant_id + "|" + case_id;
                const auto sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, req.body, aad);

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
                const fs::path tenant_dir = ctx.cfg.vault_dir / tenant_id;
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
                res["client_visible"] = false;
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                if (!tmp_path.empty()) {
                    std::error_code ec;
                    fs::remove(tmp_path, ec);
                }
                return handle_exception(400, "POST /cases/documents", ex, ctx.cfg.is_prod, "No se pudo subir el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>/visibility").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto vis_opt = json_opt_bool(body, "client_visible");
            if (!vis_opt) {
                return json_error(400, "Envia client_visible como booleano (true/false)");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT case_id::text, COALESCE(uploaded_by::text, '') FROM documents WHERE id = $1::uuid",
                    doc_id
                );
                if (rows.empty()) {
                    return json_error(404, "Documento no encontrado");
                }

                const std::string case_id = rows[0][0].as<std::string>();
                const std::string uploaded_by = rows[0][1].as<std::string>();
                const std::string access = resolve_case_access(tx, case_id, claims->user_id);

                const bool allowed = (access == "owner") ||
                                     (can_write_case(access) && uploaded_by == claims->user_id);
                if (!allowed) {
                    return json_error(403, "No tenes permiso para cambiar la visibilidad de este documento");
                }

                tx.exec_params(
                    "UPDATE documents SET client_visible = $1 WHERE id = $2::uuid",
                    *vis_opt, doc_id
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "document.visibility_updated", "document", doc_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["client_visible"] = *vis_opt;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "PATCH /documents/visibility", ex, ctx.cfg.is_prod, "No se pudo actualizar visibilidad");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT d.case_id::text, COALESCE(d.filename, 'documento.bin'), "
                    "       COALESCE(d.mime_type, 'application/octet-stream'), COALESCE(d.sha256_plaintext, ''), "
                    "       COALESCE(d.wrapped_dek, ''), COALESCE(d.dek_nonce, ''), COALESCE(d.dek_tag, ''), "
                    "       COALESCE(d.doc_nonce, ''), COALESCE(d.doc_tag, ''), COALESCE(t.name, '') "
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
                    "SELECT COALESCE(email, ''), COALESCE(full_name, ''), COALESCE(dni, '') FROM users WHERE id = $1::uuid",
                    actor_id
                );
                const std::string actor_email = actor_row[0].as<std::string>();
                const std::string actor_name = actor_row[1].as<std::string>();
                const std::string actor_dni = actor_row[2].as<std::string>();
                const std::string actor_label = actor_name.empty() ? actor_email : (actor_name + " (" + actor_email + ")");

                const std::string filename = r[1].as<std::string>();
                const std::string mime_type = r[2].as<std::string>();
                const std::string expected_sha256 = r[3].as<std::string>();
                const std::string wrapped_dek = r[4].as<std::string>();
                const std::string dek_nonce = r[5].as<std::string>();
                const std::string dek_tag = r[6].as<std::string>();
                const std::string doc_nonce = r[7].as<std::string>();
                const std::string doc_tag = r[8].as<std::string>();
                const std::string tenant_name = r[9].as<std::string>();

                if (wrapped_dek.empty() || dek_nonce.empty() || dek_tag.empty() || doc_nonce.empty() || doc_tag.empty()) {
                    return json_error(500, "Metadatos criptograficos incompletos para este documento");
                }

                const fs::path blob_path = ctx.cfg.vault_dir / tenant_id / (doc_id + ".enc");
                std::ifstream in(blob_path, std::ios::binary | std::ios::ate);
                if (!in) {
                    return json_error(500, "Blob cifrado ausente en disco");
                }
                const auto size = in.tellg();
                if (size < 0) {
                    return json_error(500, "No se pudo leer el tamano del blob cifrado");
                }
                in.seekg(0, std::ios::beg);
                std::vector<unsigned char> ciphertext(static_cast<std::size_t>(size));
                if (size > 0) {
                    in.read(reinterpret_cast<char*>(ciphertext.data()), size);
                    if (!in) {
                        return json_error(500, "Error leyendo el blob cifrado desde disco");
                    }
                }

                const std::string aad = tenant_id + "|" + case_id;
                const auto plaintext = boveda::crypto::envelope_decrypt(
                    ctx.cfg.master_key,
                    ciphertext,
                    doc_nonce,
                    doc_tag,
                    wrapped_dek,
                    dek_nonce,
                    dek_tag,
                    aad
                );

                const std::string actual_sha256 = boveda::crypto::sha256_hex(
                    std::string_view(reinterpret_cast<const char*>(plaintext.data()), plaintext.size())
                );
                if (!expected_sha256.empty() && actual_sha256 != expected_sha256) {
                    return json_error(500, "Fallo de integridad SHA-256 tras descifrado");
                }

                append_audit_event(tx, tenant_id, actor_id, "document.downloaded", "document", doc_id);
                tx.commit();

                bool watermarked = false;
                const std::vector<unsigned char>* delivery_bytes = &plaintext;
                std::optional<std::vector<unsigned char>> stamped_pdf;

                if (is_pdf_bytes(plaintext)) {
                    stamped_pdf = apply_pdf_watermark(ctx.cfg.wm_cfg, plaintext, tenant_name, actor_label, doc_id, actor_dni);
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
                return handle_exception(400, "GET /documents", ex, ctx.cfg.is_prod, "No se pudo descargar el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::PUT)(
        [&ctx](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }
            if (req.body.empty()) {
                return json_error(400, "El cuerpo del documento esta vacio");
            }
            if (req.body.size() > ctx.cfg.max_upload_bytes) {
                return json_error(413, "El documento supera el limite maximo permitido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            fs::path tmp_path;
            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                auto rows = tx.exec_params(
                    "SELECT case_id::text, COALESCE(uploaded_by::text, ''), "
                    "       COALESCE(filename, 'documento.bin'), COALESCE(mime_type, 'application/octet-stream') "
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

                const std::string raw_filename = req.get_header_value("X-Filename");
                const std::string filename = raw_filename.empty()
                    ? rows[0][2].as<std::string>()
                    : sanitize_stored_filename(raw_filename);

                std::string mime_type = trim_copy(req.get_header_value("Content-Type"));
                if (mime_type.empty()) mime_type = rows[0][3].as<std::string>();

                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = tenant_id + "|" + case_id;
                const auto sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, req.body, aad);

                tx.exec_params(
                    "UPDATE documents SET "
                    "  filename = $1, mime_type = $2, size_bytes = $3, sha256_plaintext = $4, "
                    "  wrapped_dek = $5, dek_nonce = $6, dek_tag = $7, doc_nonce = $8, doc_tag = $9 "
                    "WHERE id = $10::uuid",
                    filename, mime_type, static_cast<long long>(req.body.size()), sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex, doc_id
                );

                const fs::path tenant_dir = ctx.cfg.vault_dir / tenant_id;
                const fs::path blob_path = tenant_dir / (doc_id + ".enc");
                tmp_path = write_temp_blob(tenant_dir, doc_id, sealed.ciphertext.data(), sealed.ciphertext.size());

                append_audit_event(tx, tenant_id, actor_id, "document.updated", "document", doc_id);
                tx.commit();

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
                return handle_exception(400, "PUT /documents", ex, ctx.cfg.is_prod, "No se pudo actualizar el documento");
            }
        }
    );

    CROW_ROUTE(app, "/documents/<string>").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req, const std::string& doc_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(doc_id)) {
                return json_error(400, "doc_id invalido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                fs::remove(ctx.cfg.vault_dir / tenant_id / (doc_id + ".enc"), ec);

                crow::json::wvalue res;
                res["id"] = doc_id;
                res["deleted"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /documents", ex, ctx.cfg.is_prod, "No se pudo eliminar el documento");
            }
        }
    );
}

// =========================================================================
// RUTAS: PLANTILLAS DE ESCRITOS CIFRADAS CON VARIABLES (ITEM 18)
// =========================================================================

static void register_template_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/templates").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec(
                    "SELECT t.id::text, t.title, COALESCE(t.category, 'General'), "
                    "       COALESCE(t.created_by::text, ''), COALESCE(u.email, ''), COALESCE(u.full_name, ''), "
                    "       t.created_at::text, t.updated_at::text, "
                    "       COALESCE(t.format, 'text'), COALESCE(t.original_filename, '') "
                    "FROM document_templates t "
                    "LEFT JOIN users u ON u.id = t.created_by "
                    "ORDER BY t.updated_at DESC"
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    const std::string created_by = r[3].as<std::string>();
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["title"] = r[1].as<std::string>();
                    item["category"] = r[2].as<std::string>();
                    item["created_by"] = created_by;
                    item["created_by_email"] = r[4].as<std::string>();
                    item["created_by_name"] = r[5].as<std::string>();
                    item["created_at"] = r[6].as<std::string>();
                    item["updated_at"] = r[7].as<std::string>();
                    item["format"] = r[8].as<std::string>();
                    item["original_filename"] = r[9].as<std::string>();
                    item["can_edit"] = (claims->role == "admin" || created_by == claims->user_id);
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["templates"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /templates", ex, ctx.cfg.is_prod, "No se pudieron listar las plantillas");
            }
        }
    );

    CROW_ROUTE(app, "/templates").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            auto body = crow::json::load(req.body);
            const auto title_opt = json_opt_string(body, "title");
            const auto content_opt = json_opt_string(body, "content");
            if (!title_opt || !content_opt) {
                return json_error(400, "Faltan campos title o content validos");
            }

            const std::string title = trim_copy(*title_opt);
            const std::string raw_cat = trim_copy(json_opt_string(body, "category").value_or("General"));
            const std::string category = raw_cat.empty() ? "General" : raw_cat;
            const std::string& content = *content_opt;

            if (title.empty() || title.size() > 160) {
                return json_error(400, "El titulo debe tener entre 1 y 160 caracteres");
            }
            if (category.size() > 60) {
                return json_error(400, "La categoria no puede superar 60 caracteres");
            }
            if (content.empty() || content.size() > 524288) {
                return json_error(400, "El contenido de la plantilla debe tener entre 1 byte y 512 KB");
            }

            try {
                const std::string sha256_plain = boveda::crypto::sha256_hex(content);
                const std::string aad = claims->tenant_id + "|template";
                const auto sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, content, aad);
                const std::string ct_hex = bytes_to_hex(sealed.ciphertext);

                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto inserted = tx.exec_params1(
                    "INSERT INTO document_templates ("
                    "  tenant_id, created_by, title, category, sha256_plaintext, "
                    "  wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag, ciphertext_hex"
                    ") VALUES ("
                    "  $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11"
                    ") RETURNING id::text, created_at::text",
                    claims->tenant_id, claims->user_id, title, category, sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex, ct_hex
                );

                const std::string tpl_id = inserted[0].as<std::string>();
                append_audit_event(tx, claims->tenant_id, claims->user_id, "template.created", "template", tpl_id);
                tx.commit();

                crow::json::wvalue::list vars_json;
                for (const auto& v : extract_template_variables(content)) {
                    vars_json.push_back(v);
                }

                crow::json::wvalue res;
                res["id"] = tpl_id;
                res["title"] = title;
                res["category"] = category;
                res["variables"] = std::move(vars_json);
                res["created_at"] = inserted[1].as<std::string>();
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /templates", ex, ctx.cfg.is_prod, "No se pudo crear la plantilla");
            }
        }
    );

    CROW_ROUTE(app, "/templates/docx").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            const char* raw_title = req.url_params.get("title");
            const char* raw_cat = req.url_params.get("category");
            const std::string title = trim_copy(raw_title ? raw_title : "");
            const std::string cat_clean = trim_copy(raw_cat ? raw_cat : "");
            const std::string category = cat_clean.empty() ? "General" : cat_clean;
            const std::string raw_fname = req.get_header_value("X-Filename");
            const std::string orig_fname = sanitize_stored_filename(
                raw_fname.empty() ? (title + ".docx") : raw_fname
            );

            if (title.empty() || title.size() > 160) {
                return json_error(400, "El titulo debe tener entre 1 y 160 caracteres");
            }
            if (category.size() > 60) {
                return json_error(400, "La categoria no puede superar 60 caracteres");
            }
            if (req.body.empty() || req.body.size() > 15 * 1024 * 1024) {
                return json_error(400, "El archivo .docx debe tener entre 1 byte y 15 MB");
            }

            const auto inspected = run_docx_template_helper("inspect", req.body);
            if (!inspected.ok) {
                return json_error(400, inspected.error);
            }

            crow::json::wvalue::list vars_list;
            for (const auto& v : inspected.variables) vars_list.push_back(v);
            crow::json::wvalue vars_wval(vars_list);
            const std::string vars_json_str = inspected.variables.empty() ? "[]" : vars_wval.dump();

            try {
                const std::string sha256_plain = boveda::crypto::sha256_hex(req.body);
                const std::string aad = claims->tenant_id + "|template";
                const auto sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, req.body, aad);
                const std::string ct_hex = bytes_to_hex(sealed.ciphertext);

                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto inserted = tx.exec_params1(
                    "INSERT INTO document_templates ("
                    "  tenant_id, created_by, title, category, sha256_plaintext, "
                    "  wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag, ciphertext_hex, "
                    "  format, original_filename, mime_type, detected_variables"
                    ") VALUES ("
                    "  $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11, "
                    "  'docx', $12, 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', $13::jsonb"
                    ") RETURNING id::text, created_at::text",
                    claims->tenant_id, claims->user_id, title, category, sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex, ct_hex,
                    orig_fname, vars_json_str
                );

                const std::string tpl_id = inserted[0].as<std::string>();
                append_audit_event(tx, claims->tenant_id, claims->user_id, "template.created", "template", tpl_id);
                tx.commit();

                crow::json::wvalue::list out_vars;
                for (const auto& v : inspected.variables) out_vars.push_back(v);

                crow::json::wvalue res;
                res["id"] = tpl_id;
                res["title"] = title;
                res["category"] = category;
                res["format"] = "docx";
                res["original_filename"] = orig_fname;
                res["variables"] = std::move(out_vars);
                res["created_at"] = inserted[1].as<std::string>();
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /templates/docx", ex, ctx.cfg.is_prod, "No se pudo guardar la plantilla Word");
            }
        }
    );

    CROW_ROUTE(app, "/templates/<string>").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& tpl_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(tpl_id)) {
                return json_error(400, "template_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT title, COALESCE(category, 'General'), sha256_plaintext, "
                    "       wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag, ciphertext_hex, "
                    "       created_at::text, updated_at::text, COALESCE(created_by::text, ''), "
                    "       COALESCE(format, 'text'), COALESCE(original_filename, ''), "
                    "       COALESCE(detected_variables::text, '[]') "
                    "FROM document_templates WHERE id = $1::uuid",
                    tpl_id
                );
                tx.commit();

                if (rows.empty()) {
                    return json_error(404, "Plantilla no encontrada");
                }

                const auto& r = rows[0];
                const std::string tpl_format = r[12].as<std::string>();
                const std::string orig_filename = r[13].as<std::string>();
                const std::string detected_vars_str = r[14].as<std::string>();

                std::string content;
                crow::json::wvalue::list vars_json;

                if (tpl_format == "docx") {
                    auto parsed_vars = crow::json::load(detected_vars_str);
                    if (parsed_vars && parsed_vars.t() == crow::json::type::List) {
                        for (const auto& v : parsed_vars) {
                            if (v.t() == crow::json::type::String) {
                                vars_json.push_back(std::string(v.s()));
                            }
                        }
                    }
                } else {
                    const auto ct = hex_to_bytes(r[8].as<std::string>());
                    const std::string aad = claims->tenant_id + "|template";
                    const auto plain_bytes = boveda::crypto::envelope_decrypt(
                        ctx.cfg.master_key, ct,
                        r[6].as<std::string>(), r[7].as<std::string>(),
                        r[3].as<std::string>(), r[4].as<std::string>(), r[5].as<std::string>(),
                        aad
                    );
                    content.assign(reinterpret_cast<const char*>(plain_bytes.data()), plain_bytes.size());
                    if (boveda::crypto::sha256_hex(content) != r[2].as<std::string>()) {
                        return json_error(500, "Fallo de integridad SHA-256 al descifrar plantilla");
                    }
                    for (const auto& v : extract_template_variables(content)) {
                        vars_json.push_back(v);
                    }
                }

                const std::string created_by = r[11].as<std::string>();
                crow::json::wvalue res;
                res["id"] = tpl_id;
                res["title"] = r[0].as<std::string>();
                res["category"] = r[1].as<std::string>();
                res["format"] = tpl_format;
                res["original_filename"] = orig_filename;
                res["content"] = content;
                res["variables"] = std::move(vars_json);
                res["created_at"] = r[9].as<std::string>();
                res["updated_at"] = r[10].as<std::string>();
                res["can_edit"] = (claims->role == "admin" || created_by == claims->user_id);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "GET /templates/<id>", ex, ctx.cfg.is_prod, "No se pudo leer la plantilla");
            }
        }
    );

    CROW_ROUTE(app, "/templates/<string>").methods(crow::HTTPMethod::PUT)(
        [&ctx](const crow::request& req, const std::string& tpl_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(tpl_id)) {
                return json_error(400, "template_id invalido");
            }

            auto body = crow::json::load(req.body);
            const auto title_opt = json_opt_string(body, "title");
            const auto content_opt = json_opt_string(body, "content");
            if (!title_opt || !content_opt) {
                return json_error(400, "Faltan campos title o content validos");
            }

            const std::string title = trim_copy(*title_opt);
            const std::string raw_cat = trim_copy(json_opt_string(body, "category").value_or("General"));
            const std::string category = raw_cat.empty() ? "General" : raw_cat;
            const std::string& content = *content_opt;

            if (title.empty() || title.size() > 160 || category.size() > 60 || content.empty() || content.size() > 524288) {
                return json_error(400, "Titulo, categoria o contenido de plantilla fuera de limites");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto check = tx.exec_params(
                    "SELECT COALESCE(created_by::text, ''), COALESCE(format, 'text') "
                    "FROM document_templates WHERE id = $1::uuid",
                    tpl_id
                );
                if (check.empty()) {
                    return json_error(404, "Plantilla no encontrada");
                }
                if (check[0][1].as<std::string>() == "docx") {
                    return json_error(400, "Las plantillas Word (.docx) no se editan como texto; subi una nueva version");
                }
                if (claims->role != "admin" && check[0][0].as<std::string>() != claims->user_id) {
                    return json_error(403, "Solo el autor o un administrador puede editar esta plantilla");
                }

                const std::string sha256_plain = boveda::crypto::sha256_hex(content);
                const std::string aad = claims->tenant_id + "|template";
                const auto sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, content, aad);
                const std::string ct_hex = bytes_to_hex(sealed.ciphertext);

                tx.exec_params(
                    "UPDATE document_templates SET "
                    "  title = $1, category = $2, sha256_plaintext = $3, "
                    "  wrapped_dek = $4, dek_nonce = $5, dek_tag = $6, "
                    "  doc_nonce = $7, doc_tag = $8, ciphertext_hex = $9, updated_at = now() "
                    "WHERE id = $10::uuid",
                    title, category, sha256_plain,
                    sealed.wrapped_dek_hex, sealed.dek_nonce_hex, sealed.dek_tag_hex,
                    sealed.doc_nonce_hex, sealed.doc_tag_hex, ct_hex, tpl_id
                );
                append_audit_event(tx, claims->tenant_id, claims->user_id, "template.updated", "template", tpl_id);
                tx.commit();

                crow::json::wvalue::list vars_json;
                for (const auto& v : extract_template_variables(content)) {
                    vars_json.push_back(v);
                }

                crow::json::wvalue res;
                res["id"] = tpl_id;
                res["title"] = title;
                res["category"] = category;
                res["variables"] = std::move(vars_json);
                res["status"] = "ok";
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "PUT /templates/<id>", ex, ctx.cfg.is_prod, "No se pudo actualizar la plantilla");
            }
        }
    );

    CROW_ROUTE(app, "/templates/<string>").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req, const std::string& tpl_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(tpl_id)) {
                return json_error(400, "template_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto check = tx.exec_params(
                    "SELECT COALESCE(created_by::text, '') FROM document_templates WHERE id = $1::uuid",
                    tpl_id
                );
                if (check.empty()) {
                    return json_error(404, "Plantilla no encontrada");
                }
                if (claims->role != "admin" && check[0][0].as<std::string>() != claims->user_id) {
                    return json_error(403, "Solo el autor o un administrador puede eliminar esta plantilla");
                }

                tx.exec_params("DELETE FROM document_templates WHERE id = $1::uuid", tpl_id);
                append_audit_event(tx, claims->tenant_id, claims->user_id, "template.deleted", "template", tpl_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = tpl_id;
                res["deleted"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /templates/<id>", ex, ctx.cfg.is_prod, "No se pudo eliminar la plantilla");
            }
        }
    );

    CROW_ROUTE(app, "/templates/<string>/render").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& tpl_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(tpl_id)) {
                return json_error(400, "template_id invalido");
            }

            auto body = crow::json::load(req.body);
            const std::string case_id = trim_copy(json_opt_string(body, "case_id").value_or(""));
            if (!case_id.empty() && !is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }
            const bool save_to_case = json_opt_bool(body, "save_to_case").value_or(false);
            if (save_to_case && case_id.empty()) {
                return json_error(400, "Para guardar el escrito en la boveda debes indicar case_id");
            }

            const std::string output_format = to_lower_copy(
                trim_copy(json_opt_string(body, "output_format").value_or("docx"))
            );
            if (output_format != "docx" && output_format != "pdf") {
                return json_error(400, "output_format invalido (usa docx o pdf)");
            }

            fs::path tmp_path;
            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto tpl_rows = tx.exec_params(
                    "SELECT title, sha256_plaintext, wrapped_dek, dek_nonce, dek_tag, "
                    "       doc_nonce, doc_tag, ciphertext_hex, COALESCE(format, 'text') "
                    "FROM document_templates WHERE id = $1::uuid",
                    tpl_id
                );
                if (tpl_rows.empty()) {
                    return json_error(404, "Plantilla no encontrada");
                }

                const auto& r = tpl_rows[0];
                const std::string tpl_title = r[0].as<std::string>();
                const std::string tpl_format = r[8].as<std::string>();
                const auto ct = hex_to_bytes(r[7].as<std::string>());
                const std::string aad = claims->tenant_id + "|template";
                const auto plain_bytes = boveda::crypto::envelope_decrypt(
                    ctx.cfg.master_key, ct,
                    r[5].as<std::string>(), r[6].as<std::string>(),
                    r[2].as<std::string>(), r[3].as<std::string>(), r[4].as<std::string>(),
                    aad
                );
                const std::string content(reinterpret_cast<const char*>(plain_bytes.data()), plain_bytes.size());
                if (boveda::crypto::sha256_hex(content) != r[1].as<std::string>()) {
                    return json_error(500, "Fallo de integridad SHA-256 al descifrar plantilla");
                }

                std::unordered_map<std::string, std::string> vars;
                vars["fecha"] = local_date_dmy();
                vars["fecha_utc"] = utc_timestamp_now();

                auto user_row = tx.exec_params1(
                    "SELECT COALESCE(u.email, ''), COALESCE(u.full_name, ''), "
                    "       COALESCE(u.dni, ''), COALESCE(t.name, '') "
                    "FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1::uuid",
                    claims->user_id
                );
                const std::string u_email = user_row[0].as<std::string>();
                const std::string u_name = user_row[1].as<std::string>();
                const std::string u_dni = user_row[2].as<std::string>();
                vars["abogado"] = u_name.empty() ? u_email : u_name;
                vars["abogado_email"] = u_email;
                if (!u_dni.empty()) vars["abogado_dni"] = u_dni;
                const std::string tenant_name = user_row[3].as<std::string>();
                vars["estudio"] = tenant_name;

                std::string case_access;
                if (!case_id.empty()) {
                    case_access = resolve_case_access(tx, case_id, claims->user_id);
                    if (case_access == "none") {
                        return json_error(403, "No tenes permiso para acceder al expediente indicado");
                    }
                    auto case_row = tx.exec_params(
                        "SELECT title, COALESCE(reference_code, '') FROM cases WHERE id = $1::uuid",
                        case_id
                    );
                    if (!case_row.empty()) {
                        vars["caratula"] = case_row[0][0].as<std::string>();
                        vars["referencia"] = case_row[0][1].as<std::string>();
                    }

                    auto client_row = tx.exec_params(
                        "SELECT COALESCE(client_name, ''), COALESCE(client_dni, '') "
                        "FROM case_magic_links "
                        "WHERE case_id = $1::uuid AND revoked_at IS NULL "
                        "ORDER BY created_at DESC LIMIT 1",
                        case_id
                    );
                    if (!client_row.empty()) {
                        const std::string c_name = client_row[0][0].as<std::string>();
                        const std::string c_dni = client_row[0][1].as<std::string>();
                        if (!c_name.empty()) vars["cliente"] = c_name;
                        if (!c_dni.empty()) vars["dni"] = c_dni;
                    }
                }

                if (body && body.has("variables") && body["variables"].t() == crow::json::type::Object) {
                    for (const auto& kv : body["variables"]) {
                        const std::string k = to_lower_copy(trim_copy(kv.key()));
                        if (k.empty()) continue;
                        if (kv.t() == crow::json::type::String) {
                            const std::string val = std::string(kv.s());
                            if (!trim_copy(val).empty()) {
                                vars[k] = val;
                            }
                        } else if (kv.t() == crow::json::type::Number) {
                            try {
                                vars[k] = std::to_string(kv.i());
                            } catch (...) {
                                std::ostringstream oss;
                                oss << kv.d();
                                vars[k] = oss.str();
                            }
                        }
                    }
                }

                std::vector<std::string> unresolved;
                std::string rendered;
                const bool is_docx = (tpl_format == "docx");
                const bool want_pdf = is_docx && (output_format == "pdf");

                if (is_docx) {
                    const auto docx_res = run_docx_template_helper("render", content, vars);
                    if (!docx_res.ok) {
                        return json_error(400, docx_res.error);
                    }
                    rendered = docx_res.rendered_bytes;
                    unresolved = docx_res.unresolved;

                    if (want_pdf) {
                        const auto pdf_opt = convert_docx_to_pdf(rendered);
                        if (!pdf_opt.has_value()) {
                            return json_error(500, "No se pudo convertir el documento Word a PDF");
                        }
                        rendered.assign(reinterpret_cast<const char*>(pdf_opt->data()), pdf_opt->size());
                    }
                } else {
                    rendered = render_template_text(content, vars, unresolved);
                }

                if (rendered.size() > ctx.cfg.max_upload_bytes) {
                    return json_error(413, "El escrito generado supera el limite maximo permitido");
                }

                const std::string default_ext = want_pdf ? ".pdf" : (is_docx ? ".docx" : ".txt");
                const std::string raw_fname = json_opt_string(body, "filename").value_or(tpl_title + default_ext);
                std::string filename = sanitize_stored_filename(raw_fname);
                if (want_pdf) {
                    if (filename.size() >= 5 && to_lower_copy(filename.substr(filename.size() - 5)) == ".docx") {
                        filename = filename.substr(0, filename.size() - 5) + ".pdf";
                    } else if (filename.size() < 4 || to_lower_copy(filename.substr(filename.size() - 4)) != ".pdf") {
                        filename += ".pdf";
                    }
                } else if (is_docx && (filename.size() < 5 || to_lower_copy(filename.substr(filename.size() - 5)) != ".docx")) {
                    filename += ".docx";
                }

                std::string saved_doc_id;
                fs::path final_blob_path;
                if (save_to_case) {
                    if (!can_write_case(case_access)) {
                        return json_error(403, "No tenes permiso de escritura para guardar escritos en este expediente");
                    }
                    const std::string doc_sha256 = boveda::crypto::sha256_hex(rendered);
                    const std::string doc_aad = claims->tenant_id + "|" + case_id;
                    const auto doc_sealed = boveda::crypto::envelope_encrypt(ctx.cfg.master_key, rendered, doc_aad);
                    const std::string doc_mime = want_pdf
                        ? "application/pdf"
                        : (is_docx
                            ? "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                            : "text/plain; charset=utf-8");

                    auto ins = tx.exec_params1(
                        "INSERT INTO documents ("
                        "  tenant_id, case_id, uploaded_by, filename, mime_type, size_bytes, sha256_plaintext, "
                        "  wrapped_dek, dek_nonce, dek_tag, doc_nonce, doc_tag"
                        ") VALUES ("
                        "  $1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12"
                        ") RETURNING id::text",
                        claims->tenant_id, case_id, claims->user_id, filename, doc_mime,
                        static_cast<long long>(rendered.size()), doc_sha256,
                        doc_sealed.wrapped_dek_hex, doc_sealed.dek_nonce_hex, doc_sealed.dek_tag_hex,
                        doc_sealed.doc_nonce_hex, doc_sealed.doc_tag_hex
                    );
                    saved_doc_id = ins[0].as<std::string>();
                    const fs::path tenant_dir = ctx.cfg.vault_dir / claims->tenant_id;
                    final_blob_path = tenant_dir / (saved_doc_id + ".enc");
                    tmp_path = write_temp_blob(tenant_dir, saved_doc_id, doc_sealed.ciphertext.data(), doc_sealed.ciphertext.size());
                    append_audit_event(tx, claims->tenant_id, claims->user_id, "document.uploaded", "document", saved_doc_id);
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "template.rendered", "template", tpl_id);
                tx.commit();

                if (!tmp_path.empty()) {
                    fs::rename(tmp_path, final_blob_path);
                    tmp_path.clear();
                }

                if (is_docx) {
                    bool watermarked = false;
                    if (want_pdf) {
                        const std::vector<unsigned char> pdf_vec(rendered.begin(), rendered.end());
                        const std::string actor_label = u_name.empty() ? u_email : u_name;
                        const std::string ref_id = saved_doc_id.empty() ? tpl_id : saved_doc_id;
                        auto stamped = apply_pdf_watermark(ctx.cfg.wm_cfg, pdf_vec, tenant_name, actor_label, ref_id, u_dni);
                        if (stamped.has_value()) {
                            rendered.assign(reinterpret_cast<const char*>(stamped->data()), stamped->size());
                            watermarked = true;
                        }
                    }

                    crow::response resp(200);
                    resp.body = std::move(rendered);
                    resp.set_header("Content-Type", want_pdf
                        ? "application/pdf"
                        : "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
                    resp.set_header("Content-Disposition", "attachment; filename=\"" + sanitize_filename_header(filename) + "\"");
                    resp.set_header("X-Template-Format", want_pdf ? "pdf" : "docx");
                    resp.set_header("X-Document-Watermarked", watermarked ? "true" : "false");
                    if (!saved_doc_id.empty()) {
                        resp.set_header("X-Saved-Document-Id", saved_doc_id);
                    }
                    if (!unresolved.empty()) {
                        std::string joined;
                        for (std::size_t i = 0; i < unresolved.size(); ++i) {
                            if (i > 0) joined += ",";
                            joined += unresolved[i];
                        }
                        resp.set_header("X-Unresolved-Variables", joined);
                    }
                    resp.set_header(
                        "Access-Control-Expose-Headers",
                        "Content-Disposition, X-Template-Format, X-Document-Watermarked, X-Saved-Document-Id, X-Unresolved-Variables"
                    );
                    resp.set_header("Cache-Control", "no-store");
                    return resp;
                }

                crow::json::wvalue::list unres_json;
                for (const auto& u : unresolved) unres_json.push_back(u);

                crow::json::wvalue res;
                res["template_id"] = tpl_id;
                res["title"] = tpl_title;
                res["format"] = "text";
                res["rendered_text"] = rendered;
                res["unresolved_variables"] = std::move(unres_json);
                if (!saved_doc_id.empty()) {
                    res["saved_document_id"] = saved_doc_id;
                }
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                if (!tmp_path.empty()) {
                    std::error_code ec;
                    fs::remove(tmp_path, ec);
                }
                return handle_exception(400, "POST /templates/render", ex, ctx.cfg.is_prod, "No se pudo generar el escrito desde la plantilla");
            }
        }
    );
}

// === FIN TANDA 3 (pegar Tanda 4 justo debajo de esta linea) ===
// =========================================================================
// RUTAS: AUDITORIA SHA-256
// =========================================================================

static void register_audit_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/audit/verify").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Permisos insuficientes: se requiere rol admin");
            }
            const std::string& tenant_id = claims->tenant_id;

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "GET /audit/verify", ex, ctx.cfg.is_prod, "No se pudo verificar la cadena de auditoria");
            }
        }
    );

    CROW_ROUTE(app, "/audit/logs").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                    "             CASE WHEN inv.id IS NOT NULL THEN 'Invitacion a ' || inv.email END "
                    "           WHEN 'case' THEN "
                    "             CASE WHEN c.id IS NOT NULL THEN "
                    "               c.title || CASE WHEN COALESCE(c.reference_code, '') <> '' THEN ' · ' || c.reference_code ELSE '' END "
                    "             END "
                    "           WHEN 'document' THEN "
                    "             CASE WHEN d.id IS NOT NULL "
                    "                  THEN COALESCE(d.filename, 'documento.bin') || COALESCE(' — ' || dc.title, '') "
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
                    "           WHEN 'magic_link' THEN "
                    "             CASE WHEN ml.id IS NOT NULL THEN "
                    "               'Portal ' || COALESCE(NULLIF(ml.client_name, ''), 'Cliente') || COALESCE(' — ' || mlc.title, '') "
                    "             END "
                    "           WHEN 'template' THEN "
                    "             COALESCE(tpl.title, 'Plantilla eliminada') "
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
                    "LEFT JOIN case_magic_links ml ON a.target_type = 'magic_link' AND ml.id::text = a.target_id "
                    "LEFT JOIN cases mlc ON mlc.id = ml.case_id "
                    "LEFT JOIN document_templates tpl ON a.target_type = 'template' AND tpl.id::text = a.target_id "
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
                return handle_exception(400, "GET /audit/logs", ex, ctx.cfg.is_prod, "No se pudo consultar el historial de auditoria");
            }
        }
    );
}

// =========================================================================
// RUTAS: PLAZOS PROCESALES (FILTRADOS POR ETHICAL WALL)
// =========================================================================

static void register_deadline_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases/<string>/deadlines").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "POST /cases/deadlines", ex, ctx.cfg.is_prod, "No se pudo agendar el plazo");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "GET /deadlines", ex, ctx.cfg.is_prod, "No se pudieron consultar los plazos");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines/<string>/complete").methods(crow::HTTPMethod::PATCH)(
        [&ctx](const crow::request& req, const std::string& deadline_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(deadline_id)) {
                return json_error(400, "deadline_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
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
                return handle_exception(400, "PATCH /deadlines/complete", ex, ctx.cfg.is_prod, "No se pudo completar el plazo");
            }
        }
    );

    CROW_ROUTE(app, "/deadlines/dispatch-alerts").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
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
                pqxx::connection conn(ctx.cfg.conn_str);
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
                            ctx.cfg.conn_str,
                            ctx.cfg.smtp_cfg,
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
                return handle_exception(500, "POST /deadlines/dispatch-alerts", ex, ctx.cfg.is_prod, "No se pudieron despachar las alertas");
            }
        }
    );
}

// =========================================================================
// ENTRYPOINT
// =========================================================================

int main() {
    std::optional<AppConfig> cfg_opt;
    try {
        cfg_opt = load_config();
    } catch (const std::exception& ex) {
        std::cerr << "[FATAL] Error cargando configuracion de entorno: " << ex.what() << "\n";
        return 1;
    }
    if (!cfg_opt) {
        return 1;
    }

    AppContext ctx(std::move(*cfg_opt));

    CrowApp app;
    auto& cors = app.get_middleware<crow::CORSHandler>();
    cors.global()
        .origin(ctx.cfg.cors_origin)
        .headers("Authorization", "Content-Type", "X-Filename")
        .methods(
            crow::HTTPMethod::GET,
            crow::HTTPMethod::POST,
            crow::HTTPMethod::PUT,
            crow::HTTPMethod::PATCH,
            crow::HTTPMethod::DELETE,
            crow::HTTPMethod::OPTIONS
        );

    register_health_and_auth_routes(app, ctx);
    register_account_and_team_routes(app, ctx);
    register_case_routes(app, ctx);
    register_portal_routes(app, ctx);
    register_document_routes(app, ctx);
    register_template_routes(app, ctx);
    register_audit_routes(app, ctx);
    register_deadline_routes(app, ctx);

    std::atomic<bool> stop_worker{false};
    std::mutex worker_mtx;
    std::condition_variable worker_cv;

    std::thread alert_worker([&]() {
        std::cout << "[WORKER] Vigilante de plazos iniciado (cada " << ctx.cfg.worker_interval_sec
                  << "s, ventana " << ctx.cfg.worker_window_hours << "h)\n";
        while (!stop_worker.load()) {
            try {
                const long long sent = run_alert_worker_cycle(
                    ctx.cfg.conn_str, ctx.cfg.smtp_cfg, ctx.cfg.worker_window_hours
                );
                if (sent > 0) {
                    std::cout << "[WORKER] Despachadas " << sent << " alerta(s) automaticas.\n";
                }
            } catch (const std::exception& ex) {
                std::cerr << "[WORKER][ERROR] Ciclo fallido: " << ex.what() << "\n";
            }

            std::unique_lock<std::mutex> lock(worker_mtx);
            worker_cv.wait_for(
                lock,
                std::chrono::seconds(ctx.cfg.worker_interval_sec),
                [&]() { return stop_worker.load(); }
            );
        }
        std::cout << "[WORKER] Vigilante de plazos detenido limpiamente.\n";
    });

    struct WorkerGuard {
        std::atomic<bool>& stop;
        std::condition_variable& cv;
        std::thread& worker;
        ~WorkerGuard() {
            stop.store(true);
            cv.notify_all();
            if (worker.joinable()) {
                worker.join();
            }
        }
    } worker_guard{stop_worker, worker_cv, alert_worker};

    try {
        std::cout << "Lacre backend escuchando en http://0.0.0.0:" << ctx.cfg.port << "\n";
        app.port(static_cast<std::uint16_t>(ctx.cfg.port)).multithreaded().run();
    } catch (const std::exception& ex) {
        std::cerr << "[FATAL] Error ejecutando servidor HTTP: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}