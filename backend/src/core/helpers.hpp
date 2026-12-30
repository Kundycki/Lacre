// TODO: declarar helpers compartidos (json_error, handle_exception, require_auth, append_audit_event, resolve_case_access, validadores).
// No agregar este header a target_sources en CMakeLists.txt.

#pragma once

#include "core/app_context.hpp"

#include <crow.h>
#include <filesystem>
#include <optional>
#include <pqxx/pqxx>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

std::string get_env_or(const char* name, const std::string& fallback);
std::string trim_copy(const std::string& s);
std::string to_lower_copy(std::string s);
bool is_valid_uuid(const std::string& s);
std::optional<std::string> normalize_dni(const std::string& raw);

std::optional<std::string> json_opt_string(const crow::json::rvalue& body, const char* key);
std::optional<long long> json_opt_int(const crow::json::rvalue& body, const char* key);
std::optional<bool> json_opt_bool(const crow::json::rvalue& body, const char* key);

crow::response json_error(int status, const std::string& message);
crow::response handle_exception(
    int status,
    const char* context,
    const std::exception& ex,
    bool is_prod,
    const std::string& public_msg = "No se pudo completar la operacion"
);

std::string bytes_to_hex(const std::vector<unsigned char>& buf);
std::vector<unsigned char> hex_to_bytes(const std::string& hex);
std::string sanitize_filename_header(const std::string& raw);
std::string sanitize_stored_filename(const std::string& raw);
std::string extract_client_ip(const crow::request& req);

bool is_valid_role(const std::string& role);
bool can_write_case(const std::string& access_level);
std::string resolve_case_access(pqxx::work& tx, const std::string& case_id, const std::string& user_id);
std::string extract_email_domain(const std::string& email);
std::string normalize_domain(std::string raw);
bool is_valid_domain(const std::string& d);
std::string generate_random_hex(std::size_t num_bytes);

std::filesystem::path write_temp_blob(
    const std::filesystem::path& dest_dir,
    const std::string& prefix,
    const unsigned char* data,
    std::size_t size
);

std::string utc_timestamp_now();
std::string local_date_dmy();
bool is_pdf_bytes(const std::vector<unsigned char>& data);

class ScopedTempFile {
public:
    explicit ScopedTempFile(const std::string& prefix = "/tmp/lacre_wm_") {
        std::string tmpl = prefix + "XXXXXX";
        const int fd = ::mkstemp(tmpl.data());
        if (fd < 0) {
            throw std::runtime_error("No se pudo crear archivo temporal seguro");
        }
        ::close(fd);
        path_ = tmpl;
    }

    ~ScopedTempFile() {
        if (!path_.empty()) {
            std::error_code ec;
            std::filesystem::remove(path_, ec);
        }
    }

    ScopedTempFile(const ScopedTempFile&) = delete;
    ScopedTempFile& operator=(const ScopedTempFile&) = delete;

    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

std::optional<AuthClaims> require_auth(const crow::request& req, const std::string& jwt_secret);

std::string build_audit_canonical(
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& action,
    const std::string& target_type,
    const std::string& target_id,
    const std::string& prev_hash
);

void append_audit_event(
    pqxx::work& tx,
    const std::string& tenant_id,
    const std::string& actor_id,
    const std::string& action,
    const std::string& target_type,
    const std::string& target_id
);