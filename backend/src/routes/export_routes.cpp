#include "routes/export_routes.hpp"

#include "core/helpers.hpp"
#include "crypto.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <pqxx/pqxx>
#include <spawn.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>
#include <vector>

extern char** environ;

namespace fs = std::filesystem;

namespace {

constexpr long long kMaxExportBytes = 150LL * 1024 * 1024; // 150 MB

class ScopedExportDir {
public:
    explicit ScopedExportDir(const std::string& prefix = "/tmp/lacre_export_") {
        std::string tmpl = prefix + "XXXXXX";
        char* created = ::mkdtemp(tmpl.data());
        if (created == nullptr) {
            throw std::runtime_error("No se pudo crear directorio temporal de exportacion");
        }
        path_ = created;
    }

    ~ScopedExportDir() {
        if (!path_.empty()) {
            std::error_code ec;
            fs::remove_all(path_, ec);
        }
    }

    ScopedExportDir(const ScopedExportDir&) = delete;
    ScopedExportDir& operator=(const ScopedExportDir&) = delete;

    const fs::path& path() const { return path_; }

private:
    fs::path path_;
};

bool run_python_script(
    const std::string& python_bin,
    const std::string& script_path,
    const std::string& arg1,
    const std::string& arg2,
    int timeout_sec = 30
) {
    if (!fs::exists(script_path)) {
        std::cerr << "[EXPORT][ERROR] Script no encontrado: " << script_path << "\n";
        return false;
    }

    std::string py = python_bin.empty() ? "python3" : python_bin;
    std::string sc = script_path;
    std::string a1 = arg1;
    std::string a2 = arg2;

    char* argv[] = { py.data(), sc.data(), a1.data(), a2.data(), nullptr };

    pid_t pid = 0;
    const int spawn_rc = ::posix_spawnp(&pid, py.c_str(), nullptr, nullptr, argv, environ);
    if (spawn_rc != 0) {
        std::cerr << "[EXPORT][ERROR] posix_spawnp fallo (" << spawn_rc << ")\n";
        return false;
    }

    int status = 0;
    bool finished = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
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
            std::cerr << "[EXPORT][ERROR] Timeout ejecutando " << script_path << "\n";
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    return finished && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

std::string unique_zip_filename(const std::string& raw_name, std::unordered_set<std::string>& used) {
    const std::string clean = sanitize_stored_filename(raw_name);
    if (used.insert(clean).second) {
        return clean;
    }
    const fs::path p(clean);
    const std::string stem = p.stem().string();
    const std::string ext = p.extension().string();
    for (int i = 2; i < 10000; ++i) {
        const std::string candidate = stem + "_" + std::to_string(i) + ext;
        if (used.insert(candidate).second) {
            return candidate;
        }
    }
    return generate_random_hex(6) + ext;
}

} // namespace

void register_export_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases/<string>/export-zip").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req, const std::string& case_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (!is_valid_uuid(case_id)) {
                return json_error(400, "case_id invalido");
            }

            const std::string& tenant_id = claims->tenant_id;
            const std::string& actor_id = claims->user_id;

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", tenant_id);

                if (resolve_case_access(tx, case_id, actor_id) == "none") {
                    return json_error(403, "No tenes permiso para exportar este expediente");
                }

                auto case_rows = tx.exec_params(
                    "SELECT c.title, COALESCE(c.reference_code, ''), c.status, c.created_at::text, "
                    "       COALESCE(c.closed_at::text, ''), COALESCE(t.name, ''), "
                    "       COALESCE(u.full_name, ''), COALESCE(u.email, '') "
                    "FROM cases c "
                    "JOIN tenants t ON t.id = c.tenant_id "
                    "JOIN users u ON u.id = c.owner_id "
                    "WHERE c.id = $1::uuid",
                    case_id
                );
                if (case_rows.empty()) {
                    return json_error(404, "Expediente no encontrado");
                }

                const auto& cr = case_rows[0];
                const std::string case_title = cr[0].as<std::string>();
                const std::string owner_name = cr[6].as<std::string>();
                const std::string owner_email = cr[7].as<std::string>();
                const std::string owner_label = owner_name.empty() ? owner_email : (owner_name + " (" + owner_email + ")");

                auto actor_row = tx.exec_params1(
                    "SELECT COALESCE(full_name, ''), COALESCE(email, ''), COALESCE(dni, '') "
                    "FROM users WHERE id = $1::uuid",
                    actor_id
                );
                const std::string actor_name = actor_row[0].as<std::string>();
                const std::string actor_email = actor_row[1].as<std::string>();
                const std::string actor_dni = actor_row[2].as<std::string>();
                const std::string actor_label = actor_name.empty() ? actor_email : (actor_name + " (" + actor_email + ")");

                auto doc_rows = tx.exec_params(
                    "SELECT d.id::text, COALESCE(d.filename, 'documento.bin'), "
                    "       COALESCE(d.mime_type, 'application/octet-stream'), "
                    "       COALESCE(d.size_bytes, 0), COALESCE(d.sha256_plaintext, ''), "
                    "       COALESCE(d.wrapped_dek, ''), COALESCE(d.dek_nonce, ''), COALESCE(d.dek_tag, ''), "
                    "       COALESCE(d.doc_nonce, ''), COALESCE(d.doc_tag, ''), "
                    "       d.created_at::text, COALESCE(d.client_visible, false), "
                    "       COALESCE(NULLIF(u.full_name, ''), u.email, '') "
                    "FROM documents d "
                    "LEFT JOIN users u ON u.id = d.uploaded_by "
                    "WHERE d.case_id = $1::uuid "
                    "ORDER BY d.created_at ASC",
                    case_id
                );

                long long total_bytes = 0;
                for (const auto& d : doc_rows) {
                    total_bytes += d[3].as<long long>();
                }
                if (total_bytes > kMaxExportBytes) {
                    return json_error(413, "El expediente supera el limite maximo de 150 MB para exportacion en ZIP");
                }

                auto audit_rows = tx.exec_params(
                    "SELECT a.id, a.created_at::text, a.action, a.target_type, a.target_id, "
                    "       a.entry_hash, COALESCE(NULLIF(u.full_name, ''), u.email, 'Sistema / Portal') "
                    "FROM audit_logs a "
                    "LEFT JOIN users u ON u.id = a.actor_id "
                    "WHERE a.tenant_id = $1::uuid "
                    "  AND ( "
                    "    (a.target_type = 'case' AND a.target_id = $2) "
                    "    OR (a.target_type = 'document' AND a.target_id IN ( "
                    "        SELECT id::text FROM documents WHERE case_id = $2::uuid "
                    "    )) "
                    "    OR (a.target_type = 'magic_link' AND a.target_id IN ( "
                    "        SELECT id::text FROM case_magic_links WHERE case_id = $2::uuid "
                    "    )) "
                    "  ) "
                    "ORDER BY a.id ASC "
                    "LIMIT 100",
                    tenant_id, case_id
                );

                ScopedExportDir staging("/tmp/lacre_export_");
                const fs::path docs_dir = staging.path() / "documentos";
                fs::create_directories(docs_dir);

                const std::string aad = tenant_id + "|" + case_id;
                std::unordered_set<std::string> used_names;
                std::vector<crow::json::wvalue> docs_json;
                docs_json.reserve(doc_rows.size());

                for (const auto& d : doc_rows) {
                    const std::string doc_id = d[0].as<std::string>();
                    const std::string orig_name = d[1].as<std::string>();
                    const std::string expected_sha = d[4].as<std::string>();
                    const fs::path enc_path = ctx.cfg.vault_dir / tenant_id / (doc_id + ".enc");

                    std::ifstream enc_in(enc_path, std::ios::binary | std::ios::ate);
                    if (!enc_in) {
                        return json_error(500, "Archivo cifrado faltante en boveda para el documento " + doc_id);
                    }
                    const auto enc_sz = enc_in.tellg();
                    enc_in.seekg(0, std::ios::beg);
                    std::vector<unsigned char> ciphertext(static_cast<std::size_t>(enc_sz));
                    if (enc_sz > 0) {
                        enc_in.read(reinterpret_cast<char*>(ciphertext.data()), enc_sz);
                    }

                    const auto plain = boveda::crypto::envelope_decrypt(
                        ctx.cfg.master_key,
                        ciphertext,
                        d[8].as<std::string>(), // doc_nonce
                        d[9].as<std::string>(), // doc_tag
                        d[5].as<std::string>(), // wrapped_dek
                        d[6].as<std::string>(), // dek_nonce
                        d[7].as<std::string>(), // dek_tag
                        aad
                    );

                    const std::string actual_sha = boveda::crypto::sha256_hex(
                        std::string_view(reinterpret_cast<const char*>(plain.data()), plain.size())
                    );
                    if (!expected_sha.empty() && actual_sha != expected_sha) {
                        return json_error(500, "Fallo de integridad SHA-256 al descifrar " + orig_name);
                    }

                    const std::string zip_name = unique_zip_filename(orig_name, used_names);
                    std::ofstream doc_out(docs_dir / zip_name, std::ios::binary | std::ios::trunc);
                    if (!doc_out) {
                        return json_error(500, "No se pudo escribir documento temporal para exportacion");
                    }
                    if (!plain.empty()) {
                        doc_out.write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));
                    }
                    if (!doc_out) {
                        return json_error(500, "Error escribiendo documento temporal en exportacion");
                    }

                    crow::json::wvalue item;
                    item["id"] = doc_id;
                    item["filename"] = orig_name;
                    item["zip_path"] = "documentos/" + zip_name;
                    item["mime_type"] = d[2].as<std::string>();
                    item["size_bytes"] = d[3].as<long long>();
                    item["sha256"] = actual_sha;
                    item["created_at"] = d[10].as<std::string>();
                    item["client_visible"] = d[11].as<bool>();
                    item["uploaded_by"] = d[12].as<std::string>();
                    docs_json.push_back(std::move(item));
                }

                std::vector<crow::json::wvalue> events_json;
                events_json.reserve(audit_rows.size());
                for (const auto& e : audit_rows) {
                    crow::json::wvalue item;
                    item["id"] = e[0].as<long long>();
                    item["created_at"] = e[1].as<std::string>();
                    item["action"] = e[2].as<std::string>();
                    item["target_type"] = e[3].as<std::string>();
                    item["target_id"] = e[4].as<std::string>();
                    item["entry_hash"] = e[5].as<std::string>();
                    item["actor"] = e[6].as<std::string>();
                    events_json.push_back(std::move(item));
                }

                crow::json::wvalue payload;
                payload["generated_at"] = utc_timestamp_now();
                payload["tenant_name"] = cr[5].as<std::string>();
                payload["case"]["id"] = case_id;
                payload["case"]["title"] = case_title;
                payload["case"]["reference_code"] = cr[1].as<std::string>();
                payload["case"]["status"] = cr[2].as<std::string>();
                payload["case"]["created_at"] = cr[3].as<std::string>();
                payload["case"]["closed_at"] = cr[4].as<std::string>();
                payload["case"]["owner"] = owner_label;
                payload["requested_by"]["label"] = actor_label;
                payload["requested_by"]["dni"] = actor_dni;
                payload["documents"] = std::move(docs_json);
                payload["audit_events"] = std::move(events_json);

                const std::string manifest_str = payload.dump();
                {
                    std::ofstream mf(staging.path() / "manifest.json", std::ios::binary | std::ios::trunc);
                    if (!mf) return json_error(500, "No se pudo escribir manifest.json");
                    mf.write(manifest_str.data(), static_cast<std::streamsize>(manifest_str.size()));
                }

                // Genera la constancia PDF dentro del mismo ZIP (si existe custody_pdf.py)
                const fs::path custody_pdf_path = staging.path() / "00_constancia_custodia.pdf";
                if (!run_python_script(
                        ctx.cfg.wm_cfg.python_bin,
                        "/app/scripts/custody_pdf.py",
                        (staging.path() / "manifest.json").string(),
                        custody_pdf_path.string(),
                        25
                    )) {
                    return json_error(500, "No se pudo generar la constancia PDF para el paquete ZIP");
                }

                ScopedTempFile out_zip("/tmp/lacre_export_zip_");
                if (!run_python_script(
                        ctx.cfg.wm_cfg.python_bin,
                        "/app/scripts/export_zip.py",
                        staging.path().string(),
                        out_zip.path().string(),
                        40
                    )) {
                    return json_error(500, "No se pudo empaquetar el archivo ZIP del expediente");
                }

                std::ifstream zip_in(out_zip.path(), std::ios::binary | std::ios::ate);
                if (!zip_in) {
                    return json_error(500, "No se pudo leer el ZIP generado");
                }
                const auto zip_sz = zip_in.tellg();
                if (zip_sz <= 0) {
                    return json_error(500, "El ZIP generado esta vacio");
                }
                zip_in.seekg(0, std::ios::beg);
                std::string zip_bytes(static_cast<std::size_t>(zip_sz), '\0');
                zip_in.read(zip_bytes.data(), zip_sz);

                append_audit_event(tx, tenant_id, actor_id, "case.exported_zip", "case", case_id);
                tx.commit();

                const std::string zip_sha256 = boveda::crypto::sha256_hex(zip_bytes);
                const std::string fname = sanitize_filename_header("expediente_" + case_title + ".zip");

                crow::response res(200);
                res.set_header("Content-Type", "application/zip");
                res.set_header("Content-Disposition", "attachment; filename=\"" + fname + "\"");
                res.set_header("X-Export-SHA256", zip_sha256);
                res.set_header("Access-Control-Expose-Headers", "Content-Disposition, X-Export-SHA256");
                res.set_header("Cache-Control", "no-store");
                res.body = std::move(zip_bytes);
                return res;
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /cases/export-zip", ex, ctx.cfg.is_prod, "No se pudo exportar el expediente en ZIP");
            }
        }
    );
}