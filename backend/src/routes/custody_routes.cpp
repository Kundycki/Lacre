#include "routes/custody_routes.hpp"

#include "core/helpers.hpp"
#include "crypto.hpp"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <pqxx/pqxx>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <thread>
#include <vector>

extern char** environ;

namespace fs = std::filesystem;

static std::optional<std::vector<unsigned char>> run_custody_pdf_helper(
    const std::string& python_bin,
    const std::string& payload_json
) {
    const std::string script_path = "/app/scripts/custody_pdf.py";
    if (!fs::exists(script_path)) {
        std::cerr << "[CUSTODY][ERROR] Script no encontrado: " << script_path << "\n";
        return std::nullopt;
    }

    try {
        ScopedTempFile in_json("/tmp/lacre_custody_in_");
        ScopedTempFile out_pdf("/tmp/lacre_custody_out_");

        {
            std::ofstream out(in_json.path(), std::ios::binary | std::ios::trunc);
            if (!out) return std::nullopt;
            out.write(payload_json.data(), static_cast<std::streamsize>(payload_json.size()));
            if (!out) return std::nullopt;
        }

        std::string arg_py = python_bin.empty() ? "python3" : python_bin;
        std::string arg_script = script_path;
        std::string arg_in = in_json.path().string();
        std::string arg_out = out_pdf.path().string();

        char* argv[] = {
            arg_py.data(),
            arg_script.data(),
            arg_in.data(),
            arg_out.data(),
            nullptr
        };

        pid_t pid = 0;
        const int spawn_rc = ::posix_spawnp(&pid, arg_py.c_str(), nullptr, nullptr, argv, environ);
        if (spawn_rc != 0) {
            std::cerr << "[CUSTODY][ERROR] posix_spawnp fallo (" << spawn_rc << ")\n";
            return std::nullopt;
        }

        int status = 0;
        bool finished = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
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
                std::cerr << "[CUSTODY][ERROR] Timeout generando constancia PDF\n";
                return std::nullopt;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }

        if (!finished || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            std::cerr << "[CUSTODY][ERROR] custody_pdf.py finalizo con error\n";
            return std::nullopt;
        }

        std::ifstream in(out_pdf.path(), std::ios::binary | std::ios::ate);
        if (!in) return std::nullopt;
        const auto sz = in.tellg();
        if (sz <= 5) return std::nullopt;
        in.seekg(0, std::ios::beg);
        std::vector<unsigned char> pdf_bytes(static_cast<std::size_t>(sz));
        in.read(reinterpret_cast<char*>(pdf_bytes.data()), sz);
        if (!in || !is_pdf_bytes(pdf_bytes)) return std::nullopt;

        return pdf_bytes;
    } catch (const std::exception& ex) {
        std::cerr << "[CUSTODY][ERROR] Excepcion generando PDF: " << ex.what() << "\n";
        return std::nullopt;
    }
}

void register_custody_routes(CrowApp& app, AppContext& ctx) {
    CROW_ROUTE(app, "/cases/<string>/custody-pdf").methods(crow::HTTPMethod::GET)(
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
                    claims->user_id
                );
                const std::string actor_name = actor_row[0].as<std::string>();
                const std::string actor_email = actor_row[1].as<std::string>();
                const std::string actor_dni = actor_row[2].as<std::string>();
                const std::string actor_label = actor_name.empty() ? actor_email : (actor_name + " (" + actor_email + ")");

                auto doc_rows = tx.exec_params(
                    "SELECT d.id::text, COALESCE(d.filename, 'documento.bin'), "
                    "       COALESCE(d.mime_type, 'application/octet-stream'), "
                    "       COALESCE(d.size_bytes, 0), COALESCE(d.sha256_plaintext, ''), "
                    "       d.created_at::text, COALESCE(d.client_visible, false), "
                    "       COALESCE(NULLIF(u.full_name, ''), u.email, '') "
                    "FROM documents d "
                    "LEFT JOIN users u ON u.id = d.uploaded_by "
                    "WHERE d.case_id = $1::uuid "
                    "ORDER BY d.created_at ASC",
                    case_id
                );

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
                    claims->tenant_id, case_id
                );

                append_audit_event(tx, claims->tenant_id, claims->user_id, "case.custody_pdf_generated", "case", case_id);
                tx.commit();

                std::vector<crow::json::wvalue> docs_json;
                docs_json.reserve(doc_rows.size());
                for (const auto& d : doc_rows) {
                    crow::json::wvalue item;
                    item["id"] = d[0].as<std::string>();
                    item["filename"] = d[1].as<std::string>();
                    item["mime_type"] = d[2].as<std::string>();
                    item["size_bytes"] = d[3].as<long long>();
                    item["sha256"] = d[4].as<std::string>();
                    item["created_at"] = d[5].as<std::string>();
                    item["client_visible"] = d[6].as<bool>();
                    item["uploaded_by"] = d[7].as<std::string>();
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

                const auto pdf_opt = run_custody_pdf_helper(ctx.cfg.wm_cfg.python_bin, payload.dump());
                if (!pdf_opt.has_value()) {
                    return json_error(500, "No se pudo generar la constancia de custodia en PDF");
                }

                const std::string pdf_sha256 = boveda::crypto::sha256_hex(
                    std::string_view(reinterpret_cast<const char*>(pdf_opt->data()), pdf_opt->size())
                );
                const std::string fname = sanitize_filename_header("constancia_custodia_" + case_title + ".pdf");

                crow::response res(200);
                res.set_header("Content-Type", "application/pdf");
                res.set_header("Content-Disposition", "attachment; filename=\"" + fname + "\"");
                res.set_header("X-Custody-SHA256", pdf_sha256);
                res.set_header("Access-Control-Expose-Headers", "Content-Disposition, X-Custody-SHA256");
                res.set_header("Cache-Control", "no-store");
                res.body.assign(reinterpret_cast<const char*>(pdf_opt->data()), pdf_opt->size());
                return res;
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /cases/custody-pdf", ex, ctx.cfg.is_prod, "No se pudo generar la constancia");
            }
        }
    );
}