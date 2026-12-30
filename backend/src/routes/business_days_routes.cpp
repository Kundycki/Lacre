#include "routes/business_days_routes.hpp"

#include "core/helpers.hpp"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <iomanip>
#include <optional>
#include <pqxx/pqxx>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

struct HolidayInfo {
    std::string name;
    std::string scope;
};

bool parse_iso_date(const std::string& s, std::tm& out_tm) {
    if (s.size() != 10 || s[4] != '-' || s[7] != '-') return false;
    for (std::size_t i = 0; i < 10; ++i) {
        if (i == 4 || i == 7) continue;
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) return false;
    }

    const int year = std::stoi(s.substr(0, 4));
    const int month = std::stoi(s.substr(5, 2));
    const int day = std::stoi(s.substr(8, 2));
    if (year < 2000 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
        return false;
    }

    std::tm tm_val{};
    tm_val.tm_year = year - 1900;
    tm_val.tm_mon = month - 1;
    tm_val.tm_mday = day;
    tm_val.tm_hour = 12;

    const std::time_t t = ::timegm(&tm_val);
    if (t == static_cast<std::time_t>(-1)) return false;

    std::tm check{};
    ::gmtime_r(&t, &check);
    if (check.tm_year != year - 1900 || check.tm_mon != month - 1 || check.tm_mday != day) {
        return false;
    }
    out_tm = check;
    return true;
}

std::string format_iso_date(const std::tm& tm_val) {
    std::ostringstream oss;
    oss << std::setfill('0')
        << std::setw(4) << (tm_val.tm_year + 1900) << "-"
        << std::setw(2) << (tm_val.tm_mon + 1) << "-"
        << std::setw(2) << tm_val.tm_mday;
    return oss.str();
}

std::tm add_calendar_days(std::tm base, int days) {
    base.tm_hour = 12;
    base.tm_min = 0;
    base.tm_sec = 0;
    const std::time_t t = ::timegm(&base) + static_cast<std::time_t>(days) * 86400;
    std::tm res{};
    ::gmtime_r(&t, &res);
    return res;
}

bool is_valid_hhmm(const std::string& s) {
    if (s.size() != 5 || s[2] != ':') return false;
    if (!std::isdigit(static_cast<unsigned char>(s[0])) ||
        !std::isdigit(static_cast<unsigned char>(s[1])) ||
        !std::isdigit(static_cast<unsigned char>(s[3])) ||
        !std::isdigit(static_cast<unsigned char>(s[4]))) {
        return false;
    }
    const int hh = std::stoi(s.substr(0, 2));
    const int mm = std::stoi(s.substr(3, 2));
    return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59;
}

bool is_valid_scope(const std::string& s) {
    return s == "provincial" || s == "judicial_recess" || s == "custom";
}

} // namespace

void register_business_days_routes(CrowApp& app, AppContext& ctx) {
    // Listar feriados visibles para el estudio (nacionales + propios)
    CROW_ROUTE(app, "/holidays").methods(crow::HTTPMethod::GET)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            const char* raw_from = req.url_params.get("from");
            const char* raw_to = req.url_params.get("to");
            const std::string from_str = raw_from ? trim_copy(raw_from) : "";
            const std::string to_str = raw_to ? trim_copy(raw_to) : "";

            std::tm tmp_tm{};
            if (!from_str.empty() && !parse_iso_date(from_str, tmp_tm)) {
                return json_error(400, "Parametro from invalido (use YYYY-MM-DD)");
            }
            if (!to_str.empty() && !parse_iso_date(to_str, tmp_tm)) {
                return json_error(400, "Parametro to invalido (use YYYY-MM-DD)");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto rows = tx.exec_params(
                    "SELECT id::text, holiday_date::text, name, scope, (tenant_id IS NULL) AS is_global "
                    "FROM holidays "
                    "WHERE ($1 = '' OR holiday_date >= NULLIF($1, '')::date) "
                    "  AND ($2 = '' OR holiday_date <= NULLIF($2, '')::date) "
                    "ORDER BY holiday_date ASC, is_global DESC",
                    from_str, to_str
                );
                tx.commit();

                std::vector<crow::json::wvalue> items;
                items.reserve(rows.size());
                for (const auto& r : rows) {
                    crow::json::wvalue item;
                    item["id"] = r[0].as<std::string>();
                    item["date"] = r[1].as<std::string>();
                    item["name"] = r[2].as<std::string>();
                    item["scope"] = r[3].as<std::string>();
                    item["is_global"] = r[4].as<bool>();
                    items.push_back(std::move(item));
                }

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(items.size());
                res["holidays"] = std::move(items);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(500, "GET /holidays", ex, ctx.cfg.is_prod, "No se pudieron listar feriados");
            }
        }
    );

    // Cargar feriado propio o rango de feria judicial (solo admin)
    CROW_ROUTE(app, "/holidays").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden cargar feriados o ferias judiciales");
            }

            auto body = crow::json::load(req.body);
            const auto date_opt = json_opt_string(body, "date");
            const auto name_opt = json_opt_string(body, "name");
            if (!date_opt || !name_opt) {
                return json_error(400, "Faltan campos date (YYYY-MM-DD) o name validos");
            }

            const std::string start_str = trim_copy(*date_opt);
            const std::string end_str = trim_copy(json_opt_string(body, "end_date").value_or(start_str));
            const std::string name = trim_copy(*name_opt);
            const std::string scope = to_lower_copy(trim_copy(json_opt_string(body, "scope").value_or("custom")));

            if (name.empty() || name.size() > 160) {
                return json_error(400, "name debe tener entre 1 y 160 caracteres");
            }
            if (!is_valid_scope(scope)) {
                return json_error(400, "scope invalido: use provincial, judicial_recess o custom");
            }

            std::tm start_tm{};
            std::tm end_tm{};
            if (!parse_iso_date(start_str, start_tm) || !parse_iso_date(end_str, end_tm)) {
                return json_error(400, "Formato de fecha invalido (use YYYY-MM-DD)");
            }

            const long long diff_days = (::timegm(&end_tm) - ::timegm(&start_tm)) / 86400;
            if (diff_days < 0 || diff_days > 45) {
                return json_error(400, "El rango de fechas debe tener entre 1 y 46 dias corridos");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                std::vector<crow::json::wvalue> created;
                for (int d = 0; d <= static_cast<int>(diff_days); ++d) {
                    const std::string cur_date = format_iso_date(add_calendar_days(start_tm, d));
                    auto row = tx.exec_params1(
                        "INSERT INTO holidays (tenant_id, holiday_date, name, scope, created_by) "
                        "VALUES ($1::uuid, $2::date, $3, $4, $5::uuid) "
                        "ON CONFLICT (tenant_id, holiday_date) WHERE tenant_id IS NOT NULL "
                        "DO UPDATE SET name = EXCLUDED.name, scope = EXCLUDED.scope "
                        "RETURNING id::text, holiday_date::text",
                        claims->tenant_id, cur_date, name, scope, claims->user_id
                    );

                    const std::string hid = row[0].as<std::string>();
                    append_audit_event(tx, claims->tenant_id, claims->user_id, "holiday.created", "holiday", hid);

                    crow::json::wvalue item;
                    item["id"] = hid;
                    item["date"] = row[1].as<std::string>();
                    item["name"] = name;
                    item["scope"] = scope;
                    created.push_back(std::move(item));
                }

                tx.commit();

                crow::json::wvalue res;
                res["count"] = static_cast<long long>(created.size());
                res["holidays"] = std::move(created);
                return crow::response(201, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /holidays", ex, ctx.cfg.is_prod, "No se pudo guardar el feriado");
            }
        }
    );

    // Eliminar feriado propio del estudio (solo admin; los nacionales no se borran)
    CROW_ROUTE(app, "/holidays/<string>").methods(crow::HTTPMethod::DELETE)(
        [&ctx](const crow::request& req, const std::string& holiday_id) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }
            if (claims->role != "admin") {
                return json_error(403, "Solo administradores pueden eliminar feriados");
            }
            if (!is_valid_uuid(holiday_id)) {
                return json_error(400, "holiday_id invalido");
            }

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                auto del = tx.exec_params(
                    "DELETE FROM holidays WHERE id = $1::uuid AND tenant_id = $2::uuid RETURNING id::text",
                    holiday_id, claims->tenant_id
                );
                if (del.empty()) {
                    return json_error(404, "Feriado propio no encontrado (los feriados nacionales no se eliminan)");
                }

                append_audit_event(tx, claims->tenant_id, claims->user_id, "holiday.deleted", "holiday", holiday_id);
                tx.commit();

                crow::json::wvalue res;
                res["id"] = holiday_id;
                res["deleted"] = true;
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "DELETE /holidays", ex, ctx.cfg.is_prod, "No se pudo eliminar el feriado");
            }
        }
    );

    // Calculadora de vencimiento en dias habiles procesales
    CROW_ROUTE(app, "/deadlines/calculate").methods(crow::HTTPMethod::POST)(
        [&ctx](const crow::request& req) {
            const auto claims = require_auth(req, ctx.cfg.jwt_secret);
            if (!claims) {
                return json_error(401, "Token Bearer ausente, invalido o expirado");
            }

            auto body = crow::json::load(req.body);
            const auto start_opt = json_opt_string(body, "start_date");
            const auto days_opt = json_opt_int(body, "business_days");
            if (!start_opt || !days_opt) {
                return json_error(400, "Faltan start_date (YYYY-MM-DD) o business_days validos");
            }

            const std::string start_str = trim_copy(*start_opt);
            std::tm start_tm{};
            if (!parse_iso_date(start_str, start_tm)) {
                return json_error(400, "start_date invalido (use YYYY-MM-DD)");
            }
            if (*days_opt < 1 || *days_opt > 365) {
                return json_error(400, "business_days debe estar entre 1 y 365");
            }

            const std::string due_time = trim_copy(json_opt_string(body, "due_time").value_or("12:00"));
            if (!is_valid_hhmm(due_time)) {
                return json_error(400, "due_time invalido (use HH:MM)");
            }

            const int target_days = static_cast<int>(*days_opt);

            try {
                pqxx::connection conn(ctx.cfg.conn_str);
                pqxx::work tx(conn);
                tx.exec_params("SELECT set_config('app.current_tenant_id', $1, true)", claims->tenant_id);

                // Ventana holgada para cubrir fines de semana y ferias judiciales largas
                const std::string max_window = format_iso_date(add_calendar_days(start_tm, target_days * 3 + 60));
                auto rows = tx.exec_params(
                    "SELECT holiday_date::text, name, scope "
                    "FROM holidays "
                    "WHERE holiday_date >= $1::date AND holiday_date <= $2::date "
                    "ORDER BY (tenant_id IS NOT NULL) ASC",
                    start_str, max_window
                );
                tx.commit();

                std::unordered_map<std::string, HolidayInfo> holiday_map;
                for (const auto& r : rows) {
                    holiday_map[r[0].as<std::string>()] = HolidayInfo{
                        r[1].as<std::string>(),
                        r[2].as<std::string>()
                    };
                }

                int counted = 0;
                int offset = 0;
                int skipped_weekends = 0;
                std::vector<crow::json::wvalue> skipped_holidays;
                std::tm cur_tm = start_tm;

                while (counted < target_days) {
                    ++offset;
                    cur_tm = add_calendar_days(start_tm, offset);
                    const std::string iso = format_iso_date(cur_tm);

                    if (cur_tm.tm_wday == 0 || cur_tm.tm_wday == 6) {
                        ++skipped_weekends;
                        continue;
                    }
                    const auto hit = holiday_map.find(iso);
                    if (hit != holiday_map.end()) {
                        crow::json::wvalue h;
                        h["date"] = iso;
                        h["name"] = hit->second.name;
                        h["scope"] = hit->second.scope;
                        skipped_holidays.push_back(std::move(h));
                        continue;
                    }
                    ++counted;
                }

                const std::string due_date = format_iso_date(cur_tm);

                // Plazo de gracia: siguiente dia habil inmediato
                std::tm grace_tm = cur_tm;
                int grace_offset = offset;
                while (true) {
                    ++grace_offset;
                    grace_tm = add_calendar_days(start_tm, grace_offset);
                    const std::string g_iso = format_iso_date(grace_tm);
                    if (grace_tm.tm_wday == 0 || grace_tm.tm_wday == 6) continue;
                    if (holiday_map.find(g_iso) != holiday_map.end()) continue;
                    break;
                }
                const std::string grace_date = format_iso_date(grace_tm);

                crow::json::wvalue res;
                res["start_date"] = start_str;
                res["business_days"] = target_days;
                res["due_date"] = due_date;
                res["due_at_iso"] = due_date + "T" + due_time + ":00-03:00";
                res["grace_due_date"] = grace_date;
                res["grace_due_at_iso"] = grace_date + "T09:30:00-03:00";
                res["calendar_days_elapsed"] = offset;
                res["skipped_weekends"] = skipped_weekends;
                res["skipped_holidays_count"] = static_cast<long long>(skipped_holidays.size());
                res["skipped_holidays"] = std::move(skipped_holidays);
                return crow::response(200, res);
            } catch (const std::exception& ex) {
                return handle_exception(400, "POST /deadlines/calculate", ex, ctx.cfg.is_prod, "No se pudo calcular el plazo en dias habiles");
            }
        }
    );
}