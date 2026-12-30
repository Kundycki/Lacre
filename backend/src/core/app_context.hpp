// TODO: mover CrowApp, MasterKey, AuthClaims, WatermarkConfig, AppConfig, AppContext y load_config() desde backend/src/main.cpp.
// No agregar este header a target_sources en CMakeLists.txt.
#pragma once

#include "crypto.hpp"
#include "mailer.hpp"

#include <algorithm>
#include <chrono>
#include <crow.h>
#include <crow/middlewares/cors.h>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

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

struct AppConfig {
    std::string app_env = "development";
    bool is_prod = false;
    int port = 8080;
    std::size_t max_upload_bytes = 26214400;
    std::string conn_str;
    MasterKey master_key{};
    std::string jwt_secret;
    std::filesystem::path vault_dir;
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

std::optional<AppConfig> load_config();