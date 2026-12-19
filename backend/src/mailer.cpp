#include "mailer.hpp"

#include <curl/curl.h>

#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>

namespace boveda::mailer {

namespace {

struct UploadContext {
    std::string payload;
    size_t offset = 0;
};

size_t read_payload_cb(char* ptr, size_t size, size_t nmemb, void* userp) {
    auto* ctx = static_cast<UploadContext*>(userp);
    const size_t max_bytes = size * nmemb;
    if (ctx->offset >= ctx->payload.size() || max_bytes == 0) {
        return 0;
    }
    const size_t remaining = ctx->payload.size() - ctx->offset;
    const size_t to_copy = remaining < max_bytes ? remaining : max_bytes;
    std::memcpy(ptr, ctx->payload.data() + ctx->offset, to_copy);
    ctx->offset += to_copy;
    return to_copy;
}

std::string sanitize_header(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    for (char c : value) {
        if (c != '\r' && c != '\n') {
            out.push_back(c);
        }
    }
    return out;
}

std::string normalize_crlf(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 32);
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r') {
            if (i + 1 < text.size() && text[i + 1] == '\n') {
                ++i;
            }
            out += "\r\n";
        } else if (text[i] == '\n') {
            out += "\r\n";
        } else {
            out.push_back(text[i]);
        }
    }
    return out;
}

void ensure_curl_initialized() {
    static std::once_flag flag;
    std::call_once(flag, []() {
        curl_global_init(CURL_GLOBAL_DEFAULT);
    });
}

} // namespace

void send_mail(
    const SmtpConfig& cfg,
    const std::string& to,
    const std::string& subject,
    const std::string& body
) {
    ensure_curl_initialized();

    CURL* curl = curl_easy_init();
    if (!curl) {
        throw std::runtime_error("No se pudo inicializar libcurl para envio SMTP");
    }

    const std::string clean_from = sanitize_header(cfg.from);
    const std::string clean_to = sanitize_header(to);
    const std::string clean_subject = sanitize_header(subject);

    UploadContext ctx;
    ctx.payload =
        "To: " + clean_to + "\r\n" +
        "From: " + clean_from + "\r\n" +
        "Subject: " + clean_subject + "\r\n" +
        "MIME-Version: 1.0\r\n" +
        "Content-Type: text/plain; charset=UTF-8\r\n" +
        "\r\n" +
        normalize_crlf(body) + "\r\n";

    const bool implicit_tls = cfg.use_tls && cfg.port == 465;
    const std::string scheme = implicit_tls ? "smtps://" : "smtp://";
    const std::string url = scheme + cfg.host + ":" + std::to_string(cfg.port);

    struct curl_slist* recipients = nullptr;
    recipients = curl_slist_append(recipients, ("<" + clean_to + ">").c_str());

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_MAIL_FROM, ("<" + clean_from + ">").c_str());
    curl_easy_setopt(curl, CURLOPT_MAIL_RCPT, recipients);
    curl_easy_setopt(curl, CURLOPT_READFUNCTION, read_payload_cb);
    curl_easy_setopt(curl, CURLOPT_READDATA, &ctx);
    curl_easy_setopt(curl, CURLOPT_UPLOAD, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 20L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    if (cfg.use_tls) {
        curl_easy_setopt(curl, CURLOPT_USE_SSL, static_cast<long>(CURLUSESSL_ALL));
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }

    if (!cfg.user.empty()) {
        curl_easy_setopt(curl, CURLOPT_USERNAME, cfg.user.c_str());
        curl_easy_setopt(curl, CURLOPT_PASSWORD, cfg.pass.c_str());
    }

    const CURLcode res = curl_easy_perform(curl);

    curl_slist_free_all(recipients);
    curl_easy_cleanup(curl);

    if (res != CURLE_OK) {
        throw std::runtime_error(
            std::string("Error SMTP (libcurl): ") + curl_easy_strerror(res)
        );
    }
}

} // namespace boveda::mailer