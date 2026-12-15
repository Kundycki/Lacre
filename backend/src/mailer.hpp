#pragma once

#include <string>

namespace boveda::mailer {

struct SmtpConfig {
    std::string host = "127.0.0.1";
    int port = 1025;
    std::string from = "alertas@boveda.local";
};

void send_mail(
    const SmtpConfig& cfg,
    const std::string& to,
    const std::string& subject,
    const std::string& body
);

} // namespace boveda::mailer