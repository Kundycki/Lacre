#include "mailer.hpp"

#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cstring>
#include <stdexcept>
#include <string>

namespace boveda::mailer {

namespace {

class SocketGuard {
public:
    explicit SocketGuard(int fd) : fd_(fd) {}
    ~SocketGuard() {
        if (fd_ >= 0) ::close(fd_);
    }
    int get() const { return fd_; }

private:
    int fd_;
};

void send_all(int fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, 0);
        if (n <= 0) {
            throw std::runtime_error("Error enviando datos al servidor SMTP");
        }
        sent += static_cast<std::size_t>(n);
    }
}

std::string read_smtp_response(int fd) {
    std::string full;
    char buf[512];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            throw std::runtime_error("Conexion SMTP cerrada inesperadamente");
        }
        full.append(buf, static_cast<std::size_t>(n));

        // Verifica si la ultima linea completa termina el bloque SMTP ("XYZ ...")
        if (full.size() >= 2 && full.substr(full.size() - 2) == "\r\n") {
            const auto prev_crlf = full.rfind("\r\n", full.size() - 3);
            const std::size_t line_start = (prev_crlf == std::string::npos) ? 0 : prev_crlf + 2;
            if (full.size() - line_start >= 4 && full[line_start + 3] == ' ') {
                return full;
            }
        }
    }
}

void expect_code(const std::string& resp, const char* expected_prefix) {
    if (resp.size() < 3 || resp.compare(0, 3, expected_prefix) != 0) {
        throw std::runtime_error("Respuesta SMTP inesperada: " + resp);
    }
}

} // namespace

void send_mail(
    const SmtpConfig& cfg,
    const std::string& to,
    const std::string& subject,
    const std::string& body
) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* res = nullptr;
    const std::string port_str = std::to_string(cfg.port);
    if (::getaddrinfo(cfg.host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
        throw std::runtime_error("No se pudo resolver SMTP host: " + cfg.host);
    }

    int fd = -1;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;

        timeval tv{};
        tv.tv_sec = 5;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);

    if (fd < 0) {
        throw std::runtime_error("No se pudo conectar a Mailpit en " + cfg.host + ":" + port_str);
    }

    SocketGuard guard(fd);

    expect_code(read_smtp_response(fd), "220");

    send_all(fd, "HELO boveda.local\r\n");
    expect_code(read_smtp_response(fd), "250");

    send_all(fd, "MAIL FROM:<" + cfg.from + ">\r\n");
    expect_code(read_smtp_response(fd), "250");

    send_all(fd, "RCPT TO:<" + to + ">\r\n");
    expect_code(read_smtp_response(fd), "250");

    send_all(fd, "DATA\r\n");
    expect_code(read_smtp_response(fd), "354");

    const std::string message =
        "From: Boveda Legal <" + cfg.from + ">\r\n"
        "To: <" + to + ">\r\n"
        "Subject: " + subject + "\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "\r\n" +
        body + "\r\n.\r\n";

    send_all(fd, message);
    expect_code(read_smtp_response(fd), "250");

    send_all(fd, "QUIT\r\n");
}

} // namespace boveda::mailer