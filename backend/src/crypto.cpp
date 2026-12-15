#include "crypto.hpp"

#include <openssl/hmac.h>
#include <cstdio>
#include <memory>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace boveda::crypto {

namespace {

using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

void fill_random(unsigned char* buf, std::size_t len) {
    if (RAND_bytes(buf, static_cast<int>(len)) != 1) {
        throw std::runtime_error("Error en RAND_bytes");
    }
}

unsigned char hex_nibble(char c) {
    if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
    throw std::invalid_argument("Caracter hexadecimal invalido");
}

AesGcmPayload aes256_gcm_encrypt_raw(
    const unsigned char* key,
    const unsigned char* plaintext,
    std::size_t plaintext_len,
    std::string_view aad
) {
    AesGcmPayload result;
    fill_random(result.nonce.data(), result.nonce.size());

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("No se pudo crear EVP_CIPHER_CTX");

    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        throw std::runtime_error("Error en EVP_EncryptInit_ex (algoritmo)");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceSize), nullptr) != 1) {
        throw std::runtime_error("Error configurando IV length");
    }
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, result.nonce.data()) != 1) {
        throw std::runtime_error("Error en EVP_EncryptInit_ex (key/nonce)");
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &len,
                              reinterpret_cast<const unsigned char*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("Error procesando AAD en cifrado");
        }
    }

    result.ciphertext.resize(plaintext_len);
    int total_len = 0;
    if (plaintext_len > 0) {
        if (EVP_EncryptUpdate(ctx.get(), result.ciphertext.data(), &len,
                              plaintext, static_cast<int>(plaintext_len)) != 1) {
            throw std::runtime_error("Error en EVP_EncryptUpdate");
        }
        total_len += len;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), result.ciphertext.data() + total_len, &len) != 1) {
        throw std::runtime_error("Error en EVP_EncryptFinal_ex");
    }
    total_len += len;
    result.ciphertext.resize(static_cast<std::size_t>(total_len));

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagSize), result.tag.data()) != 1) {
        throw std::runtime_error("Error obteniendo GCM tag");
    }

    return result;
}

std::vector<unsigned char> aes256_gcm_decrypt_raw(
    const unsigned char* key,
    const unsigned char* nonce,
    const unsigned char* tag,
    const unsigned char* ciphertext,
    std::size_t ciphertext_len,
    std::string_view aad
) {
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("No se pudo crear EVP_CIPHER_CTX");

    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
        throw std::runtime_error("Error en EVP_DecryptInit_ex (algoritmo)");
    }
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kNonceSize), nullptr) != 1) {
        throw std::runtime_error("Error configurando IV length");
    }
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) != 1) {
        throw std::runtime_error("Error en EVP_DecryptInit_ex (key/nonce)");
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &len,
                              reinterpret_cast<const unsigned char*>(aad.data()),
                              static_cast<int>(aad.size())) != 1) {
            throw std::runtime_error("Error procesando AAD en descifrado");
        }
    }

    std::vector<unsigned char> plaintext(ciphertext_len);
    int total_len = 0;
    if (ciphertext_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len,
                              ciphertext, static_cast<int>(ciphertext_len)) != 1) {
            throw std::runtime_error("Error en EVP_DecryptUpdate");
        }
        total_len += len;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(kTagSize),
                            const_cast<unsigned char*>(tag)) != 1) {
        throw std::runtime_error("Error fijando GCM tag");
    }

    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + total_len, &len) != 1) {
        throw std::runtime_error("Fallo de autenticacion AES-256-GCM: archivo, clave o AAD adulterados");
    }
    total_len += len;
    plaintext.resize(static_cast<std::size_t>(total_len));
    return plaintext;
}

} // namespace

std::string bytes_to_hex(const unsigned char* data, std::size_t len) {
    std::string hex;
    hex.reserve(len * 2);
    char buf[3];
    for (std::size_t i = 0; i < len; ++i) {
        std::snprintf(buf, sizeof(buf), "%02x", data[i]);
        hex.append(buf, 2);
    }
    return hex;
}

std::vector<unsigned char> hex_to_bytes(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Longitud hexadecimal impar");
    }
    std::vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        unsigned char byte = static_cast<unsigned char>((hex_nibble(hex[i]) << 4) | hex_nibble(hex[i + 1]));
        out.push_back(byte);
    }
    return out;
}

std::array<unsigned char, kKeySize> parse_key_hex(std::string_view hex) {
    auto bytes = hex_to_bytes(hex);
    if (bytes.size() != kKeySize) {
        throw std::invalid_argument("La clave maestra debe tener exactamente 64 caracteres hex (32 bytes)");
    }
    std::array<unsigned char, kKeySize> key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    OPENSSL_cleanse(bytes.data(), bytes.size());
    return key;
}

std::string sha256_hex(std::string_view data) {
    EvpMdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) throw std::runtime_error("No se pudo asignar EVP_MD_CTX");

    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("Error en EVP_DigestInit_ex");
    }
    if (!data.empty()) {
        if (EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) {
            throw std::runtime_error("Error en EVP_DigestUpdate");
        }
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> hash{};
    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), hash.data(), &hash_len) != 1) {
        throw std::runtime_error("Error en EVP_DigestFinal_ex");
    }
    return bytes_to_hex(hash.data(), hash_len);
}

SealedEnvelope envelope_encrypt(
    const std::array<unsigned char, kKeySize>& master_key,
    std::string_view plaintext,
    std::string_view aad
) {
    std::array<unsigned char, kKeySize> dek{};
    fill_random(dek.data(), dek.size());

    try {
        auto doc_enc = aes256_gcm_encrypt_raw(
            dek.data(),
            reinterpret_cast<const unsigned char*>(plaintext.data()),
            plaintext.size(),
            aad
        );

        auto dek_enc = aes256_gcm_encrypt_raw(
            master_key.data(),
            dek.data(),
            dek.size(),
            aad
        );

        OPENSSL_cleanse(dek.data(), dek.size());

        SealedEnvelope out;
        out.ciphertext = std::move(doc_enc.ciphertext);
        out.doc_nonce_hex = bytes_to_hex(doc_enc.nonce.data(), doc_enc.nonce.size());
        out.doc_tag_hex = bytes_to_hex(doc_enc.tag.data(), doc_enc.tag.size());
        out.wrapped_dek_hex = bytes_to_hex(dek_enc.ciphertext.data(), dek_enc.ciphertext.size());
        out.dek_nonce_hex = bytes_to_hex(dek_enc.nonce.data(), dek_enc.nonce.size());
        out.dek_tag_hex = bytes_to_hex(dek_enc.tag.data(), dek_enc.tag.size());
        return out;
    } catch (...) {
        OPENSSL_cleanse(dek.data(), dek.size());
        throw;
    }
}

std::vector<unsigned char> envelope_decrypt(
    const std::array<unsigned char, kKeySize>& master_key,
    const std::vector<unsigned char>& ciphertext,
    std::string_view doc_nonce_hex,
    std::string_view doc_tag_hex,
    std::string_view wrapped_dek_hex,
    std::string_view dek_nonce_hex,
    std::string_view dek_tag_hex,
    std::string_view aad
) {
    auto wrapped_dek = hex_to_bytes(wrapped_dek_hex);
    auto dek_nonce = hex_to_bytes(dek_nonce_hex);
    auto dek_tag = hex_to_bytes(dek_tag_hex);
    auto doc_nonce = hex_to_bytes(doc_nonce_hex);
    auto doc_tag = hex_to_bytes(doc_tag_hex);

    if (dek_nonce.size() != kNonceSize || dek_tag.size() != kTagSize ||
        doc_nonce.size() != kNonceSize || doc_tag.size() != kTagSize) {
        throw std::invalid_argument("Tamano de nonce o tag invalido");
    }

    auto dek = aes256_gcm_decrypt_raw(
        master_key.data(),
        dek_nonce.data(),
        dek_tag.data(),
        wrapped_dek.data(),
        wrapped_dek.size(),
        aad
    );

    try {
        if (dek.size() != kKeySize) {
            throw std::runtime_error("DEK descifrada con tamano invalido");
        }
        auto plaintext = aes256_gcm_decrypt_raw(
            dek.data(),
            doc_nonce.data(),
            doc_tag.data(),
            ciphertext.data(),
            ciphertext.size(),
            aad
        );
        OPENSSL_cleanse(dek.data(), dek.size());
        return plaintext;
    } catch (...) {
        OPENSSL_cleanse(dek.data(), dek.size());
        throw;
    }
}
namespace {

std::string base64url_encode(const unsigned char* data, std::size_t len) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);

    for (std::size_t i = 0; i < len; i += 3) {
        const unsigned int b0 = data[i];
        const unsigned int b1 = (i + 1 < len) ? data[i + 1] : 0;
        const unsigned int b2 = (i + 2 < len) ? data[i + 2] : 0;
        const unsigned int triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kAlphabet[(triple >> 18) & 0x3F]);
        out.push_back(kAlphabet[(triple >> 12) & 0x3F]);
        if (i + 1 < len) out.push_back(kAlphabet[(triple >> 6) & 0x3F]);
        if (i + 2 < len) out.push_back(kAlphabet[triple & 0x3F]);
    }
    return out;
}

std::string base64url_decode(std::string_view input) {
    auto decode_char = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };

    std::string out;
    out.reserve((input.size() * 3) / 4);
    int val = 0;
    int valb = -8;
    for (char c : input) {
        if (c == '=') break;
        const int d = decode_char(c);
        if (d < 0) throw std::invalid_argument("Caracter Base64URL invalido");
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

std::vector<unsigned char> hmac_sha256_raw(std::string_view data, std::string_view secret) {
    std::vector<unsigned char> mac(EVP_MAX_MD_SIZE);
    unsigned int mac_len = 0;
    if (HMAC(EVP_sha256(),
             secret.data(), static_cast<int>(secret.size()),
             reinterpret_cast<const unsigned char*>(data.data()), data.size(),
             mac.data(), &mac_len) == nullptr) {
        throw std::runtime_error("Error calculando HMAC-SHA256");
    }
    mac.resize(mac_len);
    return mac;
}

} // namespace

std::string hash_password(std::string_view password) {
    constexpr int kIterations = 600000;
    constexpr std::size_t kSaltLen = 16;
    constexpr std::size_t kHashLen = 32;

    std::array<unsigned char, kSaltLen> salt{};
    fill_random(salt.data(), salt.size());

    std::array<unsigned char, kHashLen> derived{};
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          kIterations, EVP_sha256(),
                          static_cast<int>(derived.size()), derived.data()) != 1) {
        throw std::runtime_error("Error en PKCS5_PBKDF2_HMAC");
    }

    return "pbkdf2_sha256$" + std::to_string(kIterations) + "$" +
           bytes_to_hex(salt.data(), salt.size()) + "$" +
           bytes_to_hex(derived.data(), derived.size());
}

bool verify_password(std::string_view password, std::string_view stored_hash) {
    const auto p1 = stored_hash.find('$');
    if (p1 == std::string_view::npos) return false;
    const auto p2 = stored_hash.find('$', p1 + 1);
    if (p2 == std::string_view::npos) return false;
    const auto p3 = stored_hash.find('$', p2 + 1);
    if (p3 == std::string_view::npos) return false;

    if (stored_hash.substr(0, p1) != "pbkdf2_sha256") return false;

    const int iterations = std::stoi(std::string(stored_hash.substr(p1 + 1, p2 - p1 - 1)));
    const auto salt = hex_to_bytes(stored_hash.substr(p2 + 1, p3 - p2 - 1));
    const auto expected = hex_to_bytes(stored_hash.substr(p3 + 1));
    if (iterations <= 0 || salt.empty() || expected.empty()) return false;

    std::vector<unsigned char> derived(expected.size());
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          salt.data(), static_cast<int>(salt.size()),
                          iterations, EVP_sha256(),
                          static_cast<int>(derived.size()), derived.data()) != 1) {
        return false;
    }

    const bool ok = (CRYPTO_memcmp(derived.data(), expected.data(), expected.size()) == 0);
    OPENSSL_cleanse(derived.data(), derived.size());
    return ok;
}

std::string jwt_sign_hs256(std::string_view payload_json, std::string_view secret) {
    static constexpr std::string_view kHeader = R"({"alg":"HS256","typ":"JWT"})";
    const std::string header_b64 = base64url_encode(
        reinterpret_cast<const unsigned char*>(kHeader.data()), kHeader.size());
    const std::string payload_b64 = base64url_encode(
        reinterpret_cast<const unsigned char*>(payload_json.data()), payload_json.size());

    const std::string signing_input = header_b64 + "." + payload_b64;
    const auto sig = hmac_sha256_raw(signing_input, secret);
    const std::string sig_b64 = base64url_encode(sig.data(), sig.size());

    return signing_input + "." + sig_b64;
}

std::string jwt_verify_hs256(std::string_view token, std::string_view secret) {
    const auto dot1 = token.find('.');
    if (dot1 == std::string_view::npos) throw std::runtime_error("JWT mal formado");
    const auto dot2 = token.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos || token.find('.', dot2 + 1) != std::string_view::npos) {
        throw std::runtime_error("JWT mal formado");
    }

    const std::string_view header_b64 = token.substr(0, dot1);
    const std::string_view payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
    const std::string_view sig_b64 = token.substr(dot2 + 1);

    const std::string signing_input = std::string(header_b64) + "." + std::string(payload_b64);
    const auto expected_sig = hmac_sha256_raw(signing_input, secret);
    const std::string provided_sig = base64url_decode(sig_b64);

    if (provided_sig.size() != expected_sig.size() ||
        CRYPTO_memcmp(provided_sig.data(), expected_sig.data(), expected_sig.size()) != 0) {
        throw std::runtime_error("Firma JWT invalida");
    }

    const std::string header_json = base64url_decode(header_b64);
    if (header_json.find("\"HS256\"") == std::string::npos) {
        throw std::runtime_error("Algoritmo JWT no permitido");
    }

    return base64url_decode(payload_b64);
}

} // namespace boveda::crypto