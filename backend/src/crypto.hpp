#pragma once

#include <array>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace boveda::crypto {

constexpr std::size_t kKeySize = 32;   // 256 bits
constexpr std::size_t kNonceSize = 12; // 96 bits (estándar GCM)
constexpr std::size_t kTagSize = 16;   // 128 bits

struct AesGcmPayload {
    std::vector<unsigned char> ciphertext;
    std::array<unsigned char, kNonceSize> nonce{};
    std::array<unsigned char, kTagSize> tag{};
};

struct SealedEnvelope {
    std::vector<unsigned char> ciphertext;
    std::string doc_nonce_hex;
    std::string doc_tag_hex;
    std::string wrapped_dek_hex;
    std::string dek_nonce_hex;
    std::string dek_tag_hex;
};

std::string sha256_hex(std::string_view data);
std::string bytes_to_hex(const unsigned char* data, std::size_t len);
std::vector<unsigned char> hex_to_bytes(std::string_view hex);
std::array<unsigned char, kKeySize> parse_key_hex(std::string_view hex);

SealedEnvelope envelope_encrypt(
    const std::array<unsigned char, kKeySize>& master_key,
    std::string_view plaintext,
    std::string_view aad
);

std::vector<unsigned char> envelope_decrypt(
    const std::array<unsigned char, kKeySize>& master_key,
    const std::vector<unsigned char>& ciphertext,
    std::string_view doc_nonce_hex,
    std::string_view doc_tag_hex,
    std::string_view wrapped_dek_hex,
    std::string_view dek_nonce_hex,
    std::string_view dek_tag_hex,
    std::string_view aad
);

std::string hash_password(std::string_view password);
bool verify_password(std::string_view password, std::string_view stored_hash);

std::string jwt_sign_hs256(std::string_view payload_json, std::string_view secret);
std::string jwt_verify_hs256(std::string_view token, std::string_view secret);

} // namespace boveda::crypto