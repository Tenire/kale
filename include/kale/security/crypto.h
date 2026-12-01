#ifndef KALE_SECURITY_CRYPTO_H
#define KALE_SECURITY_CRYPTO_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace kale {

enum class DigestAlgorithm : uint8_t {
    Sha256 = 0,
    Sha384 = 1,
    Sha512 = 2
};

// Compares equal-length inputs in constant time; different lengths fail immediately.
bool constant_time_equals(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;

// Throws for unsupported algorithms or backend failure.
std::vector<uint8_t> digest(DigestAlgorithm alg, std::span<const uint8_t> data);

// Throws for unsupported algorithms, keys exceeding INT_MAX, or backend failure.
std::vector<uint8_t> hmac(
    DigestAlgorithm alg,
    std::span<const uint8_t> key,
    std::span<const uint8_t> data);

// Empty spans succeed. Returns false above INT_MAX or on RNG failure.
[[nodiscard]] bool random_bytes(std::span<uint8_t> out) noexcept;

// Throws above INT_MAX or on RNG failure.
std::vector<uint8_t> random_bytes(size_t count);

// Emits lowercase hexadecimal.
std::string hex_encode(std::span<const uint8_t> data);

// Returns nullopt on odd length or non-hex characters.
std::optional<std::vector<uint8_t>> hex_decode(std::string_view hex);

std::string base64_encode(std::span<const uint8_t> data, bool pad = true);

// Accepts canonical padded or unpadded RFC 4648 Base64, without whitespace.
std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded);

std::string base64url_encode(std::span<const uint8_t> data);

// Accepts only canonical unpadded Base64url, without whitespace.
std::optional<std::vector<uint8_t>> base64url_decode(std::string_view encoded);

inline bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
    return constant_time_equals(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(a.data()), a.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(b.data()), b.size()));
}

inline std::vector<uint8_t> digest(DigestAlgorithm alg, std::string_view data) {
    return digest(
        alg,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()));
}

inline std::vector<uint8_t> hmac(
    DigestAlgorithm alg,
    std::string_view key,
    std::string_view data) {
    return hmac(
        alg,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(key.data()), key.size()),
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()));
}

inline std::string hex_encode(std::string_view data) {
    return hex_encode(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()));
}

inline std::string base64_encode(std::string_view data, bool pad = true) {
    return base64_encode(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()),
        pad);
}

inline std::string base64url_encode(std::string_view data) {
    return base64url_encode(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t *>(data.data()), data.size()));
}

} // namespace kale

#endif // KALE_SECURITY_CRYPTO_H
