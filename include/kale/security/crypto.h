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

/**
 * Cryptographic hash algorithms for digest and HMAC primitives.
 */
enum class DigestAlgorithm : uint8_t {
    Sha256 = 0,
    Sha384 = 1,
    Sha512 = 2
};

/**
 * Compares two byte spans in constant time.
 * Returns true if both spans have equal length and identical bytes.
 */
bool constant_time_equals(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;

/**
 * Computes a cryptographic message digest over data.
 * @throws std::invalid_argument if alg is not a supported DigestAlgorithm.
 * @throws std::runtime_error on OpenSSL failure.
 */
std::vector<uint8_t> digest(DigestAlgorithm alg, std::span<const uint8_t> data);

/**
 * Computes an HMAC over data using key and the specified digest algorithm.
 * @throws std::invalid_argument if alg is not a supported DigestAlgorithm.
 * @throws std::length_error if key.size() exceeds INT_MAX.
 * @throws std::runtime_error on OpenSSL failure.
 */
std::vector<uint8_t> hmac(
    DigestAlgorithm alg,
    std::span<const uint8_t> key,
    std::span<const uint8_t> data);

/**
 * Fills out with cryptographically secure random bytes.
 * Empty spans succeed immediately. Returns false if out.size() exceeds INT_MAX
 * or the underlying CSPRNG fails.
 */
[[nodiscard]] bool random_bytes(std::span<uint8_t> out) noexcept;

/**
 * Generates count cryptographically secure random bytes.
 * @throws std::length_error if count exceeds INT_MAX.
 * @throws std::runtime_error if the underlying CSPRNG fails.
 */
std::vector<uint8_t> random_bytes(size_t count);

/**
 * Encodes bytes as lowercase hexadecimal.
 */
std::string hex_encode(std::span<const uint8_t> data);

/**
 * Decodes hexadecimal text (upper or lower case) to raw bytes.
 * Returns std::nullopt on odd length or any non-hex character.
 */
std::optional<std::vector<uint8_t>> hex_decode(std::string_view hex);

/**
 * Encodes bytes using RFC 4648 Section 4 standard Base64 ('+' and '/').
 */
std::string base64_encode(std::span<const uint8_t> data, bool pad = true);

/**
 * Decodes RFC 4648 Section 4 standard Base64 (padded or unpadded).
 * Rejects non-Base64 characters, whitespace, invalid padding, length % 4 == 1,
 * and non-zero trailing bits.
 */
std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded);

/**
 * Encodes bytes using RFC 4648 Section 5 unpadded Base64url ('-' and '_').
 */
std::string base64url_encode(std::span<const uint8_t> data);

/**
 * Decodes RFC 4648 Section 5 unpadded Base64url.
 * Rejects '+', '/', '=', whitespace, length % 4 == 1, and non-zero trailing bits.
 */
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
