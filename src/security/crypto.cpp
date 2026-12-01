#include "kale/security/crypto.h"
#include "core/http_text.h"
#include "http/base64_codec.h"

#include <climits>
#include <stdexcept>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

namespace kale {
namespace {

const EVP_MD *resolve_evp_md(DigestAlgorithm alg) {
    switch (alg) {
        case DigestAlgorithm::Sha256:
            return EVP_sha256();
        case DigestAlgorithm::Sha384:
            return EVP_sha384();
        case DigestAlgorithm::Sha512:
            return EVP_sha512();
    }
    throw std::invalid_argument("Unsupported digest algorithm");
}


} // namespace

bool constant_time_equals(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    if (a.empty()) {
        return true;
    }
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::vector<uint8_t> digest(DigestAlgorithm alg, std::span<const uint8_t> data) {
    const EVP_MD *md = resolve_evp_md(alg);
    const int md_size = EVP_MD_size(md);
    if (md_size <= 0) {
        throw std::runtime_error("Invalid OpenSSL digest size");
    }

    std::vector<uint8_t> out(static_cast<size_t>(md_size));
    unsigned int out_len = 0;
    static constexpr uint8_t empty_byte = 0;
    const uint8_t *in_ptr = data.empty() ? &empty_byte : data.data();

    if (EVP_Digest(in_ptr, data.size(), out.data(), &out_len, md, nullptr) != 1 ||
        out_len != out.size()) {
        throw std::runtime_error("OpenSSL EVP_Digest failed");
    }
    return out;
}

std::vector<uint8_t> hmac(
    DigestAlgorithm alg,
    std::span<const uint8_t> key,
    std::span<const uint8_t> data) {
    const EVP_MD *md = resolve_evp_md(alg);
    if (key.size() > static_cast<size_t>(INT_MAX)) {
        throw std::length_error("HMAC key is too large");
    }

    const int md_size = EVP_MD_size(md);
    if (md_size <= 0) {
        throw std::runtime_error("Invalid OpenSSL digest size");
    }

    std::vector<uint8_t> out(static_cast<size_t>(md_size));
    unsigned int out_len = 0;
    static constexpr uint8_t empty_byte = 0;
    const uint8_t *key_ptr = key.empty() ? &empty_byte : key.data();
    const uint8_t *data_ptr = data.empty() ? &empty_byte : data.data();

    if (!HMAC(md, key_ptr, static_cast<int>(key.size()),
              data_ptr, data.size(), out.data(), &out_len) ||
        out_len != out.size()) {
        throw std::runtime_error("OpenSSL HMAC failed");
    }
    return out;
}

bool random_bytes(std::span<uint8_t> out) noexcept {
    if (out.empty()) {
        return true;
    }
    if (out.size() > static_cast<size_t>(INT_MAX)) {
        return false;
    }
    return RAND_bytes(out.data(), static_cast<int>(out.size())) == 1;
}

std::vector<uint8_t> random_bytes(size_t count) {
    if (count > static_cast<size_t>(INT_MAX)) {
        throw std::length_error("Random byte request is too large");
    }
    std::vector<uint8_t> out(count);
    if (!random_bytes(std::span<uint8_t>(out))) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return out;
}

std::string hex_encode(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::optional<std::vector<uint8_t>> hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hex_digit(hex[i]);
        const int lo = hex_digit(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string base64_encode(std::span<const uint8_t> data, bool pad) {
    return encode_base64_bytes(data, Base64Alphabet::Standard, pad);
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded) {
    return decode_base64_bytes<std::vector<uint8_t>>(encoded, Base64Alphabet::Standard, Base64Padding::Optional);
}

std::string base64url_encode(std::span<const uint8_t> data) {
    return encode_base64_bytes(data, Base64Alphabet::Url, false);
}

std::optional<std::vector<uint8_t>> base64url_decode(std::string_view encoded) {
    return decode_base64_bytes<std::vector<uint8_t>>(encoded, Base64Alphabet::Url, Base64Padding::Forbidden);
}

} // namespace kale
