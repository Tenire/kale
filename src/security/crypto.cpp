#include "kale/security/crypto.h"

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

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

std::string encode_base64_impl(std::span<const uint8_t> data, const char *table, bool pad) {
    if (data.empty()) {
        return {};
    }

    const size_t full_groups = data.size() / 3;
    const size_t rem = data.size() % 3;
    size_t out_len = full_groups * 4;
    if (rem > 0) {
        out_len += pad ? 4 : (rem + 1);
    }

    std::string out;
    out.reserve(out_len);

    size_t i = 0;
    while (i + 3 <= data.size()) {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16) |
            (static_cast<uint32_t>(data[i + 1]) << 8) |
            static_cast<uint32_t>(data[i + 2]);
        out.push_back(table[(triple >> 18) & 0x3Fu]);
        out.push_back(table[(triple >> 12) & 0x3Fu]);
        out.push_back(table[(triple >> 6) & 0x3Fu]);
        out.push_back(table[triple & 0x3Fu]);
        i += 3;
    }

    if (rem == 1) {
        const uint32_t triple = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(table[(triple >> 18) & 0x3Fu]);
        out.push_back(table[(triple >> 12) & 0x3Fu]);
        if (pad) {
            out.push_back('=');
            out.push_back('=');
        }
    } else if (rem == 2) {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16) |
            (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(table[(triple >> 18) & 0x3Fu]);
        out.push_back(table[(triple >> 12) & 0x3Fu]);
        out.push_back(table[(triple >> 6) & 0x3Fu]);
        if (pad) {
            out.push_back('=');
        }
    }

    return out;
}

int decode_base64_char(char c, bool url) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == (url ? '-' : '+')) {
        return 62;
    }
    if (c == (url ? '_' : '/')) {
        return 63;
    }
    return -1;
}

std::optional<std::vector<uint8_t>> decode_base64_impl(std::string_view encoded, bool url) {
    if (encoded.empty()) {
        return std::vector<uint8_t>{};
    }

    size_t data_len = encoded.size();
    if (url) {
        if (encoded.size() % 4 == 1) {
            return std::nullopt;
        }
    } else {
        const size_t pad_pos = encoded.find('=');
        if (pad_pos != std::string_view::npos) {
            data_len = pad_pos;
            const size_t pad_len = encoded.size() - pad_pos;
            if (encoded.size() % 4 != 0 || pad_len > 2 || data_len % 4 == 1) {
                return std::nullopt;
            }
            for (size_t i = pad_pos; i < encoded.size(); ++i) {
                if (encoded[i] != '=') {
                    return std::nullopt;
                }
            }
        } else if (data_len % 4 == 1) {
            return std::nullopt;
        }
    }

    std::vector<uint8_t> out;
    out.reserve((data_len / 4) * 3 + (data_len % 4 == 0 ? 0 : (data_len % 4) - 1));

    uint32_t buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < data_len; ++i) {
        const int val = decode_base64_char(encoded[i], url);
        if (val < 0) {
            return std::nullopt;
        }
        buffer = (buffer << 6) | static_cast<uint32_t>(val);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFFu));
        }
    }

    if (bits != 0 && (buffer & ((1u << bits) - 1u)) != 0u) {
        return std::nullopt;
    }

    return out;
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
        const int hi = hex_nibble(hex[i]);
        const int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string base64_encode(std::span<const uint8_t> data, bool pad) {
    static constexpr char kStdTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return encode_base64_impl(data, kStdTable, pad);
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view encoded) {
    return decode_base64_impl(encoded, false);
}

std::string base64url_encode(std::span<const uint8_t> data) {
    static constexpr char kUrlTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return encode_base64_impl(data, kUrlTable, false);
}

std::optional<std::vector<uint8_t>> base64url_decode(std::string_view encoded) {
    return decode_base64_impl(encoded, true);
}

} // namespace kale
