#ifndef KALE_SRC_BASE64_CODEC_H
#define KALE_SRC_BASE64_CODEC_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace kale {

enum class Base64Alphabet { Standard, Url };
enum class Base64Padding { Required, Optional, Forbidden };

inline constexpr std::string_view base64_alphabet(Base64Alphabet alphabet) noexcept {
    return alphabet == Base64Alphabet::Url
        ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
}

inline std::string encode_base64_bytes(std::span<const uint8_t> bytes,
                                       Base64Alphabet alphabet, bool pad) {
    const auto table = base64_alphabet(alphabet);
    const auto tail = bytes.size() % 3;
    std::string result;
    result.reserve(bytes.size() / 3 * 4 + (tail ? (pad ? 4 : tail + 1) : 0));
    std::size_t i = 0;
    for (; i < bytes.size() - tail; i += 3) {
        const uint32_t group = (uint32_t{bytes[i]} << 16) |
                               (uint32_t{bytes[i + 1]} << 8) | bytes[i + 2];
        result.push_back(table[group >> 18]);
        result.push_back(table[(group >> 12) & 63u]);
        result.push_back(table[(group >> 6) & 63u]);
        result.push_back(table[group & 63u]);
    }
    if (tail) {
        const uint32_t group = (uint32_t{bytes[i]} << 8) | (tail == 2 ? bytes[i + 1] : 0u);
        result.push_back(table[group >> 10]);
        result.push_back(table[(group >> 4) & 63u]);
        if (tail == 2) result.push_back(table[(group << 2) & 63u]);
    }
    if (pad && tail) result.append(3 - tail, '=');
    return result;
}

inline int base64_digit(char c, Base64Alphabet alphabet) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    const auto table = base64_alphabet(alphabet);
    if (c == table[62]) return 62;
    if (c == table[63]) return 63;
    return -1;
}

template <typename Output>
std::optional<Output> decode_base64_bytes(std::string_view input,
                                         Base64Alphabet alphabet, Base64Padding policy) {
    const auto count = input.substr(0, input.find('=')).size();
    const auto tail = count % 4;
    const auto padding = input.size() - count;
    if (tail == 1) return std::nullopt;
    if (padding) {
        if (policy == Base64Padding::Forbidden || tail == 0 || padding != 4 - tail ||
            input.substr(count).find_first_not_of('=') != std::string_view::npos) return std::nullopt;
    } else if (tail && policy == Base64Padding::Required) {
        return std::nullopt;
    }

    Output result;
    result.reserve(count / 4 * 3 + (tail ? tail - 1 : 0));
    uint32_t bits = 0;
    unsigned pending = 0;
    for (char c : input.substr(0, count)) {
        const int digit = base64_digit(c, alphabet);
        if (digit < 0) return std::nullopt;
        bits = (bits << 6) | static_cast<uint32_t>(digit);
        pending += 6;
        if (pending >= 8) {
            pending -= 8;
            result.push_back(static_cast<typename Output::value_type>((bits >> pending) & 255u));
        }
    }
    if (bits & ((1u << pending) - 1u)) return std::nullopt;
    return result;
}

} // namespace kale

#endif // KALE_SRC_BASE64_CODEC_H
