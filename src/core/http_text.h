#ifndef KALE_SRC_HTTP_TEXT_H
#define KALE_SRC_HTTP_TEXT_H

#include <string_view>

#include "kale/core/http_util.h"

namespace kale {

constexpr unsigned char ascii_lower(unsigned char c) noexcept {
    return c >= 'A' && c <= 'Z' ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

constexpr bool is_ows(char c) noexcept { return c == ' ' || c == '\t'; }

constexpr std::string_view trim_ows(std::string_view text) noexcept {
    while (!text.empty() && is_ows(text.front())) text.remove_prefix(1);
    while (!text.empty() && is_ows(text.back())) text.remove_suffix(1);
    return text;
}

inline bool vary_contains(std::string_view list, std::string_view field) noexcept {
    while (!list.empty()) {
        const auto comma = list.find(',');
        const auto item = trim_ows(list.substr(0, comma));
        if (item == "*" || case_insensitive_equal(item, field)) return true;
        if (comma == std::string_view::npos) break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

constexpr int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    const auto lower = ascii_lower(static_cast<unsigned char>(c));
    return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
}

template <bool PlusAsSpace>
inline char next_url_byte(std::string_view &encoded) noexcept {
    const char c = encoded.front();
    encoded.remove_prefix(1);
    if (c == '%' && encoded.size() >= 2) {
        const int hi = hex_digit(encoded[0]);
        const int lo = hex_digit(encoded[1]);
        if (hi >= 0 && lo >= 0) {
            encoded.remove_prefix(2);
            return static_cast<char>((hi << 4) | lo);
        }
    }
    if constexpr (PlusAsSpace) {
        if (c == '+') return ' ';
    }
    return c;
}

inline bool url_decode_matches(std::string_view encoded, std::string_view target) noexcept {
    if (encoded.find_first_of("%+") == std::string_view::npos) return encoded == target;
    for (char c : target) {
        if (encoded.empty() || next_url_byte<true>(encoded) != c) return false;
    }
    return encoded.empty();
}

} // namespace kale

#endif // KALE_SRC_HTTP_TEXT_H
