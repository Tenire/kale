#ifndef KALE_HTTP_UTIL_H
#define KALE_HTTP_UTIL_H

#include <charconv>
#include <cmath>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

#include "kale/core/http_status.h"

namespace kale {

struct CaseInsensitiveLess {
    using is_transparent = void;

    bool operator()(std::string_view lhs, std::string_view rhs) const noexcept;
};

inline bool case_insensitive_equal(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (size_t i = 0; i < lhs.size(); ++i) {
        const unsigned char c1 = static_cast<unsigned char>(lhs[i]);
        const unsigned char c2 = static_cast<unsigned char>(rhs[i]);
        const unsigned char lower1 = (c1 >= 'A' && c1 <= 'Z') ? static_cast<unsigned char>(c1 + ('a' - 'A')) : c1;
        const unsigned char lower2 = (c2 >= 'A' && c2 <= 'Z') ? static_cast<unsigned char>(c2 + ('a' - 'A')) : c2;
        if (lower1 != lower2) {
            return false;
        }
    }
    return true;
}


bool is_valid_header_name(std::string_view name) noexcept;

bool is_valid_header_value(std::string_view value) noexcept;

bool is_valid_status_code(int status) noexcept;

constexpr bool is_valid_status_code(HttpStatus status) noexcept {
    const int code = to_status_code(status);
    return code >= 100 && code <= 999;
}

bool is_valid_reason_phrase(std::string_view phrase) noexcept;

namespace detail {

template <typename T>
inline constexpr bool is_character_type_v =
    std::is_same_v<T, char> || std::is_same_v<T, signed char> || std::is_same_v<T, unsigned char> ||
    std::is_same_v<T, wchar_t> || std::is_same_v<T, char8_t> || std::is_same_v<T, char16_t> ||
    std::is_same_v<T, char32_t>;

template <typename T>
inline constexpr bool is_parse_param_scalar_v =
    std::is_same_v<T, bool> || std::is_floating_point_v<T> ||
    (std::is_integral_v<T> && !is_character_type_v<T>);

} // namespace detail

template <typename T>
concept ParamScalar = detail::is_parse_param_scalar_v<T>;

// Parses a whole scalar token; empty or malformed input returns nullopt.
template <typename T>
    requires detail::is_parse_param_scalar_v<T>
std::optional<T> parse_param(std::string_view raw) noexcept {
    if (raw.empty()) {
        return std::nullopt;
    }
    if constexpr (std::is_same_v<T, bool>) {
        if (raw == "true" || raw == "1") {
            return true;
        }
        if (raw == "false" || raw == "0") {
            return false;
        }
        return std::nullopt;
    } else {
        T value{};
        const char *first = raw.data();
        const char *last = raw.data() + raw.size();
        const auto result = std::from_chars(first, last, value);
        if (result.ec != std::errc{} || result.ptr != last) {
            return std::nullopt;
        }
        if constexpr (std::is_floating_point_v<T>) {
            if (!std::isfinite(value)) {
                return std::nullopt;
            }
        }
        return value;
    }
}

// Query percent-encoding (space encodes as %20).
std::string url_encode(std::string_view str);

// Form query decoding ('+' decodes to space).
std::string url_decode(std::string_view str);

// Path percent-decoding (preserves '+').
std::string path_percent_decode(std::string_view str);

class PathUtil {
public:
    PathUtil() = delete;
    static bool needs_normalization(std::string_view path, bool preserve_trailing_slash = false) noexcept;
    static std::string clean_path(std::string_view path);
};

std::map<std::string, std::string, std::less<>> split_query(std::string_view query_str);

} // namespace kale

#endif // KALE_HTTP_UTIL_H
