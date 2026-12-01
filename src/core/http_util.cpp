#include "kale/core/http_util.h"
#include "core/http_text.h"

#include <algorithm>
#include <utility>
#include <vector>
namespace kale {

bool CaseInsensitiveLess::operator()(std::string_view lhs, std::string_view rhs) const noexcept {
    const size_t len = std::min(lhs.size(), rhs.size());
    for (size_t i = 0; i < len; ++i) {
        const auto lower1 = ascii_lower(lhs[i]);
        const auto lower2 = ascii_lower(rhs[i]);
        if (lower1 != lower2) {
            return lower1 < lower2;
        }
    }
    return lhs.size() < rhs.size();
}

bool case_insensitive_equal(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (ascii_lower(lhs[i]) != ascii_lower(rhs[i])) {
            return false;
        }
    }
    return true;
}

bool is_valid_header_name(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    for (char c : name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        if (uc <= 32 || uc >= 127) {
            return false;
        }
        switch (c) {
            case '(': case ')': case '<': case '>': case '@':
            case ',': case ';': case ':': case '\\': case '"':
            case '/': case '[': case ']': case '?': case '=':
            case '{': case '}':
                return false;
            default:
                break;
        }
    }
    return true;
}

bool is_valid_header_value(std::string_view value) noexcept {
    for (char c : value) {
        if (c == '\r' || c == '\n' || c == '\0') {
            return false;
        }
    }
    return true;
}


bool is_valid_status_code(int status) noexcept {
    return status >= 100 && status <= 999;
}

bool is_valid_reason_phrase(std::string_view phrase) noexcept {
    for (char c : phrase) {
        const unsigned char uc = static_cast<unsigned char>(c);
        const bool valid = (uc == '\t' || uc == ' ' || (uc >= 0x21 && uc <= 0x7e) || uc >= 0x80);
        if (!valid) {
            return false;
        }
    }
    return true;
}

std::string url_encode(std::string_view str) {
    static constexpr char hex_chars[] = "0123456789ABCDEF";
    std::string encoded;
    size_t out_len = 0;
    for (unsigned char c : str) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            out_len += 1;
        } else {
            out_len += 3;
        }
    }
    encoded.reserve(out_len);

    for (unsigned char c : str) {
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            encoded.push_back(static_cast<char>(c));
        } else {
            encoded.push_back('%');
            encoded.push_back(hex_chars[(c >> 4) & 0x0F]);
            encoded.push_back(hex_chars[c & 0x0F]);
        }
    }
    return encoded;
}

std::string url_decode(std::string_view str) {
    std::string decoded;
    decoded.reserve(str.size());

    while (!str.empty()) decoded.push_back(next_url_byte<true>(str));
    return decoded;
}

std::string path_percent_decode(std::string_view str) {
    std::string decoded;
    decoded.reserve(str.size());

    while (!str.empty()) decoded.push_back(next_url_byte<false>(str));

    return decoded;
}
bool PathUtil::needs_normalization(std::string_view path, bool preserve_trailing_slash) noexcept {
    if (path.empty()) {
        return true;
    }

    const size_t n = path.size();
    const bool rooted = (path.front() == '/');

    if (rooted) {
        if (n == 1) {
            return false;
        }

        if (path.back() == '/') {
            if (!preserve_trailing_slash) {
                return true;
            }
            if (n >= 2 && path[n - 2] == '/') {
                return true;
            }
        }

        size_t i = 0;
        while (i < n) {
            if (path[i] == '/') {
                if (i + 1 < n && path[i + 1] == '/') {
                    return true;
                }
                ++i;
                continue;
            }

            const size_t start = i;
            while (i < n && path[i] != '/') {
                ++i;
            }
            const std::string_view seg = path.substr(start, i - start);
            if (seg == "." || seg == "..") {
                return true;
            }
        }
        return false;
    } else {
        if (path == ".") {
            return false;
        }

        if (path.back() == '/') {
            if (!preserve_trailing_slash) {
                return true;
            }
            if (n >= 2 && path[n - 2] == '/') {
                return true;
            }
        }

        bool has_non_dotdot = false;
        size_t i = 0;
        while (i < n) {
            if (path[i] == '/') {
                if (i + 1 < n && path[i + 1] == '/') {
                    return true;
                }
                ++i;
                continue;
            }

            const size_t start = i;
            while (i < n && path[i] != '/') {
                ++i;
            }
            const std::string_view seg = path.substr(start, i - start);
            if (seg == ".") {
                return true;
            } else if (seg == "..") {
                if (has_non_dotdot) {
                    return true;
                }
            } else {
                has_non_dotdot = true;
            }
        }
        return false;
    }
}

std::string PathUtil::clean_path(std::string_view path) {
    if (!needs_normalization(path)) {
        return std::string(path);
    }

    if (path.empty()) {
        return ".";
    }

    const bool rooted = (path.front() == '/');
    const size_t n = path.size();

    if (rooted && path.find_first_not_of('/') == std::string_view::npos) {
        return "/";
    }

    std::vector<std::string_view> segments;
    size_t i = 0;
    while (i < n) {
        while (i < n && path[i] == '/') {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t start = i;
        while (i < n && path[i] != '/') {
            ++i;
        }
        std::string_view seg = path.substr(start, i - start);
        if (seg == ".") {
            continue;
        } else if (seg == "..") {
            if (!segments.empty() && segments.back() != "..") {
                segments.pop_back();
            } else if (!rooted) {
                segments.push_back(seg);
            }
        } else {
            segments.push_back(seg);
        }
    }

    if (rooted) {
        if (segments.empty()) {
            return "/";
        }
        std::string res;
        for (const auto &seg : segments) {
            res.push_back('/');
            res.append(seg);
        }
        return res;
    } else {
        if (segments.empty()) {
            return ".";
        }
        std::string res;
        bool first = true;
        for (const auto &seg : segments) {
            if (!first) {
                res.push_back('/');
            }
            first = false;
            res.append(seg);
        }
        return res;
    }
}


std::map<std::string, std::string, std::less<>> split_query(std::string_view query_str) {
    std::map<std::string, std::string, std::less<>> params;
    while (!query_str.empty()) {
        size_t amp = query_str.find('&');
        std::string_view field = (amp != std::string_view::npos) ? query_str.substr(0, amp) : query_str;
        if (!field.empty()) {
            size_t eq = field.find('=');
            if (eq != std::string_view::npos) {
                std::string k = url_decode(field.substr(0, eq));
                if (!k.empty()) {
                    std::string v = url_decode(field.substr(eq + 1));
                    params.emplace(std::move(k), std::move(v));
                }
            } else {
                std::string k = url_decode(field);
                if (!k.empty()) {
                    params.emplace(std::move(k), "");
                }
            }
        }
        if (amp == std::string_view::npos) {
            break;
        }
        query_str.remove_prefix(amp + 1);
    }
    return params;
}

} // namespace kale
