#include "kale/http/content_disposition.h"

#include <string>
#include <string_view>

namespace kale {
namespace {

constexpr char kHex[] = "0123456789ABCDEF";

constexpr bool is_control(unsigned char ch) noexcept {
    return ch <= 0x1FU || ch == 0x7FU;
}

// RFC 5987 section 3.2.1 attr-char.
constexpr bool is_attr_char(unsigned char ch) noexcept {
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) return true;
    switch (ch) {
        case '!': case '#': case '$': case '&': case '+': case '-': case '.':
        case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

} // namespace

std::string format_content_disposition(ContentDispositionType type, std::string_view filename) {
    std::string out(type == ContentDispositionType::Inline ? "inline" : "attachment");

    std::string cleaned;
    cleaned.reserve(filename.size());
    for (const char raw : filename) {
        const auto ch = static_cast<unsigned char>(raw);
        if (!is_control(ch)) cleaned.push_back(static_cast<char>(ch));
    }
    if (cleaned.empty()) return out;

    out += "; filename=\"";
    for (const char raw : cleaned) {
        const auto ch = static_cast<unsigned char>(raw);
        if (ch == '"' || ch == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(ch));
        } else if (ch >= 0x20U && ch <= 0x7EU) {
            out.push_back(static_cast<char>(ch));
        } else {
            out.push_back('_');
        }
    }
    out.push_back('"');

    bool needs_extended = false;
    for (const char raw : cleaned) {
        if (!is_attr_char(static_cast<unsigned char>(raw))) {
            needs_extended = true;
            break;
        }
    }
    if (!needs_extended) return out;

    out += "; filename*=UTF-8''";
    for (const char raw : cleaned) {
        const auto ch = static_cast<unsigned char>(raw);
        if (is_attr_char(ch)) {
            out.push_back(static_cast<char>(ch));
        } else {
            out.push_back('%');
            out.push_back(kHex[ch >> 4U]);
            out.push_back(kHex[ch & 0x0FU]);
        }
    }
    return out;
}

} // namespace kale
