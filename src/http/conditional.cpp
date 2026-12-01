#include "kale/http/conditional.h"

#include <array>
#include <cstring>

#include "core/http_text.h"
#include "kale/core/context.h"
#include "kale/core/http_method.h"
#include "kale/core/http_status.h"

namespace kale {
namespace {

struct ParsedETag {
    bool valid{false};
    bool weak{false};
    std::string_view opaque{};
};

// RFC 9110 §8.8.3: entity-tag = [ %s"W/" ] DQUOTE *etagc DQUOTE
ParsedETag parse_entity_tag(std::string_view tag) noexcept {
    ParsedETag parsed;
    if (tag.starts_with("W/")) {
        parsed.weak = true;
        tag.remove_prefix(2);
    }
    if (tag.size() < 2 || tag.front() != '"' || tag.back() != '"') {
        return {};
    }
    const std::string_view inner = tag.substr(1, tag.size() - 2);
    for (char c : inner) {
        const auto uc = static_cast<unsigned char>(c);
        const bool is_etagc = (uc == 0x21) || (uc >= 0x23 && uc <= 0x7E) || (uc >= 0x80);
        if (!is_etagc) {
            return {};
        }
    }
    parsed.valid = true;
    parsed.opaque = tag;
    return parsed;
}

// Extracts the next comma-separated list item while respecting double-quoted spans.
bool next_etag_token(std::string_view &header, std::string_view &token) noexcept {
    while (!header.empty()) {
        while (!header.empty() && (is_ows(header.front()) || header.front() == ',')) {
            header.remove_prefix(1);
        }
        if (header.empty()) return false;

        size_t pos = 0;
        bool in_quotes = false;
        while (pos < header.size()) {
            const char c = header[pos];
            if (c == '"') {
                in_quotes = !in_quotes;
            } else if (c == ',' && !in_quotes) {
                break;
            }
            ++pos;
        }

        token = trim_ows(header.substr(0, pos));
        header.remove_prefix(pos);
        if (!header.empty() && header.front() == ',') {
            header.remove_prefix(1);
        }
        if (!token.empty()) {
            return true;
        }
    }
    return false;
}

bool try_parse_format(const char *input, const char *fmt, std::time_t &out) noexcept {
    struct tm tm_buf{};
    const char *end = strptime(input, fmt, &tm_buf);
    if (end == nullptr || *end != '\0') {
        return false;
    }
    out = timegm(&tm_buf);
    return true;
}

} // namespace

bool etag_strong_match(std::string_view a, std::string_view b) noexcept {
    const ParsedETag lhs = parse_entity_tag(a);
    const ParsedETag rhs = parse_entity_tag(b);
    return lhs.valid && rhs.valid && !lhs.weak && !rhs.weak && lhs.opaque == rhs.opaque;
}

bool etag_weak_match(std::string_view a, std::string_view b) noexcept {
    const ParsedETag lhs = parse_entity_tag(a);
    const ParsedETag rhs = parse_entity_tag(b);
    return lhs.valid && rhs.valid && lhs.opaque == rhs.opaque;
}

bool evaluate_if_match(
    std::string_view header,
    std::string_view etag,
    RepresentationPresence presence
) noexcept {
    header = trim_ows(header);
    if (header.empty()) return false;
    if (header == "*") {
        return presence == RepresentationPresence::Present;
    }
    if (presence == RepresentationPresence::Missing) return false;

    std::string_view token;
    while (next_etag_token(header, token)) {
        if (etag_strong_match(token, etag)) {
            return true;
        }
    }
    return false;
}

bool evaluate_if_none_match(
    std::string_view header,
    std::string_view etag,
    RepresentationPresence presence
) noexcept {
    header = trim_ows(header);
    if (header.empty()) return false;
    if (header == "*") {
        return presence == RepresentationPresence::Present;
    }
    if (presence == RepresentationPresence::Missing) return false;

    std::string_view token;
    while (next_etag_token(header, token)) {
        if (etag_weak_match(token, etag)) {
            return true;
        }
    }
    return false;
}

bool evaluate_if_modified_since(std::string_view header, std::time_t last_modified) noexcept {
    const auto parsed = parse_http_date(header);
    if (!parsed.has_value()) {
        return true;
    }
    return last_modified > *parsed;
}

bool evaluate_if_unmodified_since(std::string_view header, std::time_t last_modified) noexcept {
    const auto parsed = parse_http_date(header);
    if (!parsed.has_value()) {
        return true;
    }
    return last_modified <= *parsed;
}

std::optional<std::time_t> parse_http_date(std::string_view text) noexcept {
    text = trim_ows(text);
    std::array<char, 64> buffer{};
    if (text.empty() || text.size() >= buffer.size()) {
        return std::nullopt;
    }
    if (text.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }

    std::memcpy(buffer.data(), text.data(), text.size());
    buffer[text.size()] = '\0';

    std::time_t parsed = 0;
    if (try_parse_format(buffer.data(), "%a, %d %b %Y %H:%M:%S GMT", parsed) ||
        try_parse_format(buffer.data(), "%A, %d-%b-%y %H:%M:%S GMT", parsed) ||
        try_parse_format(buffer.data(), "%a %b %e %H:%M:%S %Y", parsed)) {
        return parsed;
    }
    return std::nullopt;
}

std::string format_http_date(std::time_t timestamp) {
    struct tm tm_buf{};
    if (gmtime_r(&timestamp, &tm_buf) == nullptr) {
        return {};
    }
    char buf[64];
    const size_t len = strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tm_buf);
    return std::string(buf, len);
}

ConditionalResult evaluate_preconditions(
    const Context &ctx,
    std::string_view etag,
    RepresentationPresence presence,
    std::optional<std::time_t> last_modified
) noexcept {
    if (ctx.has_header("If-Match")) {
        if (!evaluate_if_match(ctx.header_view("If-Match"), etag, presence)) {
            return ConditionalResult::PreconditionFailed;
        }
    } else if (ctx.has_header("If-Unmodified-Since") && last_modified.has_value()) {
        if (!evaluate_if_unmodified_since(ctx.header_view("If-Unmodified-Since"), *last_modified)) {
            return ConditionalResult::PreconditionFailed;
        }
    }

    const bool is_get_or_head = (ctx.method() == HttpMethod::GET || ctx.method() == HttpMethod::HEAD);

    if (ctx.has_header("If-None-Match")) {
        if (evaluate_if_none_match(ctx.header_view("If-None-Match"), etag, presence)) {
            return is_get_or_head ? ConditionalResult::NotModified
                                  : ConditionalResult::PreconditionFailed;
        }
    } else if (ctx.has_header("If-Modified-Since") && last_modified.has_value() && is_get_or_head) {
        if (!evaluate_if_modified_since(ctx.header_view("If-Modified-Since"), *last_modified)) {
            return ConditionalResult::NotModified;
        }
    }

    return ConditionalResult::Proceed;
}

void reply_not_modified(
    Context &ctx,
    std::string_view etag,
    std::optional<std::time_t> last_modified,
    std::string_view cache_control,
    std::string_view vary
) {
    ctx.raw_resp().clear_output_body();
    ctx.erase_resp_header("Content-Encoding");
    ctx.erase_resp_header("Transfer-Encoding");
    ctx.erase_resp_header("Content-Range");
    ctx.erase_resp_header("Content-Length");
    ctx.set_status(HttpStatus::NotModified);
    if (!etag.empty()) {
        ctx.set_header("ETag", etag);
    }
    if (last_modified.has_value()) {
        ctx.set_header("Last-Modified", format_http_date(*last_modified));
    }
    if (!cache_control.empty()) {
        ctx.set_header("Cache-Control", cache_control);
    }
    if (!vary.empty()) {
        ctx.set_header("Vary", vary);
    }
}

} // namespace kale
