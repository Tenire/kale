#include "kale/http/range.h"

#include "kale/core/context.h"
#include "kale/core/error_response.h"
#include "kale/core/http_error.h"
#include "kale/core/http_status.h"

#include <array>
#include <cstring>
#include <limits>

namespace kale {
namespace {

constexpr bool is_ows(char c) noexcept {
    return c == ' ' || c == '\t';
}

std::string_view trim_ows(std::string_view text) noexcept {
    while (!text.empty() && is_ows(text.front())) text.remove_prefix(1);
    while (!text.empty() && is_ows(text.back())) text.remove_suffix(1);
    return text;
}

char ascii_lower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool ascii_iequals(std::string_view lhs, std::string_view rhs) noexcept {
    if (lhs.size() != rhs.size()) return false;
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (ascii_lower(lhs[i]) != ascii_lower(rhs[i])) return false;
    }
    return true;
}

bool ascii_istarts_with(std::string_view text, std::string_view prefix) noexcept {
    return text.size() >= prefix.size() && ascii_iequals(text.substr(0, prefix.size()), prefix);
}

// Saturates at UINT64_MAX so oversized offsets clamp instead of wrapping.
bool parse_decimal(std::string_view text, uint64_t &value) noexcept {
    if (text.empty()) return false;
    constexpr uint64_t max = std::numeric_limits<uint64_t>::max();
    uint64_t result = 0;
    for (char c : text) {
        if (c < '0' || c > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (result > (max - digit) / 10) {
            result = max;
        } else {
            result = result * 10 + digit;
        }
    }
    value = result;
    return true;
}

bool is_weak_validator(std::string_view tag) noexcept {
    return ascii_istarts_with(tag, "W/");
}

// Stack buffer keeps HTTP-date parsing allocation-free inside noexcept.
bool parse_http_date(std::string_view text, std::time_t &out) noexcept {
    std::array<char, 64> buffer{};
    if (text.size() >= buffer.size()) return false;
    std::memcpy(buffer.data(), text.data(), text.size());
    buffer[text.size()] = '\0';

    struct tm tm_buf{};
    if (strptime(buffer.data(), "%a, %d %b %Y %H:%M:%S GMT", &tm_buf) != nullptr) {
        out = timegm(&tm_buf);
        return true;
    }
    if (strptime(buffer.data(), "%A, %d-%b-%y %H:%M:%S GMT", &tm_buf) != nullptr) {
        out = timegm(&tm_buf);
        return true;
    }
    if (strptime(buffer.data(), "%a %b %e %H:%M:%S %Y", &tm_buf) != nullptr) {
        out = timegm(&tm_buf);
        return true;
    }
    return false;
}

} // namespace

ByteRangeSpec parse_byte_range_spec(std::string_view range_header) noexcept {
    ByteRangeSpec spec;
    range_header = trim_ows(range_header);
    if (range_header.empty()) return spec;

    const size_t equals = range_header.find('=');
    if (equals == std::string_view::npos) {
        // A bare `bytes` token is malformed; other bare tokens are unsupported units.
        spec.status = ascii_iequals(range_header, "bytes")
                          ? ByteRangeSpecStatus::Invalid
                          : ByteRangeSpecStatus::Absent;
        return spec;
    }

    if (!ascii_iequals(trim_ows(range_header.substr(0, equals)), "bytes")) {
        return spec;
    }

    std::string_view value = trim_ows(range_header.substr(equals + 1));
    if (value.find(',') != std::string_view::npos) {
        // Multi-range is unsupported: ignore Range and serve 200 OK.
        return spec;
    }
    if (value.empty()) {
        spec.status = ByteRangeSpecStatus::Invalid;
        return spec;
    }

    const size_t dash = value.find('-');
    if (dash == std::string_view::npos) {
        spec.status = ByteRangeSpecStatus::Invalid;
        return spec;
    }

    const std::string_view first = value.substr(0, dash);
    const std::string_view last = value.substr(dash + 1);

    if (first.empty()) {
        uint64_t suffix_length = 0;
        if (!parse_decimal(last, suffix_length) || suffix_length == 0) {
            spec.status = ByteRangeSpecStatus::Invalid;
            return spec;
        }
        spec.status = ByteRangeSpecStatus::Valid;
        spec.kind = ByteRangeSpec::Kind::Suffix;
        spec.first = suffix_length;
        return spec;
    }

    uint64_t start = 0;
    if (!parse_decimal(first, start)) {
        spec.status = ByteRangeSpecStatus::Invalid;
        return spec;
    }

    if (last.empty()) {
        spec.status = ByteRangeSpecStatus::Valid;
        spec.kind = ByteRangeSpec::Kind::OpenEnded;
        spec.first = start;
        return spec;
    }

    uint64_t end = 0;
    if (!parse_decimal(last, end) || end < start) {
        spec.status = ByteRangeSpecStatus::Invalid;
        return spec;
    }
    spec.status = ByteRangeSpecStatus::Valid;
    spec.kind = ByteRangeSpec::Kind::Closed;
    spec.first = start;
    spec.last = end;
    return spec;
}

ResolvedByteRange resolve_byte_range(const ByteRangeSpec &spec, uint64_t total_size) noexcept {
    ResolvedByteRange resolved;
    resolved.total = total_size;
    if (spec.status == ByteRangeSpecStatus::Absent) {
        return resolved;
    }
    if (spec.status == ByteRangeSpecStatus::Invalid || total_size == 0) {
        resolved.status = ByteRangeResolveStatus::Unsatisfiable;
        return resolved;
    }

    switch (spec.kind) {
    case ByteRangeSpec::Kind::Suffix: {
        resolved.start = total_size > spec.first ? total_size - spec.first : 0;
        resolved.end = total_size - 1;
        resolved.status = ByteRangeResolveStatus::Satisfiable;
        return resolved;
    }
    case ByteRangeSpec::Kind::OpenEnded: {
        if (spec.first >= total_size) {
            resolved.status = ByteRangeResolveStatus::Unsatisfiable;
            return resolved;
        }
        resolved.start = spec.first;
        resolved.end = total_size - 1;
        resolved.status = ByteRangeResolveStatus::Satisfiable;
        return resolved;
    }
    case ByteRangeSpec::Kind::Closed: {
        if (spec.first >= total_size) {
            resolved.status = ByteRangeResolveStatus::Unsatisfiable;
            return resolved;
        }
        resolved.start = spec.first;
        resolved.end = spec.last < total_size ? spec.last : total_size - 1;
        resolved.status = ByteRangeResolveStatus::Satisfiable;
        return resolved;
    }
    }

    resolved.status = ByteRangeResolveStatus::Unsatisfiable;
    return resolved;
}

ResolvedByteRange parse_byte_range(std::string_view range_header, uint64_t total_size) noexcept {
    return resolve_byte_range(parse_byte_range_spec(range_header), total_size);
}

bool evaluate_if_range(std::string_view if_range_header,
                       std::string_view strong_etag,
                       std::optional<std::time_t> last_modified) noexcept {
    if_range_header = trim_ows(if_range_header);
    if (if_range_header.empty()) return true;
    if (is_weak_validator(if_range_header)) return false;

    if (if_range_header.front() == '"') {
        if (if_range_header.size() < 2 || if_range_header.back() != '"') return false;
        if (is_weak_validator(strong_etag)) return false;
        return if_range_header == strong_etag;
    }

    std::time_t if_range_date = 0;
    if (!parse_http_date(if_range_header, if_range_date)) return false;
    if (!last_modified.has_value()) return false;
    return *last_modified <= if_range_date;
}

std::string format_content_range(uint64_t start, uint64_t end, uint64_t total_size) {
    std::string out;
    out.reserve(32);
    out += "bytes ";
    out += std::to_string(start);
    out += '-';
    out += std::to_string(end);
    out += '/';
    out += std::to_string(total_size);
    return out;
}

std::string format_unsatisfiable_content_range(uint64_t total_size) {
    std::string out;
    out.reserve(16);
    out += "bytes */";
    out += std::to_string(total_size);
    return out;
}

void apply_partial_content_headers(Context &ctx, const ResolvedByteRange &range) {
    if (range.status != ByteRangeResolveStatus::Satisfiable) return;
    ctx.set_status(HttpStatus::PartialContent);
    ctx.set_header("Accept-Ranges", "bytes");
    ctx.set_header("Content-Range", format_content_range(range.start, range.end, range.total));
    ctx.set_header("Content-Length", std::to_string(range.length()));
}

void reply_range_not_satisfiable(Context &ctx, uint64_t total_size) {
    reply_error(ctx, HttpError::range_not_satisfiable(total_size));
}

} // namespace kale
