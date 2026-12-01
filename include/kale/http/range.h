#ifndef KALE_HTTP_RANGE_H
#define KALE_HTTP_RANGE_H

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>

namespace kale {

class Context;

/// `Absent` (including multi-range) falls back to 200; `Invalid` is 416.
enum class ByteRangeSpecStatus {
    Absent,
    Valid,
    Invalid
};

/// `first` is the suffix length for `Suffix`; `first`/`last` are inclusive bounds for `Closed`.
struct ByteRangeSpec {
    enum class Kind {
        Suffix,
        OpenEnded,
        Closed
    };

    ByteRangeSpecStatus status{ByteRangeSpecStatus::Absent};
    Kind kind{Kind::OpenEnded};
    uint64_t first{0};
    uint64_t last{0};
};

enum class ByteRangeResolveStatus {
    Absent,
    Satisfiable,
    Unsatisfiable
};

/// `start`/`end` are inclusive; `length()` is 0 unless satisfiable.
struct ResolvedByteRange {
    ByteRangeResolveStatus status{ByteRangeResolveStatus::Absent};
    uint64_t start{0};
    uint64_t end{0};
    uint64_t total{0};

    constexpr uint64_t length() const noexcept {
        return status == ByteRangeResolveStatus::Satisfiable ? end - start + 1 : 0;
    }
};

/// Parses without allocating; multi-range is reported as `Absent` (200 fallback).
ByteRangeSpec parse_byte_range_spec(std::string_view range_header) noexcept;

/// Invalid, zero-sized, or out-of-bounds ranges resolve to `Unsatisfiable`.
ResolvedByteRange resolve_byte_range(const ByteRangeSpec &spec, uint64_t total_size) noexcept;

/// `parse_byte_range_spec` plus `resolve_byte_range`.
ResolvedByteRange parse_byte_range(std::string_view range_header, uint64_t total_size) noexcept;

/// Evaluates a present `If-Range` field. An empty/OWS-only value is invalid and fails.
/// Only a strong entity-tag match or an HTTP-date exactly equal to `strong_last_modified`
/// allows a partial response; pass `std::nullopt` when the date is not proven strong.
bool evaluate_if_range(std::string_view header,
                       std::string_view etag,
                       std::optional<std::time_t> strong_last_modified = std::nullopt) noexcept;

/// Formats `bytes <start>-<end>/<total>` (inclusive bounds).
std::string format_content_range(uint64_t start, uint64_t end, uint64_t total_size);

/// Formats `bytes */<total>` for a 416 Range Not Satisfiable response.
std::string format_unsatisfiable_content_range(uint64_t total_size);

/// Applies 206 status plus Content-Range/Content-Length for a satisfiable range.
void apply_partial_content_headers(Context &ctx, const ResolvedByteRange &range);

/// Replies with a formatted 416 error carrying an unsatisfied-range Content-Range.
void reply_range_not_satisfiable(Context &ctx, uint64_t total_size);

} // namespace kale

#endif // KALE_HTTP_RANGE_H
