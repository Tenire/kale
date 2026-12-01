#ifndef KALE_HTTP_CONDITIONAL_H
#define KALE_HTTP_CONDITIONAL_H

#include <ctime>
#include <optional>
#include <string>
#include <string_view>

namespace kale {

class Context;

/// RFC 9110 §8.8.3.2 strong entity-tag comparison (allocation-free).
bool etag_strong_match(std::string_view a, std::string_view b) noexcept;

/// RFC 9110 §8.8.3.2 weak entity-tag comparison (allocation-free).
bool etag_weak_match(std::string_view a, std::string_view b) noexcept;

/// Whether the selected representation currently exists, independently of any ETag.
enum class RepresentationPresence {
    Missing,
    Present
};

/// RFC 9110 §13.1.1 If-Match evaluator using strong comparison; `*` matches on presence.
bool evaluate_if_match(
    std::string_view header,
    std::string_view etag,
    RepresentationPresence presence
) noexcept;

/// RFC 9110 §13.1.2 If-None-Match evaluator using weak comparison; returns true on match.
bool evaluate_if_none_match(
    std::string_view header,
    std::string_view etag,
    RepresentationPresence presence
) noexcept;

/// RFC 9110 §13.1.3 If-Modified-Since; returns true if modified or date is unparseable.
bool evaluate_if_modified_since(std::string_view header, std::time_t last_modified) noexcept;

/// RFC 9110 §13.1.4 If-Unmodified-Since; returns true if unmodified or date is unparseable.
bool evaluate_if_unmodified_since(std::string_view header, std::time_t last_modified) noexcept;

/// Parses IMF-fixdate, RFC 850, and asctime HTTP-date formats without allocating.
std::optional<std::time_t> parse_http_date(std::string_view text) noexcept;

/// Formats a UTC timestamp as an IMF-fixdate string (RFC 9110 §5.6.7).
std::string format_http_date(std::time_t timestamp);

/// Outcome of RFC 9110 §13.2.2 conditional precondition evaluation.
enum class ConditionalResult {
    Proceed,
    NotModified,
    PreconditionFailed
};

/// Evaluates request conditional headers in RFC 9110 §13.2.2 precedence order.
ConditionalResult evaluate_preconditions(
    const Context &ctx,
    std::string_view etag,
    RepresentationPresence presence,
    std::optional<std::time_t> last_modified = std::nullopt
) noexcept;

/// Writes a 304 Not Modified response, clearing any stale body and representation framing headers.
/// No Content-Length is emitted for the bodyless response.
void reply_not_modified(
    Context &ctx,
    std::string_view etag,
    std::optional<std::time_t> last_modified = std::nullopt,
    std::string_view cache_control = {},
    std::string_view vary = {}
);

} // namespace kale

#endif // KALE_HTTP_CONDITIONAL_H
