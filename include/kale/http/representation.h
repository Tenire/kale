#ifndef KALE_HTTP_REPRESENTATION_H
#define KALE_HTTP_REPRESENTATION_H

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <functional>
#include <optional>
#include <span>
#include <string>

#include "coke/task.h"
#include "kale/core/http_status.h"

namespace kale {

class Context;

struct RepresentationMetadata {
    // Length of the complete representation, not the requested range.
    uint64_t length{0};
    std::string content_type;
    std::string etag;
    std::optional<std::time_t> last_modified;

    /// Opt in to date-based If-Range only when this timestamp is a strong validator.
    bool last_modified_is_strong{false};

    std::string cache_control;
    std::string vary;
    std::string content_disposition;

    // Describes bytes already encoded by the caller.
    std::string content_encoding;
};

/**
 * @brief Reads representation bytes at an absolute offset.
 * Borrow the span until completion. Positive short reads are valid; early EOF fails.
 */
using RepresentationReader =
    std::function<coke::Task<std::size_t>(uint64_t offset, std::span<char> buffer)>;

enum class RepresentationResult {
    /// A protocol reply was staged, or the selected representation was sent.
    Completed,
    Disconnected,
    /// The source failed (premature end, oversized write, or exception).
    SourceFailed,
    TransportFailed
};

/// Absolute byte interval of the response body to transmit.
struct RepresentationInterval {
    uint64_t offset{0};
    uint64_t length{0};
};

/**
 * @brief Immutable decision for one representation response.
 * Move-only, binds the originating Context, and exposes read-only protocol results.
 */
class RepresentationPlan {
public:
    RepresentationPlan(RepresentationPlan &&other) noexcept;
    RepresentationPlan &operator=(RepresentationPlan &&other) noexcept;

    RepresentationPlan(const RepresentationPlan &) = delete;
    RepresentationPlan &operator=(const RepresentationPlan &) = delete;

    /// Planned HTTP status, before any source or transport failure.
    HttpStatus status() const noexcept;
    /// Selected body interval; empty for metadata-only outcomes.
    std::optional<RepresentationInterval> body_interval() const noexcept;

private:
    friend RepresentationPlan prepare_representation(const Context &ctx,
                                                     RepresentationMetadata metadata);
    friend coke::Task<RepresentationResult> serve_representation(
        Context &ctx,
        RepresentationPlan plan,
        RepresentationReader reader);

    RepresentationPlan(const Context &ctx,
                       RepresentationMetadata metadata,
                       HttpStatus status,
                       std::optional<RepresentationInterval> interval);

    const Context *origin_{nullptr};
    RepresentationMetadata metadata_;
    HttpStatus status_{HttpStatus::InternalServerError};
    std::optional<RepresentationInterval> interval_;
};

/**
 * @brief Computes a response decision without mutating ctx or opening a source.
 * Keep the plan within the originating request and use it with the same live, unmoved Context.
 */
[[nodiscard]] RepresentationPlan prepare_representation(
    const Context &ctx,
    RepresentationMetadata metadata);

/**
 * @brief Serves a prepared response from the matching byte source.
 * @throws std::logic_error If the plan was moved from, belongs to another Context,
 * or the response has already started.
 */
coke::Task<RepresentationResult> serve_representation(
    Context &ctx,
    RepresentationPlan plan,
    RepresentationReader reader);

/**
 * @brief Serves an existing representation for GET or HEAD.
 * The task borrows ctx and owns reader. Metadata-only responses skip reader.
 * @throws std::logic_error If the response has already started.
 */
coke::Task<RepresentationResult> serve_representation(
    Context &ctx,
    RepresentationMetadata metadata,
    RepresentationReader reader);

} // namespace kale

#endif // KALE_HTTP_REPRESENTATION_H
