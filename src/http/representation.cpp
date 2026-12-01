#include "kale/http/representation.h"

#include <algorithm>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include "core/http_text.h"
#include "kale/core/context.h"
#include "kale/core/error_response.h"
#include "kale/core/http_error.h"
#include "kale/core/http_method.h"
#include "kale/core/http_status.h"
#include "kale/http/conditional.h"
#include "kale/http/range.h"

namespace kale {
namespace {

constexpr std::size_t kMaxSourceChunk = 64 * 1024;

// 412 is not an enumerator of HttpStatus; store and compare it by code.
constexpr HttpStatus kPreconditionFailed = static_cast<HttpStatus>(412);

std::string merge_vary(std::string_view existing, std::string_view extra) {
    existing = trim_ows(existing);
    extra = trim_ows(extra);
    if (extra.empty()) {
        return std::string(existing);
    }
    if (existing.empty()) {
        return std::string(extra);
    }
    if (vary_contains(existing, "*") || vary_contains(extra, "*")) {
        return "*";
    }

    std::string merged(existing);
    std::size_t start = 0;
    while (start <= extra.size()) {
        const std::size_t comma = extra.find(',', start);
        std::string_view item = comma == std::string_view::npos
                                    ? extra.substr(start)
                                    : extra.substr(start, comma - start);
        item = trim_ows(item);
        if (!item.empty() && !vary_contains(merged, item)) {
            merged += ", ";
            merged.append(item);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1;
    }
    return merged;
}

std::optional<std::time_t> strong_last_modified(const RepresentationMetadata &metadata) noexcept {
    if (metadata.last_modified_is_strong) {
        return metadata.last_modified;
    }
    return std::nullopt;
}

void apply_representation_headers(Context &ctx, const RepresentationMetadata &metadata) {
    if (!metadata.content_type.empty()) {
        ctx.set_content_type(metadata.content_type);
    }
    if (!metadata.etag.empty()) {
        ctx.set_header("ETag", metadata.etag);
    }
    if (metadata.last_modified.has_value()) {
        ctx.set_header("Last-Modified", format_http_date(*metadata.last_modified));
    }
    if (!metadata.cache_control.empty()) {
        ctx.set_header("Cache-Control", metadata.cache_control);
    }
    const std::string vary = merge_vary(ctx.resp_header("Vary"), metadata.vary);
    if (!vary.empty()) {
        ctx.set_header("Vary", vary);
    }
    if (!metadata.content_disposition.empty()) {
        ctx.set_header("Content-Disposition", metadata.content_disposition);
    }
    if (!metadata.content_encoding.empty()) {
        ctx.set_header("Content-Encoding", metadata.content_encoding);
    }
}

// Capture the peer state before aborting.
RepresentationResult classify_transport(Context &ctx) noexcept {
    auto *task = ctx.coke_context().get_task();
    const bool peer_closed = task != nullptr && task->closed();
    ctx.abort_stream();
    return peer_closed ? RepresentationResult::Disconnected
                       : RepresentationResult::TransportFailed;
}

RepresentationResult disconnected(Context &ctx) noexcept {
    ctx.abort_stream();
    return RepresentationResult::Disconnected;
}

} // namespace

RepresentationPlan::RepresentationPlan(const Context &ctx,
                                       RepresentationMetadata metadata,
                                       HttpStatus status,
                                       std::optional<RepresentationInterval> interval)
    : origin_(&ctx),
      metadata_(std::move(metadata)),
      status_(status),
      interval_(interval) {}

RepresentationPlan::RepresentationPlan(RepresentationPlan &&other) noexcept
    : origin_(other.origin_),
      metadata_(std::move(other.metadata_)),
      status_(other.status_),
      interval_(other.interval_) {
    other.origin_ = nullptr;
}

RepresentationPlan &RepresentationPlan::operator=(RepresentationPlan &&other) noexcept {
    if (this != &other) {
        origin_ = other.origin_;
        metadata_ = std::move(other.metadata_);
        status_ = other.status_;
        interval_ = other.interval_;
        other.origin_ = nullptr;
    }
    return *this;
}

HttpStatus RepresentationPlan::status() const noexcept {
    return status_;
}

std::optional<RepresentationInterval> RepresentationPlan::body_interval() const noexcept {
    return interval_;
}

RepresentationPlan prepare_representation(const Context &ctx,
                                          RepresentationMetadata metadata) {
    const HttpMethod method = ctx.method();
    if (method != HttpMethod::GET && method != HttpMethod::HEAD) {
        return RepresentationPlan(ctx, std::move(metadata), HttpStatus::MethodNotAllowed,
                                  std::nullopt);
    }

    const ConditionalResult conditional =
        evaluate_preconditions(ctx, metadata.etag, RepresentationPresence::Present,
                               metadata.last_modified);
    if (conditional == ConditionalResult::NotModified) {
        return RepresentationPlan(ctx, std::move(metadata), HttpStatus::NotModified,
                                  std::nullopt);
    }
    if (conditional == ConditionalResult::PreconditionFailed) {
        return RepresentationPlan(ctx, std::move(metadata), kPreconditionFailed,
                                  std::nullopt);
    }

    const uint64_t total_length = metadata.length;
    if (total_length > static_cast<uint64_t>(std::numeric_limits<std::size_t>::max())) {
        return RepresentationPlan(ctx, std::move(metadata), HttpStatus::InternalServerError,
                                  std::nullopt);
    }

    // HEAD keeps the complete representation length and never reads the source.
    if (method == HttpMethod::HEAD) {
        return RepresentationPlan(ctx, std::move(metadata), HttpStatus::OK, std::nullopt);
    }

    if (ctx.has_header("Range")) {
        bool if_range_allows = true;
        if (ctx.has_header("If-Range")) {
            if_range_allows = evaluate_if_range(ctx.header_view("If-Range"), metadata.etag,
                                                strong_last_modified(metadata));
        }
        if (if_range_allows) {
            const ResolvedByteRange selected =
                parse_byte_range(ctx.header_view("Range"), total_length);
            if (selected.status == ByteRangeResolveStatus::Unsatisfiable) {
                return RepresentationPlan(ctx, std::move(metadata),
                                          HttpStatus::RangeNotSatisfiable, std::nullopt);
            }
            if (selected.status == ByteRangeResolveStatus::Satisfiable) {
                return RepresentationPlan(ctx, std::move(metadata),
                                          HttpStatus::PartialContent,
                                          RepresentationInterval{selected.start,
                                                                  selected.length()});
            }
        }
    }

    // Zero-length bodies still flow through the empty-chunk path, not the reader.
    if (total_length == 0) {
        return RepresentationPlan(ctx, std::move(metadata), HttpStatus::OK, std::nullopt);
    }
    return RepresentationPlan(ctx, std::move(metadata), HttpStatus::OK,
                              RepresentationInterval{0, total_length});
}

coke::Task<RepresentationResult> serve_representation(Context &ctx,
                                                      RepresentationPlan plan,
                                                      RepresentationReader reader) {
    if (plan.origin_ == nullptr) {
        throw std::logic_error("Cannot serve a moved-from representation plan");
    }
    if (plan.origin_ != &ctx) {
        throw std::logic_error("Representation plan belongs to a different request");
    }
    if (ctx.is_replied() || ctx.is_stream()) {
        throw std::logic_error("Cannot serve a representation after starting the response");
    }

    // The plan is the only authority for status, metadata, and body interval.
    const RepresentationMetadata &metadata = plan.metadata_;
    const HttpStatus status = plan.status_;
    const std::optional<RepresentationInterval> interval = plan.interval_;

    if (status == HttpStatus::NotModified) {
        const std::string vary = merge_vary(ctx.resp_header("Vary"), metadata.vary);
        reply_not_modified(ctx, metadata.etag, metadata.last_modified,
                           metadata.cache_control, vary);
        co_return RepresentationResult::Completed;
    }
    if (status == kPreconditionFailed) {
        reply_error(ctx, HttpError(412, "Precondition Failed", "PRECONDITION_FAILED", true));
        co_return RepresentationResult::Completed;
    }
    if (status == HttpStatus::MethodNotAllowed) {
        reply_error(ctx, HttpError::method_not_allowed("GET, HEAD"));
        co_return RepresentationResult::Completed;
    }
    if (status == HttpStatus::RangeNotSatisfiable) {
        // The unsatisfied range keeps the exact planned representation length.
        reply_range_not_satisfiable(ctx, metadata.length);
        co_return RepresentationResult::Completed;
    }
    if (status == HttpStatus::InternalServerError) {
        reply_error(ctx, HttpError::internal_error("Representation length exceeds platform limits"));
        co_return RepresentationResult::Completed;
    }

    auto apply_body_headers = [&] {
        apply_representation_headers(ctx, metadata);
        if (status == HttpStatus::PartialContent) {
            apply_partial_content_headers(ctx, {
                ByteRangeResolveStatus::Satisfiable,
                interval->offset,
                interval->offset + interval->length - 1,
                metadata.length,
            });
        } else {
            ctx.set_status(HttpStatus::OK);
            ctx.set_header("Accept-Ranges", "bytes");
            ctx.set_header("Content-Length", std::to_string(metadata.length));
        }
    };

    // Empty bodies (HEAD, zero-length GET) keep response middleware from transforming them.
    if (!interval.has_value()) {
        apply_body_headers();
        if (!co_await ctx.send_chunk(std::string_view{})) {
            co_return classify_transport(ctx);
        }
        if (!co_await ctx.end_chunk()) {
            co_return classify_transport(ctx);
        }
        co_return RepresentationResult::Completed;
    }

    uint64_t offset = interval->offset;
    const uint64_t selected_length = interval->length;

    const std::size_t chunk_size = static_cast<std::size_t>(
        std::min<uint64_t>(selected_length, static_cast<uint64_t>(kMaxSourceChunk)));
    std::unique_ptr<char[]> buffer(new char[chunk_size]);
    const std::span<char> storage(buffer.get(), chunk_size);

    if (!reader) {
        if (!ctx.is_connected()) {
            co_return RepresentationResult::Disconnected;
        }
        reply_error(ctx, HttpError::internal_error("Representation reader is not configured"));
        co_return RepresentationResult::SourceFailed;
    }
    if (!ctx.is_connected()) {
        co_return RepresentationResult::Disconnected;
    }

    // Read before committing so a source failure can still produce a 500.
    std::size_t produced = 0;
    bool source_failed = false;
    try {
        produced = co_await reader(offset, storage);
    } catch (...) {
        source_failed = true;
    }

    if (source_failed || produced == 0 || produced > chunk_size) {
        if (!ctx.is_connected()) {
            co_return RepresentationResult::Disconnected;
        }
        reply_error(ctx, HttpError::internal_error(
                             source_failed ? "Representation source threw before body commitment"
                                           : "Representation source failed before body commitment"));
        co_return RepresentationResult::SourceFailed;
    }

    apply_body_headers();
    if (!co_await ctx.send_chunk(std::string_view(buffer.get(), produced))) {
        co_return classify_transport(ctx);
    }
    offset += produced;
    uint64_t remaining = selected_length - produced;

    while (remaining > 0) {
        if (!ctx.is_connected()) {
            co_return disconnected(ctx);
        }

        const std::size_t want =
            static_cast<std::size_t>(std::min<uint64_t>(remaining, chunk_size));
        produced = 0;
        source_failed = false;
        try {
            produced = co_await reader(offset, std::span<char>(buffer.get(), want));
        } catch (...) {
            source_failed = true;
        }

        if (source_failed || produced == 0 || produced > want) {
            ctx.abort_stream();
            co_return RepresentationResult::SourceFailed;
        }

        if (!ctx.is_connected()) {
            co_return disconnected(ctx);
        }

        if (!co_await ctx.send_chunk(std::string_view(buffer.get(), produced))) {
            co_return classify_transport(ctx);
        }
        offset += produced;
        remaining -= produced;
    }

    if (!co_await ctx.end_chunk()) {
        co_return classify_transport(ctx);
    }
    co_return RepresentationResult::Completed;
}

coke::Task<RepresentationResult> serve_representation(Context &ctx,
                                                      RepresentationMetadata metadata,
                                                      RepresentationReader reader) {
    return serve_representation(ctx, prepare_representation(ctx, std::move(metadata)),
                                std::move(reader));
}

} // namespace kale
