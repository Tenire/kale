#include "kale/middleware/prometheus.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <tuple>
#include <utility>

#include "kale/core/context.h"
#include "kale/core/http_error.h"

namespace kale {

#ifdef KALE_TEST_PROMETHEUS
namespace {
thread_local void (*test_prometheus_checkpoint)(std::string_view route) = nullptr;
}

void set_prometheus_test_checkpoint(void (*checkpoint)(std::string_view route)) noexcept {
    test_prometheus_checkpoint = checkpoint;
}
#endif

namespace {
struct PrometheusExporterMarker {};

std::string_view normalized_method(std::string_view method) {
    constexpr std::array methods{"GET", "HEAD", "POST", "PUT", "DELETE",
                                 "CONNECT", "OPTIONS", "TRACE", "PATCH"};
    for (const auto *known : methods) if (method == known) return known;
    return "OTHER";
}
void append_label(std::string &out, std::string_view value) {
    for (const char ch : value) {
        if (ch == char(92) || ch == char(34)) {
            out += char(92);
            out += ch;
        } else if (ch == char(10)) {
            out += char(92);
            out += char(110);
        } else out += ch;
    }
}
void append_number(std::string &out, double value) {
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value,
                                      std::chars_format::general, std::numeric_limits<double>::max_digits10);
    out.append(buffer, result.ptr);
}
void record(PrometheusRegistry &registry, const Context &ctx,
            std::chrono::steady_clock::time_point start, int status) noexcept {
    try {
        const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        registry.observe(ctx.method_string(), ctx.route_pattern(), status,
                         std::isfinite(elapsed) ? std::max(0.0, elapsed) : 0.0);
    } catch (...) {
        // Best-effort: failures must not fail the request or mask downstream exceptions.
    }
}
} // namespace

class PrometheusRegistry::Impl {
public:
    struct SeriesNode {
        std::string method;
        std::string route;
        int status{200};
        mutable std::mutex mutex;
        std::uint64_t count{0};
        double sum{0};

        SeriesNode(std::string m, std::string r, int s)
            : method(std::move(m)), route(std::move(r)), status(s) {}
    };

    explicit Impl(std::size_t capacity) : max_series(capacity) {
        if (capacity == 0 || capacity > index.max_size() || capacity > nodes.max_size())
            throw std::invalid_argument("PrometheusRegistry requires positive bounded capacity");
    }

    using KeyView = std::tuple<std::string_view, std::string_view, int>;

    const std::size_t max_series;
    mutable std::shared_mutex index_mutex;
    std::deque<SeriesNode> nodes;
    std::map<KeyView, SeriesNode *> index;
    SeriesNode overflow{"OTHER", "<overflow>", 500};
};

PrometheusRegistry::PrometheusRegistry(std::size_t max_series)
    : impl_(std::make_unique<Impl>(max_series)) {}
PrometheusRegistry::~PrometheusRegistry() = default;

void PrometheusRegistry::observe(std::string_view method, std::string_view route, int status, double seconds) {
    if (!std::isfinite(seconds) || seconds < 0)
        throw std::invalid_argument("metric duration must be finite and nonnegative");
    method = normalized_method(method);
    if (route.empty()) route = "<unmatched>";
    if (status < 100 || status > 599) status = 500;

    Impl::SeriesNode *node = &impl_->overflow;
    if (impl_->max_series > 1 && route.size() <= 1024 && route != "<overflow>") {
        const Impl::KeyView key{method, route, status};
        Impl::SeriesNode *found_node = nullptr;
        {
            const std::shared_lock shared_lock(impl_->index_mutex);
            if (const auto it = impl_->index.find(key); it != impl_->index.end()) {
                found_node = it->second;
            } else if (impl_->index.size() == impl_->max_series - 1) {
                // Series are never removed, so a full index stays full.
                found_node = &impl_->overflow;
            }
        }
        if (found_node == nullptr) {
            const std::unique_lock unique_lock(impl_->index_mutex);
            if (const auto it = impl_->index.find(key); it != impl_->index.end()) {
                found_node = it->second;
            } else if (impl_->index.size() < impl_->max_series - 1) {
                auto &created = impl_->nodes.emplace_back(std::string(method), std::string(route), status);
                try {
                    impl_->index.emplace(Impl::KeyView{created.method, created.route, created.status}, &created);
                } catch (...) {
                    impl_->nodes.pop_back();
                    throw;
                }
                found_node = &created;
            }
        }
        if (found_node != nullptr) {
            node = found_node;
        }
    }

    const std::lock_guard value_lock(node->mutex);
#ifdef KALE_TEST_PROMETHEUS
    if (test_prometheus_checkpoint != nullptr) test_prometheus_checkpoint(node->route);
#endif
    if (node->count < std::numeric_limits<std::uint64_t>::max()) ++node->count;
    node->sum = seconds > std::numeric_limits<double>::max() - node->sum
        ? std::numeric_limits<double>::max() : node->sum + seconds;
}

void PrometheusRegistry::observe(std::string_view method, std::string_view route, HttpStatus status, double seconds) {
    observe(method, route, to_status_code(status), seconds);
}

std::vector<HttpMetricSample> PrometheusRegistry::snapshot() const {
    std::vector<const Impl::SeriesNode *> nodes;
    {
        const std::shared_lock lock(impl_->index_mutex);
        nodes.reserve(impl_->index.size());
        for (const auto &entry : impl_->index) {
            nodes.push_back(entry.second);
        }
    }

    std::vector<HttpMetricSample> result;
    result.reserve(nodes.size() + 1);
    for (const auto *node : nodes) {
        std::uint64_t count = 0;
        double sum = 0;
        {
            const std::lock_guard value_lock(node->mutex);
#ifdef KALE_TEST_PROMETHEUS
            if (test_prometheus_checkpoint != nullptr) test_prometheus_checkpoint(node->route);
#endif
            count = node->count;
            sum = node->sum;
        }
        result.push_back({node->method, node->route, node->status, count, sum});
    }

    std::uint64_t overflow_count = 0;
    double overflow_sum = 0;
    {
        const std::lock_guard value_lock(impl_->overflow.mutex);
#ifdef KALE_TEST_PROMETHEUS
        if (test_prometheus_checkpoint != nullptr) test_prometheus_checkpoint(impl_->overflow.route);
#endif
        overflow_count = impl_->overflow.count;
        overflow_sum = impl_->overflow.sum;
    }
    if (overflow_count != 0) {
        result.push_back({"OTHER", "<overflow>", 500, overflow_count, overflow_sum});
    }
    return result;
}

std::string PrometheusRegistry::serialize() const {
    const auto samples = snapshot();
    std::string out = "# HELP http_requests_total Completed downstream HTTP requests.\n"
                      "# TYPE http_requests_total counter\n"
                      "# HELP http_request_duration_seconds Downstream request duration in seconds.\n"
                      "# TYPE http_request_duration_seconds summary\n";
    for (const auto &sample : samples) {
        std::string labels = "{method=\"";
        append_label(labels, sample.method);
        labels += "\",route=\"";
        append_label(labels, sample.route);
        labels += "\",status=\"" + std::to_string(sample.status) + "\"}";
        out += "http_requests_total" + labels + " " + std::to_string(sample.requests) + "\n";
        out += "http_request_duration_seconds_count" + labels + " " + std::to_string(sample.requests) + "\n";
        out += "http_request_duration_seconds_sum" + labels + " ";
        append_number(out, sample.duration_seconds);
        out += char(10);
    }
    return out;
}

Middleware prometheus_metrics(PrometheusRegistry &registry, PrometheusConfig config) {
    return [&registry, config = std::move(config)](Context &ctx, Next next) -> coke::Task<void> {
        if (!config.skip_route_tag.empty() && ctx.route_tag(config.skip_route_tag) == "true") {
            co_await next();
            co_return;
        }
        const auto start = std::chrono::steady_clock::now();
        try {
            co_await next();
        } catch (const HttpError &error) {
            if (ctx.has_attachment<PrometheusExporterMarker>()) {
                throw;
            }
            record(registry, ctx, start, (ctx.is_replied() || ctx.is_stream()) ? ctx.status_code() : error.status_code());
            throw;
        } catch (...) {
            if (ctx.has_attachment<PrometheusExporterMarker>()) {
                throw;
            }
            record(registry, ctx, start, (ctx.is_replied() || ctx.is_stream()) ? ctx.status_code() : 500);
            throw;
        }
        if (ctx.has_attachment<PrometheusExporterMarker>()) {
            co_return;
        }
        record(registry, ctx, start, ctx.status_code());
    };
}

Handler prometheus_exporter(PrometheusRegistry &registry) {
    return make_handler([&registry](Context &ctx) {
        ctx.set_attachment<PrometheusExporterMarker>(PrometheusExporterMarker{});
        ctx.set_status(200).body(registry.serialize());
        ctx.set_content_type("text/plain; version=0.0.4; charset=utf-8");
    });
}
} // namespace kale
