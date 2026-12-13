#include "doctest/doctest.h"

#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <barrier>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <limits>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "coke/http/http_client.h"
#include "coke/sleep.h"
#include <future>
#include "coke/wait.h"
#include "kale/core/http_server.h"
#include "kale/core/logger.h"
#include "kale/http/health.h"
#include "kale/core/http_error.h"
#include "kale/middleware/prometheus.h"
#include "kale/core/error_response.h"
#include "kale/middleware/error_handler.h"
#include "kale/middleware/cors.h"
#include "kale/middleware/rate_limiter.h"
#include "workflow/HttpUtil.h"
#include "workflow/WFTaskFactory.h"

// Supply this executable's PrometheusRegistry definitions before the linker
// searches libkale_http. The normal library has no checkpoint or test dependency.
#define KALE_TEST_PROMETHEUS
#include "middleware/prometheus.cpp"
#undef KALE_TEST_PROMETHEUS

namespace {
using namespace std::chrono_literals;
using Clock = kale::RateLimitClock;
struct Reply {
    int state{-1};
    int status{0};
    std::string body;
    std::map<std::string, std::string, std::less<>> headers;
};
coke::Task<Reply> request(std::string url, std::string method = "GET", std::string forwarded = {}) {
    auto *task = WFTaskFactory::create_http_task(url, 0, 0, nullptr);
    task->get_req()->set_method(method);
    task->get_req()->add_header_pair("Connection", "close");
    if (!forwarded.empty()) task->get_req()->add_header_pair("X-Forwarded-For", forwarded);
    auto result = co_await coke::HttpAwaiter(task);
    Reply reply;
    reply.state = result.state;
    if (result.state != 0) co_return reply;
    if (const char *status = result.resp.get_status_code()) {
        const std::string_view code(status);
        std::from_chars(code.data(), code.data() + code.size(), reply.status);
    }
    if (result.resp.is_chunked()) reply.body = protocol::HttpUtil::decode_chunked_body(&result.resp);
    else {
        const void *body = nullptr;
        std::size_t size = 0;
        result.resp.get_parsed_body(&body, &size);
        if (body && size) reply.body.assign(static_cast<const char *>(body), size);
    }
    protocol::HttpHeaderCursor cursor(&result.resp);
    std::string name, value;
    while (cursor.next(name, value)) reply.headers[name] = value;
    co_return reply;
}
class Server {
public:
    ~Server() { server.stop(); }
    void start() {
        server.set_logger(kale::Logger::off());
        REQUIRE_EQ(server.start("127.0.0.1", 0), 0);
    }
    Reply get(std::string path, std::string method = "GET", std::string forwarded = {}) {
        auto response = coke::sync_wait(request(
            "http://127.0.0.1:" + std::to_string(server.listen_port()) + path, method, forwarded));
        REQUIRE_EQ(response.state, 0);
        return response;
    }
    kale::HttpServer server;
};
constexpr auto prometheus_test_deadline = std::chrono::seconds(5);

struct PrometheusPause {
    std::mutex mutex;
    std::condition_variable cv;
    std::string_view route;
    bool entered{false};
    bool released{false};
    bool expired{false};
};

PrometheusPause prometheus_pause;

void prometheus_test_checkpoint(std::string_view route) {
    if (route != prometheus_pause.route) return;
    std::unique_lock lock(prometheus_pause.mutex);
    prometheus_pause.entered = true;
    prometheus_pause.cv.notify_all();
    if (!prometheus_pause.cv.wait_for(lock, prometheus_test_deadline,
                                      [] { return prometheus_pause.released; })) {
        prometheus_pause.expired = true;
    }
}

std::uint64_t total(const kale::PrometheusRegistry &registry) {
    std::uint64_t count = 0;
    for (const auto &sample : registry.snapshot()) count += sample.requests;
    return count;
}
const kale::HttpMetricSample *find_sample(const std::vector<kale::HttpMetricSample> &samples,
                                        std::string_view route, int status) {
    for (const auto &sample : samples) if (sample.route == route && sample.status == status) return &sample;
    return nullptr;
}
} // namespace

TEST_SUITE("governance") {
TEST_CASE("fixed windows have exact boundaries, ceiling and backward clock policy") {
    kale::MemoryRateLimitStore store({2, 1500ms, 2, 16});
    const Clock::time_point start{10s};
    auto first = store.consume("a", start);
    CHECK(first.allowed);
    CHECK_EQ(first.remaining, 1);
    CHECK(store.consume("a", start).allowed);
    CHECK_EQ(store.consume("a", start).retry_after, 2s);
    CHECK_EQ(store.consume("a", start + 500ms).retry_after, 1s);
    CHECK_EQ(store.consume("a", start + 1499ms).retry_after, 1s);
    CHECK(store.consume("a", start + 1500ms).allowed);
    CHECK(store.consume("a", start - 1s).allowed);
    CHECK_FALSE(store.consume("a", start - 1s).allowed);
    CHECK_EQ(store.size(), 1);
    CHECK(store.consume("b", start + 1500ms).allowed);
    CHECK_FALSE(store.consume("c", start + 1500ms).allowed);
    CHECK_EQ(store.consume("c", start + 1500ms).retry_after, 2s);
    CHECK_EQ(store.size(), 2);
    CHECK(store.consume("c", start + 3s).allowed);
    CHECK_EQ(store.size(), 1);
}

TEST_CASE("fixed window capacity maintenance is bounded and expiry index is per key") {
    kale::MemoryRateLimitStore store({10000, 1s, 200, 16});
    const Clock::time_point start{};
    for (int i = 0; i < 200; ++i) CHECK(store.consume(std::to_string(i), start).allowed);
    for (int i = 0; i < 1000; ++i) CHECK(store.consume("0", start).allowed);
    CHECK_EQ(store.size(), 200);
    CHECK_FALSE(store.consume("new", start).allowed);
    CHECK(store.consume("new", start + 1s).allowed);
    CHECK_EQ(store.size(), 137);
    CHECK(store.consume("new", start + 1s).allowed);
    CHECK_EQ(store.size(), 73);
    CHECK(store.consume("new", start + 1s).allowed);
    CHECK_EQ(store.size(), 9);
    CHECK(store.consume("new", start + 1s).allowed);
    CHECK_EQ(store.size(), 1);
    CHECK_FALSE(store.consume(std::string(17, char(120)), start + 1s).allowed);
    CHECK_EQ(store.size(), 1);
}

TEST_CASE("fixed window validates immutable policy and handles clock arithmetic limits") {
    CHECK_THROWS_AS(kale::MemoryRateLimitStore({0, 1s, 1, 1}), std::invalid_argument);
    CHECK_THROWS_AS(kale::MemoryRateLimitStore({1, 0s, 1, 1}), std::invalid_argument);
    CHECK_THROWS_AS(kale::MemoryRateLimitStore({1, -1s, 1, 1}), std::invalid_argument);
    CHECK_THROWS_AS(kale::MemoryRateLimitStore({1, 1s, 0, 1}), std::invalid_argument);
    CHECK_THROWS_AS(kale::MemoryRateLimitStore({1, 1s, 1, 0}), std::invalid_argument);
    kale::MemoryRateLimitStore store({1, 1500ms, 2, 16});
    CHECK_FALSE(store.consume("a", Clock::time_point::max()).allowed);
    CHECK_EQ(store.consume("a", Clock::time_point::max()).retry_after, 2s);
    CHECK_EQ(store.size(), 0);
    kale::MemoryRateLimitStore edge({1, 1s, 2, 16});
    CHECK(edge.consume("a", Clock::time_point::max() - 1s).allowed);
    CHECK_EQ(edge.consume("a", Clock::time_point::max() - 1ns).retry_after, 1s);
    CHECK_FALSE(edge.consume("a", Clock::time_point::max()).allowed);
    CHECK_EQ(edge.size(), 0);
    kale::MemoryRateLimitStore negative({1, 1s, 2, 16});
    CHECK(negative.consume("a", Clock::time_point::min()).allowed);
    CHECK(negative.consume("a", Clock::time_point{}).allowed);
}

TEST_CASE("concurrent fixed-window debit and transition are atomic") {
    kale::MemoryRateLimitStore store({37, 1s, 16, 16});
    for (int window = 0; window != 2; ++window) {
        std::atomic<int> accepted{0};
        std::barrier start(8);
        std::vector<std::thread> workers;
        for (int i = 0; i != 8; ++i) workers.emplace_back([&] {
            start.arrive_and_wait();
            for (int request = 0; request != 20; ++request)
                if (store.consume("same", Clock::time_point{std::chrono::seconds(window)}).allowed) ++accepted;
        });
        for (auto &worker : workers) worker.join();
        CHECK_EQ(accepted.load(), 37);
        CHECK_EQ(store.size(), 1);
    }
}

TEST_CASE("limiter HTTP uses actual peer, fixed-window Retry-After and route tag partitions") {
    kale::MemoryRateLimitStore store({1, 1500ms, 16, 128});
    std::atomic<long long> ticks{0};
    kale::RateLimiterConfig config;
    config.now = [&] { return Clock::time_point{std::chrono::nanoseconds(ticks.load())}; };
    Server server;
    server.server.use(kale::rate_limiter(store, config));
    server.server.GET("/a", [] { return "a"; });
    server.server.GET("/b", [] { return "b"; });
    server.start();
    CHECK_EQ(server.get("/a", "GET", "1.2.3.4").status, 200);
    auto denied = server.get("/b", "GET", "5.6.7.8");
    CHECK_EQ(denied.status, 429);
    CHECK_EQ(denied.headers["Retry-After"], "2");
    CHECK_EQ(denied.body, "Too Many Requests");
    ticks = 1499999999;
    CHECK_EQ(server.get("/a").headers["Retry-After"], "1");
    ticks = 1500000000;
    CHECK_EQ(server.get("/b").status, 200);

    kale::MemoryRateLimitStore tagged_store({1, 1s, 16, 128});
    kale::RateLimiterConfig tagged;
    tagged.route_tag = "quota";
    tagged.key_extractor = [](const kale::Context &) { return "app-key"; };
    Server partitions;
    partitions.server.use(kale::rate_limiter(tagged_store, std::move(tagged)));
    partitions.server.GET("/x/:id", [] { return "x"; }).tag("quota", "x");
    partitions.server.GET("/y", [] { return "y"; }).tag("quota", "y");
    partitions.start();
    CHECK_EQ(partitions.get("/x/1").status, 200);
    CHECK_EQ(partitions.get("/x/2").status, 429);
    CHECK_EQ(partitions.get("/y").status, 200);
}

TEST_CASE("application custom store receives stable keys and injected time over HTTP") {
    class CustomStore final : public kale::RateLimitStore {
    public:
        kale::RateLimitVerdict consume(std::string_view key, Clock::time_point now) override {
            CHECK_EQ(key, "tenant");
            CHECK_EQ(now, Clock::time_point{42s});
            const auto call = calls.fetch_add(1);
            return {call == 0, 0, 0s};
        }
        std::atomic<int> calls{0};
    } store;
    kale::RateLimiterConfig config;
    config.key_extractor = [](const kale::Context &ctx) { return std::string(ctx.route_tag("tenant")); };
    config.now = [] { return Clock::time_point{42s}; };
    Server server;
    std::atomic<int> downstream{0};
    auto limiter = kale::rate_limiter(store, config);
    server.server.use(limiter);
    server.server.GET("/custom", [&] { ++downstream; return "ok"; }).tag("tenant", "tenant");
    server.start();
    CHECK_EQ(server.get("/custom").status, 200);
    auto denied = server.get("/custom");
    CHECK_EQ(denied.status, 429);
    CHECK_EQ(denied.headers["Retry-After"], "1");
    CHECK_EQ(downstream.load(), 1);
    CHECK_EQ(store.calls.load(), 2);
}

TEST_CASE("metrics snapshots are coherent, concurrent, bounded and escaped") {
    kale::PrometheusRegistry registry(3);
    std::atomic<bool> done{false};
    std::atomic<bool> reader_consistent{true};
    std::thread reader([&] {
        while (!done.load()) {
            for (const auto &sample : registry.snapshot()) {
                if (sample.duration_seconds != static_cast<double>(sample.requests) * 0.25) {
                    reader_consistent.store(false, std::memory_order_relaxed);
                }
            }
            std::this_thread::yield();
        }
    });
    std::vector<std::thread> workers;
    for (int i = 0; i != 8; ++i) workers.emplace_back([&] {
        for (int j = 0; j != 1000; ++j) registry.observe("GET", "/items/:id", 200, 0.25);
    });
    for (auto &worker : workers) worker.join();
    done = true;
    reader.join();
    CHECK(reader_consistent.load());
    auto samples = registry.snapshot();
    REQUIRE_EQ(samples.size(), 1);
    CHECK_EQ(samples[0].requests, 8000);
    const std::string escaped = std::string("/quote") + char(34) + char(92) + char(10);
    registry.observe("BAD\nMETHOD", escaped, 999, 0);
    registry.observe("GET", "/extra", 200, 0);
    registry.observe("POST", std::string(1025, char(120)), 201, 0);
    samples = registry.snapshot();
    REQUIRE_EQ(samples.size(), 3);
    const auto *overflow = find_sample(samples, "<overflow>", 500);
    REQUIRE(overflow);
    CHECK_EQ(overflow->requests, 2);
    const std::string label = std::string("/quote") + char(92) + char(34) + char(92) + char(92) + char(92) + char(110);
    const auto exposition = registry.serialize();
    CHECK_NE(exposition.find(label), std::string::npos);
    CHECK_EQ(exposition.find("BAD"), std::string::npos);
    CHECK_NE(exposition.find("# TYPE http_request_duration_seconds summary"), std::string::npos);
    CHECK_NE(exposition.find("http_request_duration_seconds_count"), std::string::npos);
    CHECK_THROWS_AS(registry.observe("GET", "/", 200, -1), std::invalid_argument);
    CHECK_THROWS_AS(registry.observe("GET", "/", 200, std::numeric_limits<double>::infinity()), std::invalid_argument);
    CHECK_THROWS_AS(registry.observe("GET", "/", 200, std::numeric_limits<double>::quiet_NaN()), std::invalid_argument);
    CHECK_THROWS_AS(kale::PrometheusRegistry(0), std::invalid_argument);
    kale::PrometheusRegistry only_overflow(1);
    only_overflow.observe("GET", "/a", 200, 1);
    CHECK_EQ(only_overflow.snapshot().size(), 1);
    CHECK_EQ(only_overflow.snapshot()[0].route, "<overflow>");
}

TEST_CASE("metrics record real HTTP route patterns, statuses and exceptions with explicit scrape policy") {
    kale::PrometheusRegistry registry;
    Server server;
    server.server.use(kale::prometheus_metrics(registry));
    server.server.GET("/items/:id", [](kale::Context &ctx) { ctx.set_status(201).string("created"); });
    server.server.GET("/throw", []() -> void { throw std::runtime_error("secret"); });
    server.server.GET("/missing", []() -> void { throw kale::HttpError(404, "missing"); });
    server.server.GET("/committed", [](kale::Context &ctx) -> coke::Task<void> {
        ctx.set_status(202).string("accepted");
        co_await ctx.reply();
        throw kale::HttpError(409, "after reply");
    });
    server.server.GET("/metrics", kale::prometheus_exporter(registry));
    server.server.GET("/counted", [](kale::Context &ctx) { ctx.set_status(200).string("counted"); });
    server.start();
    CHECK_EQ(server.get("/items/123?secret=one").status, 201);
    CHECK_EQ(server.get("/items/456").status, 201);
    CHECK_EQ(server.get("/throw").status, 500);
    CHECK_EQ(server.get("/missing").status, 404);
    CHECK_EQ(server.get("/committed").status, 202);
    CHECK_EQ(server.get("/unmatched-one").status, 404);
    CHECK_EQ(server.get("/unmatched-two").status, 404);
    auto scrape = server.get("/metrics");
    CHECK_EQ(scrape.status, 200);
    CHECK_EQ(scrape.headers["Content-Type"], "text/plain; version=0.0.4; charset=utf-8");
    CHECK_EQ(scrape.body.find("/items/123"), std::string::npos);
    CHECK_EQ(scrape.body.find("secret"), std::string::npos);
    auto samples = registry.snapshot();
    const auto *items = find_sample(samples, "/items/:id", 201);
    REQUIRE(items);
    CHECK_EQ(items->requests, 2);
    REQUIRE(find_sample(samples, "/throw", 500));
    REQUIRE(find_sample(samples, "/missing", 404));
    REQUIRE(find_sample(samples, "/committed", 202));
    const auto *unmatched = find_sample(samples, "<unmatched>", 404);
    REQUIRE(unmatched);
    CHECK_EQ(unmatched->requests, 2);
    CHECK_FALSE(find_sample(samples, "/metrics", 200));
    const auto before = total(registry);
    CHECK_EQ(server.get("/counted").status, 200);
    CHECK_EQ(server.get("/metrics").status, 200);
    CHECK_EQ(total(registry), before + 1);
    for (const auto &sample : registry.snapshot()) {
        CHECK(std::isfinite(sample.duration_seconds));
        CHECK_GE(sample.duration_seconds, 0);
    }
}

TEST_CASE("concurrent observe on existing series and HTTP automatic replies progress during active scrapes") {
    kale::PrometheusRegistry registry(4096);
    for (int i = 0; i < 2000; ++i) {
        registry.observe("GET", "/series-" + std::to_string(i), 200, 0.25);
    }
    registry.observe("GET", "/series-b", 200, 0.25);

    Server server;
    server.server.use(kale::prometheus_metrics(registry));
    server.server.GET("/auto", []() { return "ok"; });
    server.server.GET("/metrics", kale::prometheus_exporter(registry));
    server.start();
    CHECK_EQ(server.get("/auto").status, 200);

    // Bound the serialization work so Valgrind's slow event loop is not starved.
    constexpr std::size_t kScrapeBudget = 8;
    std::atomic<std::size_t> scrapes{0};
    std::atomic<bool> scrape_consistent{true};
    std::barrier start(3);

    std::jthread scraper([&](std::stop_token token) {
        start.arrive_and_wait();
        while (!token.stop_requested() &&
               scrapes.load(std::memory_order_relaxed) < kScrapeBudget) {
            const auto samples = registry.snapshot();
            for (const auto &sample : samples) {
                if (sample.route != "/auto" &&
                    sample.duration_seconds != static_cast<double>(sample.requests) * 0.25) {
                    scrape_consistent.store(false, std::memory_order_relaxed);
                }
            }
            const auto text = registry.serialize();
            if (text.find("# TYPE http_requests_total counter") == std::string::npos) {
                scrape_consistent.store(false, std::memory_order_relaxed);
            }
            scrapes.fetch_add(1, std::memory_order_relaxed);
            std::this_thread::yield();
        }
    });

    std::jthread other_series_writer([&] {
        start.arrive_and_wait();
        for (int i = 0; i < 1000; ++i) {
            registry.observe("POST", "/series-a-" + std::to_string(i % 200), 201, 0.25);
        }
    });

    std::jthread existing_series_b_writer([&] {
        start.arrive_and_wait();
        for (int i = 0; i < 2000; ++i) {
            registry.observe("GET", "/series-b", 200, 0.25);
        }
    });

    for (int i = 0; i < 25; ++i) {
        const auto reply = server.get("/auto");
        CHECK_EQ(reply.status, 200);
        CHECK_EQ(reply.body, "ok");
    }

    other_series_writer.join();
    existing_series_b_writer.join();
    scraper.join();

    CHECK(scrape_consistent.load());
    CHECK_GE(scrapes.load(), 1);
    const auto final_samples = registry.snapshot();
    const auto *series_b = find_sample(final_samples, "/series-b", 200);
    REQUIRE(series_b);
    CHECK_EQ(series_b->requests, 2001);
    CHECK_EQ(series_b->duration_seconds, 2001 * 0.25);
    const auto *auto_sample = find_sample(final_samples, "/auto", 200);
    REQUIRE(auto_sample);
    CHECK_EQ(auto_sample->requests, 26);
}

TEST_CASE("concurrent admission enforces max_series, max_series=1, and overflow accounting") {
    {
        kale::PrometheusRegistry only_overflow(1);
        constexpr int kThreads = 6;
        constexpr int kPerThread = 50;
        std::barrier start(kThreads);
        std::vector<std::thread> workers;
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t] {
                start.arrive_and_wait();
                for (int i = 0; i < kPerThread; ++i) {
                    only_overflow.observe("GET", "/only-" + std::to_string(t) + "-" + std::to_string(i), 200, 0.25);
                }
            });
        }
        for (auto &w : workers) w.join();
        const auto samples = only_overflow.snapshot();
        REQUIRE_EQ(samples.size(), 1);
        CHECK_EQ(samples[0].method, "OTHER");
        CHECK_EQ(samples[0].route, "<overflow>");
        CHECK_EQ(samples[0].status, 500);
        CHECK_EQ(samples[0].requests, kThreads * kPerThread);
        CHECK_EQ(samples[0].duration_seconds, static_cast<double>(kThreads * kPerThread) * 0.25);
    }

    {
        constexpr std::size_t kMaxSeries = 64;
        constexpr int kThreads = 8;
        constexpr int kRoutesPerThread = 32;
        kale::PrometheusRegistry registry(kMaxSeries);
        std::barrier start(kThreads);
        std::vector<std::thread> workers;
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t] {
                start.arrive_and_wait();
                for (int r = 0; r < kRoutesPerThread; ++r) {
                    registry.observe("GET", "/r-" + std::to_string(t) + "-" + std::to_string(r), 200, 0.25);
                    registry.observe("GET", "/shared-" + std::to_string(r % 4), 200, 0.25);
                }
            });
        }
        for (auto &w : workers) w.join();

        const auto samples = registry.snapshot();
        REQUIRE_EQ(samples.size(), kMaxSeries);
        const auto *overflow = find_sample(samples, "<overflow>", 500);
        REQUIRE(overflow);
        std::size_t non_overflow = 0;
        std::uint64_t total_requests = 0;
        double total_duration = 0;
        for (const auto &s : samples) {
            if (s.route != "<overflow>") ++non_overflow;
            CHECK_EQ(s.duration_seconds, static_cast<double>(s.requests) * 0.25);
            total_requests += s.requests;
            total_duration += s.duration_seconds;
        }
        CHECK_EQ(non_overflow, kMaxSeries - 1);
        const std::uint64_t expected_total = static_cast<std::uint64_t>(kThreads) * kRoutesPerThread * 2;
        CHECK_EQ(total_requests, expected_total);
        CHECK_EQ(total_duration, static_cast<double>(expected_total) * 0.25);
    }
}

TEST_CASE("multi-threaded writes preserve exact 0.25 sums without torn pairs") {
    constexpr int kWriters = 8;
    constexpr int kReaders = 2;
    constexpr int kIterations = 1500;
    constexpr int kWritesPerRound = 50;
    constexpr int kRounds = kIterations / kWritesPerRound;
    static_assert(kRounds * kWritesPerRound == kIterations);
    kale::PrometheusRegistry registry(16);
    std::atomic<bool> consistent{true};
    std::atomic<bool> saw_nonempty{false};
    std::barrier round_sync(kWriters + kReaders);

    std::vector<std::thread> readers;
    for (int r = 0; r < kReaders; ++r) {
        readers.emplace_back([&] {
            for (int round = 0; round < kRounds; ++round) {
                const auto samples = registry.snapshot();
                if (!samples.empty()) {
                    saw_nonempty.store(true, std::memory_order_relaxed);
                }
                for (const auto &sample : samples) {
                    if (sample.duration_seconds != static_cast<double>(sample.requests) * 0.25) {
                        consistent.store(false, std::memory_order_relaxed);
                    }
                }
                round_sync.arrive_and_wait();
            }
        });
    }

    std::vector<std::thread> writers;
    for (int w = 0; w < kWriters; ++w) {
        writers.emplace_back([&, w] {
            for (int round = 0; round < kRounds; ++round) {
                const int base = round * kWritesPerRound;
                for (int j = 0; j < kWritesPerRound; ++j) {
                    const int i = base + j;
                    registry.observe("GET", "/hot-" + std::to_string(i % 4), 200, 0.25);
                    if (w == 0 && i % 10 == 0) {
                        registry.observe("POST", "<overflow>", 500, 0.25);
                    }
                }
                round_sync.arrive_and_wait();
            }
        });
    }

    for (auto &w : writers) w.join();
    for (auto &r : readers) r.join();

    CHECK(consistent.load());
    CHECK(saw_nonempty.load());
    const auto samples = registry.snapshot();
    for (int k = 0; k < 4; ++k) {
        const auto *s = find_sample(samples, "/hot-" + std::to_string(k), 200);
        REQUIRE(s);
        const std::uint64_t expected = static_cast<std::uint64_t>(kWriters) * (kIterations / 4);
        CHECK_EQ(s->requests, expected);
        CHECK_EQ(s->duration_seconds, static_cast<double>(expected) * 0.25);
    }
    const auto *ov = find_sample(samples, "<overflow>", 500);
    REQUIRE(ov);
    CHECK_EQ(ov->requests, kIterations / 10);
    CHECK_EQ(ov->duration_seconds, static_cast<double>(kIterations / 10) * 0.25);
}

TEST_CASE("paused series value lock leaves unrelated HTTP metrics observable") {
    kale::PrometheusRegistry registry(16);
    Server server;
    server.server.use(kale::prometheus_metrics(registry));
    server.server.GET("/other", [] { return "other"; });
    server.start();

    const auto warm = server.get("/other");
    REQUIRE_EQ(warm.status, 200);
    REQUIRE_EQ(warm.body, "other");
    registry.observe("GET", "/paused", 200, 0.5);

    auto run_paused = [&](auto operation) {
        {
            std::lock_guard lock(prometheus_pause.mutex);
            prometheus_pause.route = "/paused";
            prometheus_pause.entered = prometheus_pause.released = prometheus_pause.expired = false;
        }
        auto paused = std::async(std::launch::async, [&, operation = std::move(operation)]() mutable {
            struct CheckpointGuard {
                ~CheckpointGuard() { kale::set_prometheus_test_checkpoint(nullptr); }
            } guard;
            kale::set_prometheus_test_checkpoint(&prometheus_test_checkpoint);
            operation();
        });
        bool entered;
        {
            std::unique_lock lock(prometheus_pause.mutex);
            entered = prometheus_pause.cv.wait_for(lock, prometheus_test_deadline,
                                                   [] { return prometheus_pause.entered; });
        }
        std::future<Reply> other;
        if (entered) {
            other = std::async(std::launch::async, [&] { return server.get("/other"); });
        }
        const bool other_ready =
            entered && other.wait_for(prometheus_test_deadline) == std::future_status::ready;
        bool stayed_paused;
        {
            std::lock_guard lock(prometheus_pause.mutex);
            stayed_paused = prometheus_pause.entered && !prometheus_pause.expired;
            prometheus_pause.released = true;
        }
        prometheus_pause.cv.notify_all();

        paused.get();
        REQUIRE_MESSAGE(entered, "Paused series never reached the value-lock checkpoint");
        REQUIRE_MESSAGE(stayed_paused, "Paused series escaped before the test released it");
        REQUIRE_MESSAGE(other_ready, "Unrelated HTTP GET did not complete while the series lock was held");
        const auto reply = other.get();
        CHECK_EQ(reply.state, 0);
        CHECK_EQ(reply.status, 200);
        CHECK_EQ(reply.body, "other");
    };

    SUBCASE("snapshot copies a paused series while /other completes") {
        run_paused([&] { (void)registry.snapshot(); });

        const auto samples = registry.snapshot();
        const auto *other = find_sample(samples, "/other", 200);
        REQUIRE(other);
        CHECK_EQ(other->requests, 2);
        const auto *paused = find_sample(samples, "/paused", 200);
        REQUIRE(paused);
        CHECK_EQ(paused->requests, 1);
        CHECK_EQ(paused->duration_seconds, 0.5);
        CHECK_EQ(total(registry), 3);
    }

    SUBCASE("observe updates a paused series while /other completes") {
        run_paused([&] { registry.observe("GET", "/paused", 200, 0.25); });

        const auto samples = registry.snapshot();
        const auto *other = find_sample(samples, "/other", 200);
        REQUIRE(other);
        CHECK_EQ(other->requests, 2);
        const auto *paused = find_sample(samples, "/paused", 200);
        REQUIRE(paused);
        CHECK_EQ(paused->requests, 2);
        CHECK_EQ(paused->duration_seconds, 0.75);
        CHECK_EQ(total(registry), 4);
    }
}

TEST_CASE("exporter escaping and schema parity") {
    kale::PrometheusRegistry registry(8);
    registry.observe("GET", "/plain", 200, 0.5);
    registry.observe("CUSTOM", std::string("/esc\"") + "\\" + "\n", 418, 1.25);

    const std::string expected =
        "# HELP http_requests_total Completed downstream HTTP requests.\n"
        "# TYPE http_requests_total counter\n"
        "# HELP http_request_duration_seconds Downstream request duration in seconds.\n"
        "# TYPE http_request_duration_seconds summary\n"
        "http_requests_total{method=\"GET\",route=\"/plain\",status=\"200\"} 1\n"
        "http_request_duration_seconds_count{method=\"GET\",route=\"/plain\",status=\"200\"} 1\n"
        "http_request_duration_seconds_sum{method=\"GET\",route=\"/plain\",status=\"200\"} 0.5\n"
        "http_requests_total{method=\"OTHER\",route=\"/esc\\\"\\\\\\n\",status=\"418\"} 1\n"
        "http_request_duration_seconds_count{method=\"OTHER\",route=\"/esc\\\"\\\\\\n\",status=\"418\"} 1\n"
        "http_request_duration_seconds_sum{method=\"OTHER\",route=\"/esc\\\"\\\\\\n\",status=\"418\"} 1.25\n";

    CHECK_EQ(registry.serialize(), expected);
}

TEST_CASE("readiness is application-owned, can flip and hides callback exceptions") {
    kale::ReadinessState ready;
    Server server;
    server.server.GET("/health", kale::health_handler());
    server.server.HEAD("/health", kale::health_handler());
    server.server.GET("/ready", kale::readiness_handler(ready));
    server.server.HEAD("/ready", kale::readiness_handler(ready));
    server.server.GET("/throw-ready", kale::readiness_handler([]() -> bool { throw std::runtime_error("password-secret"); }));
    server.start();
    CHECK_EQ(server.get("/health").status, 200);
    CHECK_EQ(server.get("/health").body, "OK");
    CHECK_EQ(server.get("/health", "HEAD").status, 200);
    auto unavailable = server.get("/ready");
    CHECK_EQ(unavailable.status, 503);
    CHECK_EQ(unavailable.body, "Not Ready");
    CHECK_EQ(server.get("/ready", "HEAD").status, 503);
    ready.set_ready(true);
    CHECK_EQ(server.get("/ready").status, 200);
    CHECK_EQ(server.get("/ready").body, "OK");
    ready.set_ready(false);
    CHECK_EQ(server.get("/ready").status, 503);
    auto failure = server.get("/throw-ready");
    CHECK_EQ(failure.status, 503);
    CHECK_EQ(failure.body, "Not Ready");
    CHECK_EQ(failure.body.find("secret"), std::string::npos);
    CHECK_THROWS_AS(kale::readiness_handler(std::function<bool()>{}), std::invalid_argument);
}

TEST_CASE("readiness callback completes after a peer disconnect and state remains usable") {
    std::promise<void> entered;
    auto entered_fut = entered.get_future();
    std::atomic<bool> release{false};
    std::promise<void> finished;
    auto finished_fut = finished.get_future();
    std::atomic<bool> ready{false};
    Server server;
    server.server.use([&](kale::Context &, kale::Next next) -> coke::Task<void> {
        entered.set_value();
        while (!release.load()) {
            co_await coke::sleep(1ms);
        }
        co_await next();
        finished.set_value();
    });
    server.server.GET("/ready", kale::readiness_handler([&] { return ready.load(); }));
    server.start();
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE_GE(fd, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(static_cast<unsigned short>(server.server.listen_port()));
    ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
    REQUIRE_EQ(::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
    const std::string raw = "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    REQUIRE_EQ(::send(fd, raw.data(), raw.size(), MSG_NOSIGNAL), static_cast<ssize_t>(raw.size()));
    entered_fut.wait();
    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);
    ready = true;
    release = true;
    finished_fut.wait();
    CHECK(ready.load());
}

TEST_CASE("rate_limiter emits structured ErrorEvent diagnostics for quota, key length, and capacity") {
    struct CapturedEvent {
        int status{0};
        std::string source;
        std::string reason;
        std::string retry_after;
        std::string route_tag;
    };
    std::mutex mu;
    std::vector<CapturedEvent> events;

    kale::ErrorPolicy policy;
    policy.on_error = [&](const kale::Context &, const kale::ErrorEvent &ev) {
        std::lock_guard<std::mutex> lock(mu);
        std::string retry_after;
        std::string route_tag;
        if (ev.internal_details != nullptr) {
            if (auto it = ev.internal_details->find("retry_after"); it != ev.internal_details->end()) {
                retry_after = it->second;
            }
            if (auto it = ev.internal_details->find("route_tag"); it != ev.internal_details->end()) {
                route_tag = it->second;
            }
        }
        events.push_back({
            ev.status_code,
            std::string(ev.source),
            std::string(ev.reason),
            std::move(retry_after),
            std::move(route_tag)
        });
    };

    kale::RateLimitPolicy rl_policy;
    rl_policy.limit = 1;
    rl_policy.window = std::chrono::seconds(60);
    rl_policy.max_keys = 1;
    rl_policy.max_key_bytes = 24;
    kale::MemoryRateLimitStore store(rl_policy);

    kale::RateLimiterConfig rl_cfg;
    rl_cfg.route_tag = "api";
    rl_cfg.key_extractor = [](const kale::Context &ctx) {
        return ctx.header("X-Client-Key");
    };

    Server server;
    server.server.use(kale::error_handler(kale::default_standard_json_formatter(), std::move(policy)));
    server.server.GET("/rl", kale::rate_limiter(store, std::move(rl_cfg)), [](kale::Context &ctx) -> coke::Task<void> {
        ctx.string("ok");
        co_return;
    });
    server.start();

    const std::string base = "http://127.0.0.1:" + std::to_string(server.server.listen_port());
    auto send_get = [&](const std::string &key) -> int {
        return coke::sync_wait([&]() -> coke::Task<int> {
            auto *task = WFTaskFactory::create_http_task(base + "/rl", 0, 0, nullptr);
            task->get_req()->set_method("GET");
            task->get_req()->add_header_pair("X-Client-Key", key);
            auto res = co_await coke::HttpAwaiter(task);
            REQUIRE_EQ(res.state, WFT_STATE_SUCCESS);
            co_return std::stoi(res.resp.get_status_code());
        }());
    };

    // 1. First request for "k1" succeeds
    CHECK_EQ(send_get("k1"), 200);
    // 2. Second request for "k1" -> quota_exceeded
    CHECK_EQ(send_get("k1"), 429);
    // 3. New key "k2" when max_keys == 1 -> capacity_exceeded
    CHECK_EQ(send_get("k2"), 429);
    // 4. Overlong key -> key_too_long
    CHECK_EQ(send_get(std::string(64, 'x')), 429);
    server.server.stop();


    std::lock_guard<std::mutex> lock(mu);
    REQUIRE_EQ(events.size(), 3);

    CHECK_EQ(events[0].status, 429);
    CHECK_EQ(events[0].source, "rate_limiter");
    CHECK_EQ(events[0].reason, "quota_exceeded");
    CHECK_FALSE(events[0].retry_after.empty());
    CHECK_EQ(events[0].route_tag, "api");

    CHECK_EQ(events[1].status, 429);
    CHECK_EQ(events[1].source, "rate_limiter");
    CHECK_EQ(events[1].reason, "capacity_exceeded");
    CHECK_FALSE(events[1].retry_after.empty());
    CHECK_EQ(events[1].route_tag, "api");

    CHECK_EQ(events[2].status, 429);
    CHECK_EQ(events[2].source, "rate_limiter");
    CHECK_EQ(events[2].reason, "key_too_long");
    CHECK_FALSE(events[2].retry_after.empty());
    CHECK_EQ(events[2].route_tag, "api");
}

TEST_CASE("cors emits structured ErrorEvent diagnostics for preflight denials") {
    struct CapturedEvent {
        int status{0};
        std::string source;
        std::string reason;
    };
    std::mutex mu;
    std::vector<CapturedEvent> events;

    kale::ErrorPolicy policy;
    policy.on_error = [&](const kale::Context &, const kale::ErrorEvent &ev) {
        std::lock_guard<std::mutex> lock(mu);
        events.push_back({
            ev.status_code,
            std::string(ev.source),
            std::string(ev.reason)
        });
    };

    kale::CorsConfig cors_cfg;
    cors_cfg.allow_origins = {"https://app.example.com"};
    cors_cfg.allow_methods = {"GET", "POST"};
    cors_cfg.allow_headers = {"Content-Type"};

    Server server;
    server.server.use(kale::error_handler(kale::default_standard_json_formatter(), std::move(policy)));
    server.server.use(kale::cors(std::move(cors_cfg)));
    server.server.OPTIONS("/res", [](kale::Context &ctx) -> coke::Task<void> {
        ctx.set_status(204);
        co_return;
    });
    server.start();

    const std::string base = "http://127.0.0.1:" + std::to_string(server.server.listen_port());
    auto send_preflight = [&](const std::string &origin, const std::string &method, const std::string &headers = "") -> int {
        return coke::sync_wait([&]() -> coke::Task<int> {
            auto *task = WFTaskFactory::create_http_task(base + "/res", 0, 0, nullptr);
            task->get_req()->set_method("OPTIONS");
            task->get_req()->add_header_pair("Origin", origin);
            task->get_req()->add_header_pair("Access-Control-Request-Method", method);
            if (!headers.empty()) {
                task->get_req()->add_header_pair("Access-Control-Request-Headers", headers);
            }
            auto res = co_await coke::HttpAwaiter(task);
            REQUIRE_EQ(res.state, WFT_STATE_SUCCESS);
            co_return std::stoi(res.resp.get_status_code());
        }());
    };

    CHECK_EQ(send_preflight("https://evil.example.com", "GET"), 403);
    CHECK_EQ(send_preflight("https://app.example.com", "DELETE"), 403);
    CHECK_EQ(send_preflight("https://app.example.com", "POST", "X-Forbidden-Header"), 403);

    std::lock_guard<std::mutex> lock(mu);
    REQUIRE_EQ(events.size(), 3);

    CHECK_EQ(events[0].status, 403);
    CHECK_EQ(events[0].source, "cors");
    CHECK_EQ(events[0].reason, "preflight_origin_denied");

    CHECK_EQ(events[1].status, 403);
    CHECK_EQ(events[1].source, "cors");
    CHECK_EQ(events[1].reason, "preflight_method_denied");

    CHECK_EQ(events[2].status, 403);
    CHECK_EQ(events[2].source, "cors");
    CHECK_EQ(events[2].reason, "preflight_header_denied");
}
} // TEST_SUITE
