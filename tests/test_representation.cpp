#include "doctest/doctest.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "coke/future.h"
#include "coke/task.h"
#include "kale/core/context.h"
#include "kale/core/http_server.h"
#include "kale/http/conditional.h"
#include "kale/http/content_cache.h"
#include "kale/http/representation.h"
#include "kale/middleware/compression.h"

namespace {

using namespace std::chrono_literals;

struct RawResponse {
    int status{0};
    std::string raw_headers;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    bool body_complete{false};

    static std::string lower(std::string_view text) {
        std::string out(text);
        for (char &c : out) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return out;
    }

    std::string header(std::string_view name) const {
        const std::string key = lower(name);
        for (const auto &[k, v] : headers) {
            if (lower(k) == key) return v;
        }
        return {};
    }

    bool has_header(std::string_view name) const {
        const std::string key = lower(name);
        for (const auto &[k, v] : headers) {
            if (lower(k) == key) return true;
        }
        return false;
    }

    std::size_t header_count(std::string_view name) const {
        const std::string key = lower(name);
        std::size_t count = 0;
        for (const auto &[k, v] : headers) {
            if (lower(k) == key) ++count;
        }
        return count;
    }

    bool has_token(std::string_view name, std::string_view token) const {
        const std::string value = lower(header(name));
        return value.find(lower(token)) != std::string::npos;
    }
};

class RawClient {
public:
    explicit RawClient(int port) {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        REQUIRE_GE(fd_, 0);
        timeval timeout{10, 0};
        REQUIRE_EQ(::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
        REQUIRE_EQ(::setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)), 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<unsigned short>(port));
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(::connect(fd_, reinterpret_cast<sockaddr *>(&address), sizeof(address)), 0);
    }

    ~RawClient() {
        if (fd_ >= 0) ::close(fd_);
    }

    RawClient(const RawClient &) = delete;
    RawClient &operator=(const RawClient &) = delete;

    void send(std::string_view method,
              std::string_view path,
              const std::map<std::string, std::string> &headers = {}) {
        std::string request = std::string(method) + " " + std::string(path) +
                              " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n";
        for (const auto &[name, value] : headers) {
            request += name;
            request += ": ";
            request += value;
            request += "\r\n";
        }
        request += "\r\n";

        std::size_t written = 0;
        while (written < request.size()) {
            const auto n = ::send(fd_, request.data() + written, request.size() - written, MSG_NOSIGNAL);
            REQUIRE_GT(n, 0);
            written += static_cast<std::size_t>(n);
        }
    }

    std::string exact(std::size_t count) {
        std::string result(count, '\0');
        std::size_t offset = 0;
        while (offset < count) {
            const auto n = ::recv(fd_, result.data() + offset, count - offset, 0);
            if (n <= 0) break;
            offset += static_cast<std::size_t>(n);
        }
        result.resize(offset);
        return result;
    }

    std::string line() {
        std::string result;
        while (!result.ends_with("\r\n")) {
            char c = 0;
            const auto n = ::recv(fd_, &c, 1, 0);
            if (n <= 0) break;
            result.push_back(c);
        }
        return result;
    }

    std::string read_headers_block() {
        std::string result;
        while (!result.ends_with("\r\n\r\n")) {
            char c = 0;
            const auto n = ::recv(fd_, &c, 1, 0);
            if (n <= 0) break;
            result.push_back(c);
        }
        return result;
    }

    RawResponse read_response(bool expect_body = true) {
        RawResponse response;
        response.raw_headers = read_headers_block();
        REQUIRE_FALSE(response.raw_headers.empty());

        std::size_t position = 0;
        const std::size_t line_end = response.raw_headers.find("\r\n");
        REQUIRE(line_end != std::string::npos);
        const std::string status_line = response.raw_headers.substr(0, line_end);
        const std::size_t space = status_line.find(' ');
        REQUIRE(space != std::string::npos);
        response.status = std::atoi(status_line.c_str() + space + 1);
        position = line_end + 2;

        while (position < response.raw_headers.size()) {
            const std::size_t end = response.raw_headers.find("\r\n", position);
            if (end == std::string::npos || end == position) break;
            const std::string field = response.raw_headers.substr(position, end - position);
            const std::size_t colon = field.find(':');
            if (colon != std::string::npos) {
                std::string name = field.substr(0, colon);
                std::string value = field.substr(colon + 1);
                while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                    value.erase(value.begin());
                }
                response.headers.emplace_back(std::move(name), std::move(value));
            }
            position = end + 2;
        }

        if (!expect_body) {
            response.body_complete = true;
            return response;
        }

        if (response.has_token("Transfer-Encoding", "chunked")) {
            for (;;) {
                const std::string length_line = line();
                REQUIRE_FALSE(length_line.empty());
                std::size_t chunk_length = 0;
                std::string hex = length_line.substr(0, length_line.find(';'));
                char *end = nullptr;
                chunk_length = std::strtoull(hex.c_str(), &end, 16);
                if (chunk_length == 0) {
                    REQUIRE_EQ(exact(2), "\r\n");
                    break;
                }
                response.body += exact(chunk_length);
                REQUIRE_EQ(exact(2), "\r\n");
            }
            response.body_complete = true;
            return response;
        }

        if (response.has_header("Content-Length")) {
            const auto declared = static_cast<std::size_t>(std::stoull(response.header("Content-Length")));
            response.body = exact(declared);
            response.body_complete = response.body.size() == declared;
            return response;
        }

        response.body_complete = true;
        return response;
    }

    void reset() {
        linger rst{1, 0};
        REQUIRE_EQ(::setsockopt(fd_, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst)), 0);
        ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_{-1};
};

class ResultSink {
public:
    void push(kale::RepresentationResult result) {
        std::lock_guard lock(mutex_);
        results_.push_back(result);
        cv_.notify_all();
    }

    bool wait_for(std::size_t count, std::chrono::milliseconds timeout = 5s) {
        std::unique_lock lock(mutex_);
        return cv_.wait_for(lock, timeout, [&] { return results_.size() >= count; });
    }

    std::vector<kale::RepresentationResult> snapshot() {
        std::lock_guard lock(mutex_);
        return results_;
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<kale::RepresentationResult> results_;
};

struct FakeSource {
    std::string data;
    std::atomic<int> reads{0};
    std::mutex mutex;
    std::vector<std::pair<uint64_t, std::size_t>> calls;

    int fail_at{-1};
    int throw_at{-1};
    int oversize_at{-1};
    int block_at{-1};
    std::size_t chunk_cap{0};
    coke::Future<void> *gate{nullptr};

    std::vector<std::pair<uint64_t, std::size_t>> snapshot() {
        std::lock_guard lock(mutex);
        return calls;
    }
};

kale::RepresentationReader make_reader(std::shared_ptr<FakeSource> source) {
    return [source](uint64_t offset, std::span<char> buffer) -> coke::Task<std::size_t> {
        const int index = source->reads.fetch_add(1);
        {
            std::lock_guard lock(source->mutex);
            source->calls.emplace_back(offset, buffer.size());
        }
        if (index == source->block_at && source->gate != nullptr) {
            co_await source->gate->wait();
        }
        if (index == source->throw_at) {
            throw std::runtime_error("fake source failure");
        }
        if (index == source->fail_at) {
            co_return 0;
        }
        if (index == source->oversize_at) {
            co_return buffer.size() + 1;
        }

        std::size_t available = offset < source->data.size()
                                    ? source->data.size() - static_cast<std::size_t>(offset)
                                    : 0;
        std::size_t count = std::min(buffer.size(), available);
        if (source->chunk_cap != 0 && count > source->chunk_cap) {
            count = source->chunk_cap;
        }
        if (count > 0) {
            std::memcpy(buffer.data(), source->data.data() + offset, count);
        }
        co_return count;
    };
}

kale::RepresentationMetadata make_metadata(std::string_view body,
                                           std::string etag = "\"v1\"") {
    kale::RepresentationMetadata metadata;
    metadata.length = body.size();
    metadata.content_type = "text/plain; charset=utf-8";
    metadata.etag = std::move(etag);
    return metadata;
}

class RepFixture {
public:
    ~RepFixture() {
        if (server_.is_running()) {
            server_.stop();
        }
    }

    void add_get(std::string path,
                 kale::RepresentationMetadata metadata,
                 kale::RepresentationReader reader) {
        server_.GET(std::move(path),
                    [this, metadata, reader](kale::Context &ctx) -> coke::Task<void> {
                        sink_.push(co_await kale::serve_representation(ctx, metadata, reader));
                    });
    }

    void add_head(std::string path,
                  kale::RepresentationMetadata metadata,
                  kale::RepresentationReader reader) {
        server_.HEAD(std::move(path),
                     [this, metadata, reader](kale::Context &ctx) -> coke::Task<void> {
                         sink_.push(co_await kale::serve_representation(ctx, metadata, reader));
                     });
    }

    void add_post(std::string path,
                  kale::RepresentationMetadata metadata,
                  kale::RepresentationReader reader) {
        server_.POST(std::move(path),
                     [this, metadata, reader](kale::Context &ctx) -> coke::Task<void> {
                         sink_.push(co_await kale::serve_representation(ctx, metadata, reader));
                     });
    }

    void start() {
        REQUIRE_EQ(server_.start("127.0.0.1", 0), 0);
    }

    int port() const { return server_.listen_port(); }
    kale::HttpServer &server() { return server_; }
    ResultSink &sink() { return sink_; }

private:
    kale::HttpServer server_;
    ResultSink sink_;
};

RawResponse request(int port,
                    std::string_view method,
                    std::string_view path = "/r",
                    const std::map<std::string, std::string> &headers = {},
                    bool expect_body = true) {
    RawClient client(port);
    client.send(method, path, headers);
    return client.read_response(expect_body);
}

} // namespace

TEST_SUITE("representation") {

TEST_CASE("full GET and HEAD framing carry metadata and exact bytes") {
    const std::string body = "Hello generated representation!";
    auto source = std::make_shared<FakeSource>();
    source->data = body;

    RepFixture fixture;
    auto metadata = make_metadata(body);
    metadata.cache_control = "max-age=60";
    metadata.content_disposition = "inline; filename=\"hello.txt\"";
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.add_head("/r", metadata, make_reader(source));
    fixture.start();

    SUBCASE("GET sends a fixed-length body without chunking") {
        auto response = request(fixture.port(), "GET");
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.body, body);
        CHECK(response.body_complete);
        CHECK_EQ(response.header("Content-Length"), std::to_string(body.size()));
        CHECK_FALSE(response.has_header("Transfer-Encoding"));
        CHECK_EQ(response.header("Content-Type"), "text/plain; charset=utf-8");
        CHECK_EQ(response.header("ETag"), "\"v1\"");
        CHECK_EQ(response.header("Cache-Control"), "max-age=60");
        CHECK_EQ(response.header("Content-Disposition"), "inline; filename=\"hello.txt\"");
        CHECK_EQ(response.header("Accept-Ranges"), "bytes");
        CHECK_FALSE(response.has_header("Content-Encoding"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        auto calls = source->snapshot();
        REQUIRE_EQ(calls.size(), 1);
        CHECK_EQ(calls[0].first, 0u);
        CHECK_EQ(calls[0].second, body.size());
    }

    SUBCASE("HEAD sends headers and Content-Length but never reads the source") {
        auto response = request(fixture.port(), "HEAD", "/r", {}, false);
        CHECK_EQ(response.status, 200);
        CHECK(response.body.empty());
        CHECK_EQ(response.header("Content-Length"), std::to_string(body.size()));
        CHECK_FALSE(response.has_header("Transfer-Encoding"));
        CHECK_EQ(response.header("ETag"), "\"v1\"");

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }
}

TEST_CASE("zero length representations are metadata-only") {
    auto source = std::make_shared<FakeSource>();
    source->data.clear();

    RepFixture fixture;
    fixture.add_get("/r", make_metadata(""), make_reader(source));
    fixture.add_head("/r", make_metadata(""), make_reader(source));
    fixture.start();

    SUBCASE("GET zero length") {
        auto response = request(fixture.port(), "GET");
        CHECK_EQ(response.status, 200);
        CHECK(response.body.empty());
        CHECK(response.body_complete);
        CHECK_EQ(response.header("Content-Length"), "0");
        CHECK_FALSE(response.has_header("Transfer-Encoding"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("HEAD zero length") {
        auto response = request(fixture.port(), "HEAD", "/r", {}, false);
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.header("Content-Length"), "0");
        CHECK_FALSE(response.has_header("Transfer-Encoding"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }
}

TEST_CASE("preconditions precede ranges and never read the source") {
    const std::string body = "0123456789";
    const std::time_t modified = 1700000000;
    const std::string modified_text = kale::format_http_date(modified);
    const std::string older_text = kale::format_http_date(modified - 60);

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    auto metadata = make_metadata(body);
    metadata.last_modified = modified;
    metadata.last_modified_is_strong = true;

    RepFixture fixture;
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.start();

    SUBCASE("matching If-None-Match returns 304 without Content-Length") {
        auto response = request(fixture.port(), "GET", "/r",
                                {{"If-None-Match", "\"v1\""}, {"Range", "bytes=0-2"}});
        CHECK_EQ(response.status, 304);
        CHECK(response.body.empty());
        CHECK_FALSE(response.has_header("Content-Length"));
        CHECK_FALSE(response.has_header("Transfer-Encoding"));
        CHECK_EQ(response.header("ETag"), "\"v1\"");

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("matching If-Modified-Since with a strong date returns 304") {
        auto response = request(fixture.port(), "GET", "/r", {{"If-Modified-Since", modified_text}});
        CHECK_EQ(response.status, 304);
        CHECK_EQ(response.header("Last-Modified"), modified_text);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("failed If-Match returns 412 without representation metadata") {
        auto response = request(fixture.port(), "GET", "/r", {{"If-Match", "\"other\""}});
        CHECK_EQ(response.status, 412);
        CHECK_FALSE(response.body.empty());
        CHECK(response.body_complete);
        CHECK_EQ(response.header("Content-Length"), std::to_string(response.body.size()));
        CHECK_FALSE(response.has_header("ETag"));
        CHECK_FALSE(response.has_header("Last-Modified"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("failed strong If-Unmodified-Since returns 412") {
        auto response = request(fixture.port(), "GET", "/r", {{"If-Unmodified-Since", older_text}});
        CHECK_EQ(response.status, 412);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("unsatisfiable range returns 416 without reading the source") {
        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=100-200"}});
        CHECK_EQ(response.status, 416);
        CHECK_EQ(response.header("Content-Range"), "bytes */10");
        CHECK_FALSE(response.body.empty());
        CHECK_FALSE(response.has_header("ETag"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }
}

TEST_CASE("Last-Modified strength only gates If-Range, not ordinary date conditionals") {
    const std::string body = "weak validator body";
    const std::time_t modified = 1700000000 + 60;
    const std::string modified_text = kale::format_http_date(modified);
    const std::string older_text = kale::format_http_date(modified - 120);

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    auto metadata = make_metadata(body);
    metadata.last_modified = modified;
    metadata.last_modified_is_strong = false;

    RepFixture fixture;
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.add_head("/r", metadata, make_reader(source));
    fixture.start();

    SUBCASE("If-Modified-Since still returns 304 for a non-strong date") {
        auto response = request(fixture.port(), "GET", "/r", {{"If-Modified-Since", modified_text}});
        CHECK_EQ(response.status, 304);
        CHECK_EQ(response.header("Last-Modified"), modified_text);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("If-Unmodified-Since still returns 412 for a non-strong date") {
        auto response = request(fixture.port(), "GET", "/r", {{"If-Unmodified-Since", older_text}});
        CHECK_EQ(response.status, 412);
        CHECK_EQ(source->reads.load(), 0);
    }

    SUBCASE("If-Range with the exact non-strong date still disables the range") {
        auto response = request(fixture.port(), "GET", "/r",
                                {{"Range", "bytes=0-3"}, {"If-Range", modified_text}});
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.body, body);
        CHECK_FALSE(response.has_header("Content-Range"));
    }

    SUBCASE("HEAD applies the same non-strong date conditionals") {
        auto response = request(fixture.port(), "HEAD", "/r",
                                {{"If-Modified-Since", modified_text}}, false);
        CHECK_EQ(response.status, 304);
        CHECK_EQ(response.header("Last-Modified"), modified_text);
        CHECK_EQ(source->reads.load(), 0);
    }
}

TEST_CASE("range selection uses exact byte offsets and honors If-Range") {
    const std::string body = "0123456789ABCDEF";
    const std::time_t modified = 1700000000;
    const std::string modified_text = kale::format_http_date(modified);

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    auto metadata = make_metadata(body);
    metadata.last_modified = modified;
    metadata.last_modified_is_strong = true;

    RepFixture fixture;
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.add_head("/r", metadata, make_reader(source));
    fixture.start();

    SUBCASE("closed range returns 206 with selected bytes") {
        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=4-7"}});
        CHECK_EQ(response.status, 206);
        CHECK_EQ(response.body, body.substr(4, 4));
        CHECK_EQ(response.header("Content-Range"), "bytes 4-7/16");
        CHECK_EQ(response.header("Content-Length"), "4");
        CHECK_FALSE(response.has_header("Transfer-Encoding"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        auto calls = source->snapshot();
        REQUIRE_EQ(calls.size(), 1);
        CHECK_EQ(calls[0].first, 4u);
        CHECK_EQ(calls[0].second, 4u);
    }

    SUBCASE("suffix range") {
        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=-4"}});
        CHECK_EQ(response.status, 206);
        CHECK_EQ(response.body, body.substr(body.size() - 4));
        CHECK_EQ(response.header("Content-Range"), "bytes 12-15/16");
    }

    SUBCASE("open-ended range") {
        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=12-"}});
        CHECK_EQ(response.status, 206);
        CHECK_EQ(response.body, body.substr(12));
        CHECK_EQ(response.header("Content-Range"), "bytes 12-15/16");
    }

    SUBCASE("multi-range falls back to a full 200 response") {
        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=0-1,4-5"}});
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.body, body);
        CHECK_FALSE(response.has_header("Content-Range"));
        CHECK_EQ(response.header("Content-Length"), "16");
    }

    SUBCASE("matching strong If-Range allows the range") {
        auto response = request(fixture.port(), "GET", "/r",
                                {{"Range", "bytes=0-3"}, {"If-Range", "\"v1\""}});
        CHECK_EQ(response.status, 206);
        CHECK_EQ(response.body, "0123");
    }

    SUBCASE("stale If-Range disables the range") {
        auto response = request(fixture.port(), "GET", "/r",
                                {{"Range", "bytes=0-3"}, {"If-Range", "\"stale\""}});
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.body, body);
    }

    SUBCASE("matching strong date allows the range") {
        auto response = request(fixture.port(), "GET", "/r",
                                {{"Range", "bytes=0-3"}, {"If-Range", modified_text}});
        CHECK_EQ(response.status, 206);
        CHECK_EQ(response.body, "0123");
    }

    SUBCASE("HEAD ignores Range and reports the full length") {
        auto response = request(fixture.port(), "HEAD", "/r", {{"Range", "bytes=0-3"}}, false);
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.header("Content-Length"), "16");
        CHECK_FALSE(response.has_header("Content-Range"));
        CHECK_FALSE(response.has_header("Transfer-Encoding"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
        CHECK_EQ(source->reads.load(), 0);
    }
}

TEST_CASE("weak Last-Modified dates do not satisfy If-Range") {
    const std::string body = "0123456789";
    const std::time_t modified = 1700000000;
    const std::string modified_text = kale::format_http_date(modified);

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    auto metadata = make_metadata(body);
    metadata.last_modified = modified;
    metadata.last_modified_is_strong = false;

    RepFixture fixture;
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.start();

    auto response = request(fixture.port(), "GET", "/r",
                            {{"Range", "bytes=0-3"}, {"If-Range", modified_text}});
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.body, body);
}

TEST_CASE("large bodies are transferred in bounded chunks") {
    std::string body(200000, '\0');
    for (std::size_t i = 0; i < body.size(); ++i) {
        body[i] = static_cast<char>(i % 251);
    }

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    auto metadata = make_metadata(body);

    RepFixture fixture;
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.start();

    auto response = request(fixture.port(), "GET", "/r");
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.body, body);
    CHECK(response.body_complete);
    CHECK_EQ(response.header("Content-Length"), std::to_string(body.size()));
    CHECK_FALSE(response.has_header("Transfer-Encoding"));

    REQUIRE(fixture.sink().wait_for(1));
    CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);

    auto calls = source->snapshot();
    REQUIRE_GT(calls.size(), 1);
    uint64_t expected_offset = 0;
    for (std::size_t i = 0; i < calls.size(); ++i) {
        CHECK_EQ(calls[i].first, expected_offset);
        CHECK_LE(calls[i].second, 64u * 1024u);
        expected_offset += calls[i].second;
    }
    CHECK_EQ(expected_offset, body.size());
    CHECK_EQ(calls.back().second, body.size() - calls[calls.size() - 2].first -
                                      calls[calls.size() - 2].second);
}

TEST_CASE("positive short reads are consumed without gaps") {
    const std::string body = "short-read-body";
    auto source = std::make_shared<FakeSource>();
    source->data = body;
    source->chunk_cap = 3;

    RepFixture fixture;
    fixture.add_get("/r", make_metadata(body), make_reader(source));
    fixture.start();

    auto response = request(fixture.port(), "GET", "/r");
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.body, body);
    CHECK(response.body_complete);

    REQUIRE(fixture.sink().wait_for(1));
    CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);

    auto calls = source->snapshot();
    REQUIRE_GT(calls.size(), 1);

    // FakeSource reports the offered span size, not the bytes it returned.
    // Every call receives the full remaining slice, bounded by the body end,
    // and consumes the 3-byte cap, so offsets advance 0, 3, 6, ...
    uint64_t offset = 0;
    for (std::size_t i = 0; i < calls.size(); ++i) {
        CHECK_EQ(calls[i].first, offset);
        CHECK_EQ(calls[i].second, body.size() - offset);
        const std::size_t offered = calls[i].second;
        const std::size_t produced =
            std::min<std::size_t>(offered, static_cast<std::size_t>(3));
        CHECK_GT(produced, 0u);
        CHECK_LE(produced, 3u);
        offset += produced;
    }
    CHECK_EQ(offset, body.size());
}

TEST_CASE("source failures before commitment become normal 500 responses") {
    const std::string body = "0123456789";

    SUBCASE("premature end") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->fail_at = 0;

        RepFixture fixture;
        fixture.add_get("/r", make_metadata(body), make_reader(source));
        fixture.start();

        auto response = request(fixture.port(), "GET", "/r", {{"Range", "bytes=2-5"}});
        CHECK_EQ(response.status, 500);
        CHECK_FALSE(response.body.empty());
        CHECK(response.body_complete);
        CHECK_EQ(response.header("Content-Length"), std::to_string(response.body.size()));
        CHECK_FALSE(response.has_header("ETag"));
        CHECK_FALSE(response.has_header("Content-Range"));

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::SourceFailed);
        CHECK_EQ(source->reads.load(), 1);
    }

    SUBCASE("throwing source") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->throw_at = 0;

        RepFixture fixture;
        fixture.add_get("/r", make_metadata(body), make_reader(source));
        fixture.start();

        auto response = request(fixture.port(), "GET", "/r");
        CHECK_EQ(response.status, 500);
        CHECK_FALSE(response.body.empty());

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::SourceFailed);
    }

    SUBCASE("oversized first read") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->oversize_at = 0;

        RepFixture fixture;
        fixture.add_get("/r", make_metadata(body), make_reader(source));
        fixture.start();

        auto response = request(fixture.port(), "GET", "/r");
        CHECK_EQ(response.status, 500);

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::SourceFailed);
    }
}

TEST_CASE("source failures after commitment abort the stream instead of ending it") {
    const std::string body = "0123456789";
    const std::string prefix = "0123";

    auto run_after_failure = [&](std::shared_ptr<FakeSource> source) {
        RepFixture fixture;
        fixture.server().GET("/r", [&](kale::Context &ctx) -> coke::Task<void> {
            auto plan = kale::prepare_representation(ctx, make_metadata(body));
            fixture.sink().push(co_await kale::serve_representation(
                ctx, std::move(plan), make_reader(source)));
        });
        fixture.start();

        auto response = request(fixture.port(), "GET", "/r");
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.header("Content-Length"), "10");
        CHECK_EQ(response.body, prefix);
        CHECK_FALSE(response.body_complete);

        REQUIRE(fixture.sink().wait_for(1));
        CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::SourceFailed);
    };

    SUBCASE("premature end") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->chunk_cap = 4;
        source->fail_at = 1;
        run_after_failure(source);
    }

    SUBCASE("throwing source") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->chunk_cap = 4;
        source->throw_at = 1;
        run_after_failure(source);
    }

    SUBCASE("oversized read") {
        auto source = std::make_shared<FakeSource>();
        source->data = body;
        source->chunk_cap = 4;
        source->oversize_at = 1;
        run_after_failure(source);
    }
}

TEST_CASE("client disconnect after commitment is reported as Disconnected") {
    const std::string body = "01234567";

    auto source = std::make_shared<FakeSource>();
    source->data = body;
    source->chunk_cap = 4;
    source->block_at = 1;

    coke::Promise<void> gate_promise;
    auto gate = gate_promise.get_future();
    source->gate = &gate;

    RepFixture fixture;
    fixture.add_get("/r", make_metadata(body), make_reader(source));
    fixture.start();

    RawClient client(fixture.port());
    client.send("GET", "/r");
    auto response = client.read_response(false);
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.header("Content-Length"), "8");
    client.reset();

    std::this_thread::sleep_for(100ms);
    gate_promise.set_value();

    REQUIRE(fixture.sink().wait_for(1, 10s));
    CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Disconnected);
}

TEST_CASE("outer compression does not transform representation, HEAD, or zero length bodies") {
    const std::string body(5000, 'z');

    RepFixture fixture;
    kale::CompressConfig config;
    config.min_length = 0;
    config.mime_types = {"*"};
    fixture.server().use(kale::compression(config));

    auto full_source = std::make_shared<FakeSource>();
    full_source->data = body;
    auto zero_source = std::make_shared<FakeSource>();
    zero_source->data.clear();

    fixture.add_get("/full", make_metadata(body), make_reader(full_source));
    fixture.add_head("/full", make_metadata(body), make_reader(full_source));
    fixture.add_get("/zero", make_metadata(""), make_reader(zero_source));
    fixture.start();

    const std::map<std::string, std::string> accept = {{"Accept-Encoding", "gzip"}};

    SUBCASE("full GET is streamed verbatim") {
        auto response = request(fixture.port(), "GET", "/full", accept);
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.body, body);
        CHECK(response.body_complete);
        CHECK_EQ(response.header("Content-Length"), std::to_string(body.size()));
        CHECK_FALSE(response.has_header("Content-Encoding"));
        CHECK_FALSE(response.has_header("Transfer-Encoding"));
    }

    SUBCASE("HEAD is not compressed") {
        auto response = request(fixture.port(), "HEAD", "/full", accept, false);
        CHECK_EQ(response.status, 200);
        CHECK_EQ(response.header("Content-Length"), std::to_string(body.size()));
        CHECK_FALSE(response.has_header("Content-Encoding"));
    }

    SUBCASE("zero length is not compressed") {
        auto response = request(fixture.port(), "GET", "/zero", accept);
        CHECK_EQ(response.status, 200);
        CHECK(response.body.empty());
        CHECK_EQ(response.header("Content-Length"), "0");
        CHECK_FALSE(response.has_header("Content-Encoding"));
        CHECK_EQ(zero_source->reads.load(), 0);
    }
}

TEST_CASE("existing Vary is merged and pre-encoded bytes are served unchanged") {
    const std::string body(3000, 'q');
    const std::string encoded = "already-gzip-encoded-" + body;

    auto source = std::make_shared<FakeSource>();
    source->data = encoded;

    auto metadata = make_metadata(encoded);
    metadata.vary = "Origin, Accept-Encoding";
    metadata.content_encoding = "gzip";

    RepFixture fixture;
    kale::CompressConfig config;
    config.min_length = 0;
    config.mime_types = {"*"};
    fixture.server().use(kale::compression(config));
    fixture.server().use([](kale::Context &ctx, kale::Next next) -> coke::Task<void> {
        ctx.set_header("Vary", "Origin");
        co_await next();
    });
    fixture.add_get("/r", metadata, make_reader(source));
    fixture.start();

    auto response = request(fixture.port(), "GET", "/r", {{"Accept-Encoding", "gzip"}});
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.body, encoded);
    CHECK(response.body_complete);
    CHECK_EQ(response.header("Vary"), "Origin, Accept-Encoding");
    CHECK_EQ(response.header_count("Vary"), 1);
    CHECK_EQ(response.header("Content-Encoding"), "gzip");
    CHECK_EQ(response.header_count("Content-Encoding"), 1);
    CHECK_EQ(response.header("Content-Length"), std::to_string(encoded.size()));
}

TEST_CASE("non GET or HEAD methods are rejected without reading the source") {
    const std::string body = "method body";
    auto source = std::make_shared<FakeSource>();
    source->data = body;

    RepFixture fixture;
    fixture.add_post("/r", make_metadata(body), make_reader(source));
    fixture.start();

    auto response = request(fixture.port(), "POST", "/r", {}, true);
    CHECK_EQ(response.status, 405);
    CHECK_EQ(response.header("Allow"), "GET, HEAD");
    CHECK_FALSE(response.body.empty());

    REQUIRE(fixture.sink().wait_for(1));
    CHECK(fixture.sink().snapshot().at(0) == kale::RepresentationResult::Completed);
    CHECK_EQ(source->reads.load(), 0);
}

TEST_CASE("cached bytes remain usable for a range after the application invalidates the key") {
    RepFixture fixture;
    kale::ContentCache cache;
    REQUIRE(cache.put("thumbnail:v1", "abcdefghij"));
    fixture.server().GET("/r", [&cache](kale::Context &ctx) -> coke::Task<void> {
        auto payload = cache.get("thumbnail:v1");
        if (!payload) {
            ctx.set_status(404);
            co_return;
        }
        auto metadata = make_metadata(*payload);
        kale::RepresentationReader reader =
            [&cache, payload](uint64_t offset, std::span<char> buffer) -> coke::Task<std::size_t> {
                cache.erase("thumbnail:v1");
                std::memcpy(buffer.data(), payload->data() + offset, buffer.size());
                co_return buffer.size();
            };
        (void)co_await kale::serve_representation(ctx, std::move(metadata), std::move(reader));
    });
    fixture.start();

    const auto partial = request(fixture.port(), "GET", "/r", {{"Range", "bytes=3-5"}});
    CHECK_EQ(partial.status, 206);
    CHECK_EQ(partial.header("Content-Range"), "bytes 3-5/10");
    CHECK_EQ(partial.body, "def");
    CHECK_EQ(request(fixture.port(), "GET").status, 404);
}

TEST_CASE("prepared responses open one exact interval or leave the source closed") {
    auto source = std::make_shared<FakeSource>();
    source->data.resize(200000);
    for (std::size_t i = 0; i < source->data.size(); ++i) {
        source->data[i] = static_cast<char>(i % 251);
    }
    std::mutex mutex;
    std::vector<std::pair<uint64_t, uint64_t>> opens;
    RepFixture fixture;
    const auto handler = [&](kale::Context &ctx) -> coke::Task<void> {
        auto factory = [&](kale::RepresentationInterval interval) {
            {
                std::lock_guard lock(mutex);
                opens.emplace_back(interval.offset, interval.length);
            }
            return [interval, read = make_reader(source)](
                       uint64_t offset, std::span<char> buffer) -> coke::Task<std::size_t> {
                if (offset < interval.offset || offset - interval.offset >= interval.length ||
                    buffer.size() > interval.length - (offset - interval.offset)) {
                    throw std::logic_error("read outside the open interval");
                }
                co_return co_await read(offset, buffer);
            };
        };
        auto metadata = make_metadata(source->data);
        if (ctx.path() == "/empty") metadata.length = 0;
        auto plan = kale::prepare_representation(ctx, std::move(metadata));
        const auto status = plan.status();
        kale::RepresentationReader reader;
        if (auto interval = plan.body_interval()) reader = factory(*interval);
        ctx.set_header("X-Planned-Status", std::to_string(kale::to_status_code(status)));
        fixture.sink().push(co_await kale::serve_representation(ctx, std::move(plan), std::move(reader)));
    };
    fixture.server().GET("/r", handler);
    fixture.server().HEAD("/r", handler);
    fixture.server().GET("/empty", handler);
    fixture.server().POST("/r", handler);
    fixture.start();

    const auto full = request(fixture.port(), "GET");
    CHECK_EQ(full.status, 200);
    CHECK_EQ(full.header("X-Planned-Status"), "200");
    CHECK_EQ(full.body, source->data);
    const auto partial = request(fixture.port(), "GET", "/r", {{"Range", "bytes=10-150010"}});
    CHECK_EQ(partial.status, 206);
    CHECK_EQ(partial.header("X-Planned-Status"), "206");
    CHECK_EQ(partial.header("Content-Range"), "bytes 10-150010/200000");
    CHECK_EQ(partial.body, source->data.substr(10, 150001));
    const auto reads = source->reads.load();
    CHECK_GT(reads, 2);

    const auto head = request(fixture.port(), "HEAD", "/r", {{"Range", "bytes=10-11"}}, false);
    CHECK_EQ(head.status, 200);
    CHECK_EQ(head.header("Content-Length"), "200000");
    const auto not_modified = request(fixture.port(), "GET", "/r", {
        {"If-None-Match", "\"v1\""}, {"Range", "bytes=200000-"},
    }, false);
    CHECK_EQ(not_modified.status, 304);
    CHECK_FALSE(not_modified.has_header("Content-Length"));
    CHECK_EQ(request(fixture.port(), "GET", "/r", {{"If-Match", "\"other\""}}).status, 412);
    const auto unsatisfied = request(fixture.port(), "GET", "/r", {{"Range", "bytes=200000-"}});
    CHECK_EQ(unsatisfied.status, 416);
    CHECK_EQ(unsatisfied.header("Content-Range"), "bytes */200000");
    const auto empty = request(fixture.port(), "GET", "/empty");
    CHECK_EQ(empty.status, 200);
    CHECK_EQ(empty.header("Content-Length"), "0");
    CHECK_EQ(request(fixture.port(), "POST").status, 405);

    REQUIRE(fixture.sink().wait_for(8));
    CHECK_EQ(source->reads.load(), reads);
    const std::lock_guard lock(mutex);
    REQUIRE_EQ(opens.size(), 2);
    CHECK_EQ(opens[0].first, 0);
    CHECK_EQ(opens[0].second, 200000);
    CHECK_EQ(opens[1].first, 10);
    CHECK_EQ(opens[1].second, 150001);
}

TEST_CASE("application can replan after an open failure without leaking the first representation") {
    constexpr uint64_t derivative_length = 100 * 1024 * 1024;
    auto original = std::make_shared<FakeSource>();
    original->data = "original";
    std::atomic<int> derivative_opens{0};
    std::atomic<int> original_opens{0};
    std::atomic<bool> untouched{true};
    RepFixture fixture;
    fixture.server().GET("/r", [&](kale::Context &ctx) -> coke::Task<void> {
        ctx.set_status(202).set_header("Vary", "Origin").body("staged");
        auto derivative = make_metadata("", "\"derivative\"");
        derivative.length = derivative_length;
        derivative.cache_control = "max-age=900";
        derivative.content_disposition = "attachment";
        auto plan = kale::prepare_representation(ctx, std::move(derivative));
        auto open_derivative = [&](kale::RepresentationInterval interval) -> kale::RepresentationReader {
            ++derivative_opens;
            if (interval.offset != derivative_length - 2 || interval.length != 2 ||
                ctx.status_code() != 202 || ctx.resp_body_size() != 6 || ctx.is_replied() ||
                ctx.resp_header("Vary") != "Origin" || ctx.has_resp_header("Content-Range") ||
                ctx.has_resp_header("ETag") || ctx.has_resp_header("Cache-Control")) {
                untouched = false;
            }
            return {};
        };
        kale::RepresentationReader reader;
        if (auto interval = plan.body_interval()) reader = open_derivative(*interval);
        if (!reader) {
            auto metadata = make_metadata(original->data, "\"original\"");
            metadata.cache_control = "no-store";
            plan = kale::prepare_representation(ctx, std::move(metadata));
            if (plan.body_interval()) {
                ++original_opens;
                reader = make_reader(original);
            }
        }
        // The probe body is unrelated to either representation.
        ctx.body(std::string_view{});
        fixture.sink().push(co_await kale::serve_representation(ctx, std::move(plan), std::move(reader)));
    });
    fixture.start();

    const auto suffix = request(fixture.port(), "GET", "/r", {{"Range", "bytes=-2"}});
    CHECK_EQ(suffix.status, 206);
    CHECK_EQ(suffix.header("Content-Range"), "bytes 6-7/8");
    CHECK_EQ(suffix.body, "al");
    CHECK_EQ(suffix.header("ETag"), "\"original\"");
    CHECK_EQ(suffix.header("Cache-Control"), "no-store");
    CHECK_FALSE(suffix.has_header("Content-Disposition"));

    const auto stale = request(fixture.port(), "GET", "/r", {
        {"Range", "bytes=-2"}, {"If-Range", "\"derivative\""},
    });
    CHECK_EQ(stale.status, 200);
    CHECK_FALSE(stale.has_header("Content-Range"));
    CHECK_FALSE(stale.has_header("Content-Disposition"));
    CHECK_EQ(stale.header("ETag"), "\"original\"");
    CHECK_EQ(stale.header("Cache-Control"), "no-store");
    CHECK_EQ(stale.header("Vary"), "Origin");
    CHECK_EQ(stale.body, "original");

    REQUIRE(fixture.sink().wait_for(2));
    CHECK_EQ(derivative_opens.load(), 2);
    CHECK_EQ(original_opens.load(), 2);
    CHECK(untouched.load());
}

TEST_CASE("serving after streaming starts leaves the original response intact") {
    auto source = std::make_shared<FakeSource>();
    source->data = "replacement";
    std::atomic<int> rejected{0};
    RepFixture fixture;
    fixture.server().GET("/r", [&](kale::Context &ctx) -> coke::Task<void> {
        const auto metadata = make_metadata(source->data);
        auto plan = kale::prepare_representation(ctx, metadata);
        ctx.set_status(202).set_header("Content-Length", "8");
        if (!co_await ctx.send_chunk("orig")) co_return;

        try {
            (void)co_await kale::serve_representation(ctx, std::move(plan), make_reader(source));
        } catch (const std::logic_error &) {
            ++rejected;
        }
        try {
            (void)co_await kale::serve_representation(ctx, metadata, make_reader(source));
        } catch (const std::logic_error &) {
            ++rejected;
        }

        if (!co_await ctx.send_chunk("inal")) co_return;
        if (co_await ctx.end_chunk()) fixture.sink().push(kale::RepresentationResult::Completed);
    });
    fixture.start();

    const auto response = request(fixture.port(), "GET");
    CHECK_EQ(response.status, 202);
    CHECK_EQ(response.body, "original");
    CHECK(response.body_complete);
    REQUIRE(fixture.sink().wait_for(1));
    CHECK_EQ(rejected.load(), 2);
    CHECK_EQ(source->reads.load(), 0);
}

TEST_CASE("invalid plans do not read a source or prevent a valid response") {
    auto source = std::make_shared<FakeSource>();
    source->data = "selected";
    std::atomic<int> rejected{0};
    std::atomic<int> reads_before_serving{-1};
    RepFixture fixture;
    fixture.server().GET("/r", [&](kale::Context &ctx) -> coke::Task<void> {
        auto original = kale::prepare_representation(ctx, make_metadata(source->data));
        auto valid = std::move(original);
        try {
            (void)co_await kale::serve_representation(ctx, std::move(original), make_reader(source));
        } catch (const std::logic_error &) {
            ++rejected;
        }

        // A separate Context over the live task must not be accepted as the plan's origin.
        kale::Context other{kale::ServerContext(ctx.coke_context().get_task())};
        auto wrong = kale::prepare_representation(ctx, make_metadata(source->data, "\"wrong\""));
        try {
            (void)co_await kale::serve_representation(other, std::move(wrong), make_reader(source));
        } catch (const std::logic_error &) {
            ++rejected;
        }

        reads_before_serving = source->reads.load();
        fixture.sink().push(co_await kale::serve_representation(ctx, std::move(valid), make_reader(source)));
    });
    fixture.start();

    const auto response = request(fixture.port(), "GET");
    CHECK_EQ(response.status, 200);
    CHECK_EQ(response.header("ETag"), "\"v1\"");
    CHECK_EQ(response.body, "selected");
    REQUIRE(fixture.sink().wait_for(1));
    CHECK_EQ(rejected.load(), 2);
    CHECK_EQ(reads_before_serving.load(), 0);
}

} // TEST_SUITE("representation")
