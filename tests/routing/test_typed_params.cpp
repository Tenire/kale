#include "doctest/doctest.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <charconv>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "kale/core/context.h"
#include "kale/core/error_response.h"
#include "kale/core/http_error.h"
#include "kale/core/http_server.h"
#include "kale/core/http_status.h"
#include "kale/core/http_util.h"
#include "kale/core/logger.h"

namespace {

template <typename T>
void expect_value(std::string_view raw, T expected) {
    const std::optional<T> parsed = kale::parse_param<T>(raw);
    REQUIRE_MESSAGE(parsed.has_value(), "expected parse to succeed for '", std::string(raw), "'");
    CHECK_MESSAGE(*parsed == expected, "value mismatch for '", std::string(raw), "'");
}

template <typename T>
void expect_reject(std::string_view raw) {
    CHECK_MESSAGE(!kale::parse_param<T>(raw).has_value(),
                  "expected parse to fail for '", std::string(raw), "'");
}

struct RawResponse {
    int status_code{0};
    std::string body;
    std::map<std::string, std::string, kale::CaseInsensitiveLess> headers;
};

RawResponse send_raw_request(unsigned short port,
                             std::string_view raw_path,
                             const std::vector<std::pair<std::string, std::string>> &extra_headers = {}) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return {};
    }

    struct timeval tv{.tv_sec = 3, .tv_usec = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);

    if (::connect(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof(sin)) != 0) {
        ::close(fd);
        return {};
    }

    std::string req = "GET ";
    req.append(raw_path);
    req.append(" HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (const auto &[name, value] : extra_headers) {
        req.append(name);
        req.append(": ");
        req.append(value);
        req.append("\r\n");
    }
    req.append("\r\n");

    ssize_t sent = ::send(fd, req.data(), req.size(), 0);
    if (sent != static_cast<ssize_t>(req.size())) {
        ::close(fd);
        return {};
    }

    std::string resp_data;
    char buf[1024];
    ssize_t n = 0;
    while ((n = ::recv(fd, buf, sizeof(buf), 0)) > 0) {
        resp_data.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);

    RawResponse res;
    const auto first_space = resp_data.find(' ');
    if (first_space != std::string::npos && first_space + 4 <= resp_data.size()) {
        std::from_chars(resp_data.data() + first_space + 1,
                        resp_data.data() + first_space + 4,
                        res.status_code);
    }

    auto header_end = resp_data.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        return res;
    }

    std::string_view head(resp_data.data(), header_end);
    size_t line_start = head.find("\r\n");
    while (line_start != std::string_view::npos) {
        line_start += 2;
        if (line_start >= head.size()) break;
        const size_t line_end = head.find("\r\n", line_start);
        const std::string_view line = head.substr(
            line_start, (line_end == std::string_view::npos ? head.size() : line_end) - line_start);
        const size_t colon = line.find(':');
        if (colon != std::string_view::npos) {
            std::string_view name = line.substr(0, colon);
            std::string_view value = line.substr(colon + 1);
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                value.remove_prefix(1);
            }
            res.headers.emplace(std::string(name), std::string(value));
        }
        if (line_end == std::string_view::npos) break;
        line_start = line_end;
    }

    std::string raw_body = resp_data.substr(header_end + 4);
    auto te = res.headers.find("Transfer-Encoding");
    if (te != res.headers.end() && kale::case_insensitive_equal(te->second, "chunked")) {
        std::string decoded;
        size_t pos = 0;
        while (pos < raw_body.size()) {
            auto crlf = raw_body.find("\r\n", pos);
            if (crlf == std::string::npos) break;
            size_t chunk_size = 0;
            const std::string hex_str = raw_body.substr(pos, crlf - pos);
            auto [ptr, ec] = std::from_chars(hex_str.data(), hex_str.data() + hex_str.size(), chunk_size, 16);
            if (ec != std::errc{} || ptr != hex_str.data() + hex_str.size() || chunk_size == 0) break;
            pos = crlf + 2;
            if (pos + chunk_size > raw_body.size()) break;
            decoded.append(raw_body.substr(pos, chunk_size));
            pos += chunk_size + 2;
        }
        res.body = std::move(decoded);
    } else {
        res.body = std::move(raw_body);
    }
    return res;
}

class TestServer {
public:
    explicit TestServer(kale::HttpServerParams params = {}) : server_(std::move(params)) {
        server_.set_logger(kale::Logger::off());
        REQUIRE_EQ(server_.start("127.0.0.1", 0), 0);
        port_ = static_cast<unsigned short>(server_.listen_port());
        REQUIRE_GT(port_, 0);
    }
    ~TestServer() { server_.stop(); }

    TestServer(const TestServer &) = delete;
    TestServer &operator=(const TestServer &) = delete;

    kale::HttpServer *operator->() noexcept { return &server_; }

    RawResponse get(std::string_view path,
                    const std::vector<std::pair<std::string, std::string>> &headers = {}) const {
        return send_raw_request(port_, path, headers);
    }

private:
    kale::HttpServer server_;
    unsigned short port_{0};
};

kale::HttpServerParams json_error_params() {
    kale::HttpServerParams params;
    params.set_error_formatter(kale::standard_json_error_formatter);
    return params;
}

} // namespace

TEST_SUITE("typed_params") {

TEST_CASE("parse_param: signed integers accept whole base-10 tokens and boundaries") {
    expect_value<int>("0", 0);
    expect_value<int>("42", 42);
    expect_value<int>("-7", -7);
    expect_value<int>("007", 7);
    expect_value<int>("2147483647", std::numeric_limits<int>::max());
    expect_value<int>("-2147483648", std::numeric_limits<int>::min());
    expect_value<int64_t>("-9223372036854775808", std::numeric_limits<int64_t>::min());
    expect_value<int64_t>("9223372036854775807", std::numeric_limits<int64_t>::max());
    expect_value<int16_t>("-128", static_cast<int16_t>(-128));
    expect_value<int16_t>("127", static_cast<int16_t>(127));

    expect_reject<int>("");
    expect_reject<int>(" 5");
    expect_reject<int>("5 ");
    expect_reject<int>("5x");
    expect_reject<int>("+5");
    expect_reject<int>("-");
    expect_reject<int>("12.0");
    expect_reject<int>("2147483648");
    expect_reject<int>("-2147483649");
    expect_reject<int64_t>("9223372036854775808");
    expect_reject<int16_t>("32768");
}

TEST_CASE("parse_param: unsigned integers reject negatives, signs, and overflow") {
    expect_value<unsigned>("0", 0u);
    expect_value<unsigned>("4294967295", std::numeric_limits<unsigned>::max());
    expect_value<uint64_t>("18446744073709551615", std::numeric_limits<uint64_t>::max());
    expect_value<uint16_t>("65535", static_cast<uint16_t>(65535));

    expect_reject<unsigned>("-1");
    expect_reject<unsigned>("+1");
    expect_reject<unsigned>("4294967296");
    expect_reject<uint64_t>("18446744073709551616");
    expect_reject<uint16_t>("65536");
    expect_reject<unsigned>("");
}

TEST_CASE("parse_param: floating point accepts finite whole tokens only") {
    expect_value<double>("1.5", 1.5);
    expect_value<double>("-2.25", -2.25);
    expect_value<double>("1e3", 1000.0);
    expect_value<double>("0", 0.0);
    expect_value<double>("-0.0", -0.0);
    expect_value<float>("0.5", 0.5f);

    expect_reject<double>("");
    expect_reject<double>("nan");
    expect_reject<double>("NaN");
    expect_reject<double>("-nan");
    expect_reject<double>("inf");
    expect_reject<double>("-inf");
    expect_reject<double>("Infinity");
    expect_reject<double>("1e400");
    expect_reject<double>("1.5x");
    expect_reject<double>(" 1.5");
    expect_reject<double>("1.5 ");
    expect_reject<double>("0x1p3");
}

TEST_CASE("parse_param: bool accepts exactly the four canonical literals") {
    expect_value<bool>("true", true);
    expect_value<bool>("1", true);
    expect_value<bool>("false", false);
    expect_value<bool>("0", false);

    expect_reject<bool>("");
    expect_reject<bool>("TRUE");
    expect_reject<bool>("True");
    expect_reject<bool>("yes");
    expect_reject<bool>("on");
    expect_reject<bool>("2");
    expect_reject<bool>("true ");
}

TEST_CASE("ParamScalar admits arithmetic scalars and rejects bool-adjacent string/char types") {
    static_assert(kale::ParamScalar<bool>);
    static_assert(kale::ParamScalar<int>);
    static_assert(kale::ParamScalar<uint64_t>);
    static_assert(kale::ParamScalar<float>);
    static_assert(kale::ParamScalar<double>);

    static_assert(!kale::ParamScalar<char>);
    static_assert(!kale::ParamScalar<signed char>);
    static_assert(!kale::ParamScalar<unsigned char>);
    static_assert(!kale::ParamScalar<wchar_t>);
    static_assert(!kale::ParamScalar<std::string>);
    static_assert(!kale::ParamScalar<std::string_view>);
}

TEST_CASE("is_valid_status_code accepts HttpStatus in constant expressions") {
    static_assert(kale::is_valid_status_code(kale::HttpStatus::OK));
    static_assert(kale::is_valid_status_code(kale::HttpStatus::Continue));
    static_assert(kale::is_valid_status_code(static_cast<kale::HttpStatus>(999)));
    static_assert(!kale::is_valid_status_code(static_cast<kale::HttpStatus>(99)));
    static_assert(!kale::is_valid_status_code(static_cast<kale::HttpStatus>(1000)));

    CHECK(kale::is_valid_status_code(kale::to_status_code(kale::HttpStatus::NotFound)));
    CHECK_FALSE(kale::is_valid_status_code(0));
}

TEST_CASE("Context query_as: missing vs empty vs invalid semantics") {
    TestServer server(json_error_params());
    server->GET("/as/query", [](kale::Context &ctx) {
        const auto page = ctx.query_as<int>("page");
        const int limit = ctx.query_as<int>("limit", 25);
        const int missing = ctx.query_as<int>("missing", -1);
        const bool verbose = ctx.query_as<bool>("verbose", false);
        std::string body = "page=";
        body += page ? std::to_string(*page) : "none";
        body += ";limit=" + std::to_string(limit);
        body += ";missing=" + std::to_string(missing);
        body += ";verbose=" + std::string(verbose ? "1" : "0");
        ctx.string(body);
    });
    server->GET("/as/unsigned", [](kale::Context &ctx) {
        const auto count = ctx.query_as<uint32_t>("count");
        ctx.string("count=" + (count ? std::to_string(*count) : std::string("none")));
    });
    server->GET("/as/float", [](kale::Context &ctx) {
        const double ratio = ctx.query_as<double>("ratio", 1.0);
        ctx.string("ratio=" + std::to_string(ratio));
    });

    SUBCASE("absent values yield nullopt and defaults") {
        const RawResponse res = server.get("/as/query");
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "page=none;limit=25;missing=-1;verbose=0");
    }

    SUBCASE("present values parse into their declared types") {
        const RawResponse res = server.get("/as/query?page=42&limit=5&verbose=1");
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "page=42;limit=5;missing=-1;verbose=1");
    }

    SUBCASE("present but empty value is invalid, not absent") {
        const RawResponse res = server.get("/as/query?page=");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"error_code\":\"BAD_REQUEST\"") != std::string::npos);
        CHECK(res.body.find("\"message\":\"Invalid query parameter: page\"") != std::string::npos);
        CHECK(res.body.find("\"details\":{\"page\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("trailing garbage is invalid") {
        const RawResponse res = server.get("/as/query?page=12x");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"details\":{\"page\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("default overload still throws for present invalid input") {
        const RawResponse res = server.get("/as/query?limit=abc");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"details\":{\"limit\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("negative for unsigned is invalid") {
        const RawResponse res = server.get("/as/unsigned?count=-1");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"details\":{\"count\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("unsigned maximum round-trips") {
        const RawResponse res = server.get("/as/unsigned?count=4294967295");
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "count=4294967295");
    }

    SUBCASE("NaN is invalid for floating point") {
        const RawResponse res = server.get("/as/float?ratio=nan");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"details\":{\"ratio\":\"invalid value\"}") != std::string::npos);
    }
}

TEST_CASE("Context param_as and header_as: presence, defaults, and invalid diagnostics") {
    TestServer server(json_error_params());
    server->GET("/as/param/:id", [](kale::Context &ctx) {
        const auto id = ctx.param_as<int>("id");
        const uint64_t fallback = ctx.param_as<uint64_t>("missing", 9);
        ctx.string("id=" + (id ? std::to_string(*id) : std::string("none")) +
                   ";fallback=" + std::to_string(fallback) +
                   ";borrowed=" + std::string(ctx.param("id")));
    });
    server->GET("/as/header", [](kale::Context &ctx) {
        const int count = ctx.header_as<int>("X-Count", -5);
        const bool flag = ctx.header_as<bool>("X-Flag", false);
        const auto page = ctx.header_as<uint32_t>("X-Page");
        ctx.string("count=" + std::to_string(count) +
                   ";flag=" + std::string(flag ? "1" : "0") +
                   ";page=" + (page ? std::to_string(*page) : std::string("none")));
    });
    server->GET("/as/header-invalid", [](kale::Context &ctx) {
        const int count = ctx.header_as<int>("X-Count", 0);
        ctx.string("count=" + std::to_string(count));
    });

    SUBCASE("path parameter parses and preserves borrow semantics") {
        const RawResponse res = server.get("/as/param/99");
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "id=99;fallback=9;borrowed=99");
    }

    SUBCASE("invalid path parameter reports invalid_path_param") {
        const RawResponse res = server.get("/as/param/abc");
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"error_code\":\"BAD_REQUEST\"") != std::string::npos);
        CHECK(res.body.find("\"message\":\"Invalid path parameter: id\"") != std::string::npos);
        CHECK(res.body.find("\"details\":{\"id\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("absent headers keep defaults; present headers parse") {
        RawResponse res = server.get("/as/header");
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "count=-5;flag=0;page=none");

        res = server.get("/as/header", {{"X-Count", "7"}, {"X-Flag", "true"}, {"X-Page", "12"}});
        REQUIRE_EQ(res.status_code, 200);
        CHECK_EQ(res.body, "count=7;flag=1;page=12");
    }

    SUBCASE("invalid header value is 400 with invalid_header diagnostic") {
        const RawResponse res = server.get("/as/header-invalid", {{"X-Count", "seven"}});
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"message\":\"Invalid header: X-Count\"") != std::string::npos);
        CHECK(res.body.find("\"details\":{\"X-Count\":\"invalid value\"}") != std::string::npos);
    }

    SUBCASE("present but empty header is invalid") {
        const RawResponse res = server.get("/as/header-invalid", {{"X-Count", ""}});
        REQUIRE_EQ(res.status_code, 400);
        CHECK(res.body.find("\"details\":{\"X-Count\":\"invalid value\"}") != std::string::npos);
    }
}

TEST_CASE("Typed extraction diagnostics expose source, reason, and details to ErrorPolicy") {
    struct Captured {
        int status_code{0};
        std::string error_code;
        std::string source;
        std::string reason;
        std::string message;
        std::map<std::string, std::string, std::less<>> details;
    } captured;

    kale::HttpServerParams params = json_error_params();
    kale::ErrorPolicy policy;
    policy.on_error = [&captured](const kale::Context &, const kale::ErrorEvent &event) {
        captured.status_code = event.status_code;
        captured.error_code = std::string(event.error_code);
        captured.source = std::string(event.source);
        captured.reason = std::string(event.reason);
        captured.message = std::string(event.message);
        captured.details.clear();
        if (event.details != nullptr) {
            for (const auto &[key, value] : *event.details) {
                captured.details.emplace(key, value);
            }
        }
    };
    params.set_error_policy(policy);

    TestServer server(std::move(params));
    server->GET("/diag", [](kale::Context &ctx) {
        (void)ctx.query_as<int>("page");
        ctx.string("unreachable");
    });

    const RawResponse res = server.get("/diag?page=oops");
    REQUIRE_EQ(res.status_code, 400);
    CHECK_EQ(captured.status_code, 400);
    CHECK_EQ(captured.error_code, "BAD_REQUEST");
    CHECK_EQ(captured.source, "param_parse");
    CHECK_EQ(captured.reason, "invalid_query");
    CHECK_EQ(captured.message, "Invalid query parameter: page");
    REQUIRE_EQ(captured.details.count("page"), 1u);
    CHECK_EQ(captured.details.at("page"), "invalid value");
}

TEST_CASE("Context::redirect supports int and HttpStatus overloads without ambiguity") {
    TestServer server;
    server->GET("/redirect/default", [](kale::Context &ctx) {
        ctx.redirect("/target");
    });
    server->GET("/redirect/status", [](kale::Context &ctx) {
        ctx.redirect("/target", kale::HttpStatus::SeeOther);
    });
    server->GET("/redirect/int", [](kale::Context &ctx) {
        ctx.redirect("/target", 308);
    });

    SUBCASE("default keeps 302 Found") {
        const RawResponse res = server.get("/redirect/default");
        REQUIRE_EQ(res.status_code, 302);
        REQUIRE(res.headers.count("Location") == 1u);
        CHECK_EQ(res.headers.at("Location"), "/target");
    }

    SUBCASE("HttpStatus overload carries the enum value") {
        const RawResponse res = server.get("/redirect/status");
        REQUIRE_EQ(res.status_code, 303);
        REQUIRE(res.headers.count("Location") == 1u);
        CHECK_EQ(res.headers.at("Location"), "/target");
    }

    SUBCASE("int overload remains available") {
        const RawResponse res = server.get("/redirect/int");
        REQUIRE_EQ(res.status_code, 308);
        REQUIRE(res.headers.count("Location") == 1u);
        CHECK_EQ(res.headers.at("Location"), "/target");
    }
}

} // TEST_SUITE("typed_params")
