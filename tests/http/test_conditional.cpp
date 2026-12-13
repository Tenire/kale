#include "doctest/doctest.h"

#include <cstdlib>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "coke/http/http_client.h"
#include "coke/task.h"
#include "coke/wait.h"
#include "kale/core/context.h"
#include "kale/core/http_server.h"
#include "kale/core/http_status.h"
#include "kale/http/conditional.h"
#include "workflow/HttpUtil.h"
#include "workflow/WFTaskFactory.h"

namespace {

std::time_t make_utc_time(int year, int mon, int mday, int hour, int min, int sec) {
    std::tm tm{};
    tm.tm_year = year - 1900;
    tm.tm_mon = mon - 1;
    tm.tm_mday = mday;
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    return timegm(&tm);
}

struct HttpResponse {
    int state{-1};
    int status{0};
    std::string body;
    std::map<std::string, std::string, std::less<>> headers;

    bool has_header(std::string_view name) const {
        return headers.find(name) != headers.end();
    }

    std::string header(std::string_view name) const {
        auto it = headers.find(name);
        return it != headers.end() ? it->second : "";
    }
};

coke::Task<HttpResponse> http_request(
    std::string url,
    std::string method = "GET",
    std::map<std::string, std::string> req_headers = {}
) {
    auto *task = WFTaskFactory::create_http_task(url, 0, 0, nullptr);
    task->get_req()->set_method(method);
    task->get_req()->add_header_pair("Connection", "close");
    for (const auto &[k, v] : req_headers) {
        task->get_req()->add_header_pair(k, v);
    }
    auto result = co_await coke::HttpAwaiter(task);
    HttpResponse res;
    res.state = result.state;
    if (result.state != 0) co_return res;

    if (const char *status_str = result.resp.get_status_code()) {
        res.status = std::atoi(status_str);
    }
    if (result.resp.is_chunked()) {
        res.body = protocol::HttpUtil::decode_chunked_body(&result.resp);
    } else {
        const void *body_ptr = nullptr;
        size_t body_len = 0;
        result.resp.get_parsed_body(&body_ptr, &body_len);
        if (body_ptr && body_len > 0) {
            res.body.assign(static_cast<const char *>(body_ptr), body_len);
        }
    }
    protocol::HttpHeaderCursor cursor(&result.resp);
    std::string name, val;
    while (cursor.next(name, val)) {
        res.headers[name] = val;
    }
    co_return res;
}

// Sends a raw HTTP/1.1 request over TCP so the exact wire framing is observable.
std::string raw_http_exchange(unsigned short port, std::string_view request) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE_GE(fd, 0);

    struct timeval tv{.tv_sec = 3, .tv_usec = 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
    const int rc = ::connect(fd, reinterpret_cast<struct sockaddr *>(&sin), sizeof(sin));
    REQUIRE_EQ(rc, 0);

    size_t sent = 0;
    while (sent < request.size()) {
        const ssize_t n = ::send(fd, request.data() + sent, request.size() - sent, 0);
        REQUIRE_GT(n, 0);
        sent += static_cast<size_t>(n);
    }

    std::string response;
    char buf[2048];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        response.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return response;
}

class TestConditionalServer {
public:
    ~TestConditionalServer() {
        if (server_.is_running()) {
            server_.stop();
        }
    }

    void start() {
        REQUIRE_EQ(server_.start("127.0.0.1", 0), 0);
        base_url_ = "http://127.0.0.1:" + std::to_string(server_.listen_port());
    }

    HttpResponse request(std::string method, std::string path, std::map<std::string, std::string> hdrs = {}) {
        return coke::sync_wait(http_request(base_url_ + path, std::move(method), std::move(hdrs)));
    }

    unsigned short port() { return server_.listen_port(); }

    kale::HttpServer &server() { return server_; }

private:
    kale::HttpServer server_;
    std::string base_url_;
};

} // namespace

TEST_SUITE("conditional") {

TEST_CASE("ETag strong and weak comparison per RFC 9110 §8.8.3") {
    SUBCASE("Strong comparison matches identical valid strong tags") {
        CHECK(kale::etag_strong_match("\"abc\"", "\"abc\""));
        CHECK(kale::etag_strong_match("\"\"", "\"\""));
        CHECK(kale::etag_strong_match("\"!#$%&'*+-.^_`|~\"", "\"!#$%&'*+-.^_`|~\""));
        CHECK(kale::etag_strong_match("\"\x80\xff\"", "\"\x80\xff\""));
        CHECK_FALSE(kale::etag_strong_match("\"abc\"", "\"def\""));
    }

    SUBCASE("Strong comparison rejects weak tags") {
        CHECK_FALSE(kale::etag_strong_match("W/\"abc\"", "\"abc\""));
        CHECK_FALSE(kale::etag_strong_match("\"abc\"", "W/\"abc\""));
        CHECK_FALSE(kale::etag_strong_match("W/\"abc\"", "W/\"abc\""));
    }

    SUBCASE("Weak comparison ignores W/ weakness indicator") {
        CHECK(kale::etag_weak_match("\"abc\"", "\"abc\""));
        CHECK(kale::etag_weak_match("W/\"abc\"", "\"abc\""));
        CHECK(kale::etag_weak_match("\"abc\"", "W/\"abc\""));
        CHECK(kale::etag_weak_match("W/\"abc\"", "W/\"abc\""));
        CHECK(kale::etag_weak_match("W/\"\"", "\"\""));
        CHECK_FALSE(kale::etag_weak_match("W/\"abc\"", "W/\"def\""));
    }

    SUBCASE("Case-sensitive W/ rejects lowercase w/") {
        CHECK_FALSE(kale::etag_strong_match("w/\"abc\"", "w/\"abc\""));
        CHECK_FALSE(kale::etag_weak_match("w/\"abc\"", "\"abc\""));
        CHECK_FALSE(kale::etag_weak_match("\"abc\"", "w/\"abc\""));
        CHECK_FALSE(kale::etag_weak_match("w/\"abc\"", "W/\"abc\""));
        CHECK_FALSE(kale::etag_weak_match("w/\"abc\"", "w/\"abc\""));
    }

    SUBCASE("Malformed, unquoted, embedded-quote, and CTL tags are rejected") {
        for (std::string_view bad : {
                 std::string_view(""),
                 std::string_view("\""),
                 std::string_view("abc"),
                 std::string_view("\"abc"),
                 std::string_view("abc\""),
                 std::string_view("W/abc"),
                 std::string_view("W/\""),
                 std::string_view("\"a\"b\""),
                 std::string_view("\"a b\""),
                 std::string_view("\"a\nb\""),
                 std::string_view("\"a\rb\""),
                 std::string_view("\"a\tb\""),
                 std::string_view("\"a\x7f" "b\"")}) {
            CHECK_FALSE(kale::etag_strong_match(bad, bad));
            CHECK_FALSE(kale::etag_weak_match(bad, bad));
            CHECK_FALSE(kale::etag_weak_match(bad, "\"abc\""));
        }
    }
}

TEST_CASE("If-Match and If-None-Match evaluation") {
    using kale::RepresentationPresence;

    SUBCASE("If-Match strong list matching and commas inside quotes") {
        CHECK(kale::evaluate_if_match("\"a\", \"b\", \"c\"", "\"b\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_match("\"a,b\", \"c\"", "\"a,b\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_match("\"a,b\", \"c\"", "\"a\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_match("W/\"a\", \"b\"", "\"a\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_match("\"a\"", "W/\"a\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_match(" , , w/\"a\" , \"a\" , ", "\"a\"", RepresentationPresence::Present));
    }

    SUBCASE("If-Match wildcard * matches representation existence independent of ETag") {
        CHECK(kale::evaluate_if_match("*", "\"abc\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_match(" \t * \t ", "W/\"abc\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_match("*", "", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_match("*", "unquoted", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_match("*", "", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_match("*", "\"abc\"", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_match("*foo", "\"abc\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_match("*, \"other\"", "\"abc\"", RepresentationPresence::Present));
    }

    SUBCASE("If-Match entity-tags never match a missing representation") {
        CHECK_FALSE(kale::evaluate_if_match("\"abc\"", "\"abc\"", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_match("\"a\", \"b\"", "\"b\"", RepresentationPresence::Missing));
    }

    SUBCASE("If-None-Match weak list matching and commas inside quotes") {
        CHECK(kale::evaluate_if_none_match("\"a\", W/\"b\"", "\"b\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_none_match("W/\"a,b\", \"c,d\"", "\"a,b\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_none_match("\"c,d\"", "W/\"c,d\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("w/\"a\"", "\"a\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("w/\"a\", w/\"a\"", "\"a\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_none_match("w/\"a\", W/\"a\"", "\"a\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("", "\"a\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("   ", "\"a\"", RepresentationPresence::Present));
    }

    SUBCASE("If-None-Match wildcard * matches only an existing representation") {
        CHECK(kale::evaluate_if_none_match("*", "\"abc\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_none_match(" \t*\t ", "W/\"abc\"", RepresentationPresence::Present));
        CHECK(kale::evaluate_if_none_match("*", "", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("*", "\"abc\"", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_none_match("*", "", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_none_match("*foo", "\"abc\"", RepresentationPresence::Present));
        CHECK_FALSE(kale::evaluate_if_none_match("*, \"other\"", "\"abc\"", RepresentationPresence::Present));
    }

    SUBCASE("If-None-Match entity-tags never match a missing representation") {
        CHECK_FALSE(kale::evaluate_if_none_match("\"abc\"", "\"abc\"", RepresentationPresence::Missing));
        CHECK_FALSE(kale::evaluate_if_none_match("W/\"abc\"", "\"abc\"", RepresentationPresence::Missing));
    }
}

TEST_CASE("HTTP-date parsing, formatting, and date preconditions") {
    const std::time_t ref_time = make_utc_time(1994, 11, 6, 8, 49, 37);

    SUBCASE("All three RFC 9110 §5.6.7 formats parse to identical epoch") {
        auto imf = kale::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT");
        REQUIRE(imf.has_value());
        CHECK_EQ(*imf, ref_time);

        auto rfc850 = kale::parse_http_date("Sunday, 06-Nov-94 08:49:37 GMT");
        REQUIRE(rfc850.has_value());
        CHECK_EQ(*rfc850, ref_time);

        auto asctime = kale::parse_http_date("Sun Nov  6 08:49:37 1994");
        REQUIRE(asctime.has_value());
        CHECK_EQ(*asctime, ref_time);

        auto ows = kale::parse_http_date(" \t Sun, 06 Nov 1994 08:49:37 GMT \t ");
        REQUIRE(ows.has_value());
        CHECK_EQ(*ows, ref_time);
    }

    SUBCASE("Malformed and trailing-garbage dates are rejected") {
        CHECK_FALSE(kale::parse_http_date("").has_value());
        CHECK_FALSE(kale::parse_http_date("not-a-date").has_value());
        CHECK_FALSE(kale::parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT extra").has_value());
        CHECK_FALSE(kale::parse_http_date(std::string(80, 'a')).has_value());
    }

    SUBCASE("format_http_date produces IMF-fixdate and round-trips") {
        const std::string formatted = kale::format_http_date(ref_time);
        CHECK_EQ(formatted, "Sun, 06 Nov 1994 08:49:37 GMT");
        auto parsed = kale::parse_http_date(formatted);
        REQUIRE(parsed.has_value());
        CHECK_EQ(*parsed, ref_time);
    }

    SUBCASE("If-Modified-Since and If-Unmodified-Since comparisons") {
        const std::string header = "Sun, 06 Nov 1994 08:49:37 GMT";
        CHECK_FALSE(kale::evaluate_if_modified_since(header, ref_time));
        CHECK_FALSE(kale::evaluate_if_modified_since(header, ref_time - 1));
        CHECK(kale::evaluate_if_modified_since(header, ref_time + 1));
        CHECK(kale::evaluate_if_modified_since("invalid-date", ref_time));

        CHECK(kale::evaluate_if_unmodified_since(header, ref_time));
        CHECK(kale::evaluate_if_unmodified_since(header, ref_time - 1));
        CHECK_FALSE(kale::evaluate_if_unmodified_since(header, ref_time + 1));
        CHECK(kale::evaluate_if_unmodified_since("invalid-date", ref_time));
    }
}

TEST_CASE("RFC 9110 §13.2.2 evaluate_preconditions precedence and reply_not_modified") {
    const std::string etag = "\"v1\"";
    const std::time_t mtime = make_utc_time(2025, 6, 15, 12, 0, 0);
    const std::string past_date = "Sun, 15 Jun 2025 11:00:00 GMT";
    const std::string same_date = "Sun, 15 Jun 2025 12:00:00 GMT";
    const std::string future_date = "Sun, 15 Jun 2025 13:00:00 GMT";

    TestConditionalServer srv;

    auto make_handler = [etag, mtime](bool with_mtime) {
        return [etag, mtime, with_mtime](kale::Context &ctx) -> coke::Task<void> {
            std::optional<std::time_t> lm = with_mtime ? std::optional<std::time_t>(mtime) : std::nullopt;
            const auto res = kale::evaluate_preconditions(
                ctx, etag, kale::RepresentationPresence::Present, lm);
            if (res == kale::ConditionalResult::PreconditionFailed) {
                ctx.set_status(412).string("Precondition Failed");
                co_return;
            }
            if (res == kale::ConditionalResult::NotModified) {
                // Pre-populate stale body and framing headers to verify reply_not_modified cleans them.
                ctx.set_header("Content-Encoding", "gzip");
                ctx.set_header("Transfer-Encoding", "chunked");
                ctx.set_header("Content-Range", "bytes 0-3/10");
                ctx.body("stale-body");
                kale::reply_not_modified(ctx, etag, lm, "public, max-age=60", "Accept-Encoding");
                co_return;
            }
            ctx.set_status(kale::HttpStatus::OK)
               .set_header("ETag", etag)
               .string("fresh-body");
            co_return;
        };
    };

    srv.server().GET("/item", make_handler(true));
    srv.server().HEAD("/item", make_handler(true));
    srv.server().PUT("/item", make_handler(true));
    srv.server().GET("/item-no-lm", make_handler(false));
    srv.server().PUT("/item-no-lm", make_handler(false));
    auto missing_handler = [](kale::Context &ctx) -> coke::Task<void> {
        const auto res = kale::evaluate_preconditions(
            ctx, "", kale::RepresentationPresence::Missing);
        if (res == kale::ConditionalResult::PreconditionFailed) {
            ctx.set_status(412).string("Precondition Failed");
            co_return;
        }
        ctx.set_status(kale::HttpStatus::OK).string("created-representation");
        co_return;
    };
    srv.server().GET("/missing", missing_handler);
    srv.server().PUT("/missing", missing_handler);
    srv.server().GET("/item-304-explicit", [etag](kale::Context &ctx) {
        // A caller may supply a 304 Content-Length that describes the would-be 200 body.
        ctx.set_status(kale::HttpStatus::NotModified);
        ctx.set_header("ETag", etag);
        ctx.set_header("Content-Length", "10");
    });
    srv.start();

    SUBCASE("Step 1: If-Match mismatch yields 412 regardless of If-None-Match or method") {
        auto r_get = srv.request("GET", "/item", {{"If-Match", "\"wrong\""}, {"If-None-Match", etag}});
        CHECK_EQ(r_get.status, 412);

        auto r_put = srv.request("PUT", "/item", {{"If-Match", "\"wrong\""}});
        CHECK_EQ(r_put.status, 412);
    }

    SUBCASE("Step 1 suppresses Step 2: valid If-Match ignores failing If-Unmodified-Since") {
        auto r_get = srv.request("GET", "/item", {
            {"If-Match", etag},
            {"If-Unmodified-Since", past_date}
        });
        CHECK_EQ(r_get.status, 200);
        CHECK_EQ(r_get.body, "fresh-body");
    }

    SUBCASE("Step 2: If-Unmodified-Since fails with 412 when If-Match absent") {
        auto r_fail = srv.request("PUT", "/item", {{"If-Unmodified-Since", past_date}});
        CHECK_EQ(r_fail.status, 412);

        auto r_ok = srv.request("PUT", "/item", {{"If-Unmodified-Since", same_date}});
        CHECK_EQ(r_ok.status, 200);

        auto r_no_lm = srv.request("PUT", "/item-no-lm", {{"If-Unmodified-Since", past_date}});
        CHECK_EQ(r_no_lm.status, 200);
    }

    SUBCASE("Step 3: If-None-Match match yields 304 for GET/HEAD and 412 for PUT") {
        auto r_get = srv.request("GET", "/item", {{"If-None-Match", "W/" + etag}});
        CHECK_EQ(r_get.status, 304);
        CHECK_EQ(r_get.body, "");
        CHECK_EQ(r_get.header("ETag"), etag);
        CHECK_EQ(r_get.header("Last-Modified"), same_date);
        CHECK_EQ(r_get.header("Cache-Control"), "public, max-age=60");
        CHECK_EQ(r_get.header("Vary"), "Accept-Encoding");
        CHECK_FALSE(r_get.has_header("Content-Length"));
        CHECK_FALSE(r_get.has_header("Content-Encoding"));
        CHECK_FALSE(r_get.has_header("Transfer-Encoding"));
        CHECK_FALSE(r_get.has_header("Content-Range"));

        auto r_head = srv.request("HEAD", "/item", {{"If-None-Match", etag}});
        CHECK_EQ(r_head.status, 304);
        CHECK_EQ(r_head.body, "");

        auto r_put = srv.request("PUT", "/item", {{"If-None-Match", etag}});
        CHECK_EQ(r_put.status, 412);
    }

    SUBCASE("Wildcard preconditions on a missing representation depend on existence, not ETag") {
        auto r_if_match = srv.request("GET", "/missing", {{"If-Match", "*"}});
        CHECK_EQ(r_if_match.status, 412);

        auto r_if_none_match = srv.request("GET", "/missing", {{"If-None-Match", "*"}});
        CHECK_EQ(r_if_none_match.status, 200);
        CHECK_EQ(r_if_none_match.body, "created-representation");

        auto r_put = srv.request("PUT", "/missing", {{"If-None-Match", "*"}});
        CHECK_EQ(r_put.status, 200);
    }

    SUBCASE("Wire framing: 304 carries no Content-Length while explicit lengths survive") {
        const std::string response = raw_http_exchange(
            srv.port(),
            "GET /item HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "If-None-Match: " + etag + "\r\n"
            "Connection: close\r\n\r\n");
        CHECK(response.starts_with("HTTP/1.1 304 Not Modified\r\n"));
        CHECK_EQ(response.find("Content-Length"), std::string::npos);
        CHECK_NE(response.find("ETag: " + etag), std::string::npos);

        const std::string explicit_length = raw_http_exchange(
            srv.port(),
            "GET /item-304-explicit HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Connection: close\r\n\r\n");
        CHECK(explicit_length.starts_with("HTTP/1.1 304 Not Modified\r\n"));
        CHECK_NE(explicit_length.find("Content-Length: 10"), std::string::npos);
    }

    SUBCASE("Step 3 suppresses Step 4: non-matching If-None-Match ignores If-Modified-Since") {
        auto r_get = srv.request("GET", "/item", {
            {"If-None-Match", "\"v0\""},
            {"If-Modified-Since", future_date}
        });
        CHECK_EQ(r_get.status, 200);
        CHECK_EQ(r_get.body, "fresh-body");
    }

    SUBCASE("Step 4: If-Modified-Since applies to GET/HEAD only when If-None-Match absent") {
        auto r_get_304 = srv.request("GET", "/item", {{"If-Modified-Since", same_date}});
        CHECK_EQ(r_get_304.status, 304);

        auto r_head_304 = srv.request("HEAD", "/item", {{"If-Modified-Since", future_date}});
        CHECK_EQ(r_head_304.status, 304);

        auto r_get_200 = srv.request("GET", "/item", {{"If-Modified-Since", past_date}});
        CHECK_EQ(r_get_200.status, 200);

        auto r_put = srv.request("PUT", "/item", {{"If-Modified-Since", future_date}});
        CHECK_EQ(r_put.status, 200);

        auto r_no_lm = srv.request("GET", "/item-no-lm", {{"If-Modified-Since", future_date}});
        CHECK_EQ(r_no_lm.status, 200);
    }
}

} // TEST_SUITE("conditional")
