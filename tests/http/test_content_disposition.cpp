#include "doctest/doctest.h"

#include <kale/http/content_disposition.h>
#include <kale/core/context.h>
#include <kale/core/http_server.h>

#include <coke/http/http_client.h>
#include <coke/task.h>
#include <coke/wait.h>
#include <workflow/HttpUtil.h>
#include <workflow/WFTaskFactory.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <map>
#include <string>
#include <string_view>

namespace {

coke::Task<std::map<std::string, std::string, std::less<>>> fetch_headers(std::string url) {
    auto *task = WFTaskFactory::create_http_task(url, 0, 0, nullptr);
    task->get_req()->add_header_pair("Connection", "close");
    auto result = co_await coke::HttpAwaiter(task);
    std::map<std::string, std::string, std::less<>> headers;
    if (result.state != 0) co_return headers;
    protocol::HttpHeaderCursor cursor(&result.resp);
    std::string name, value;
    while (cursor.next(name, value)) headers[name] = value;
    co_return headers;
}

std::string header_value(const std::map<std::string, std::string, std::less<>> &headers, std::string_view name) {
    const auto equals_ci = [](std::string_view lhs, std::string_view rhs) {
        return lhs.size() == rhs.size() &&
               std::equal(lhs.begin(), lhs.end(), rhs.begin(), [](char a, char b) {
                   return std::tolower(static_cast<unsigned char>(a)) ==
                          std::tolower(static_cast<unsigned char>(b));
               });
    };
    for (const auto &[key, value] : headers) {
        if (equals_ci(key, name)) return value;
    }
    return {};
}

} // namespace

TEST_CASE("content disposition emits bare disposition for empty filename") {
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Inline), "inline");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment), "attachment");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Inline, ""), "inline");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, ""), "attachment");
}

TEST_CASE("content disposition keeps plain ASCII filenames without an extended parameter") {
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, "report.pdf"),
             "attachment; filename=\"report.pdf\"");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Inline, "a-b_c.d~e"),
             "inline; filename=\"a-b_c.d~e\"");
}

TEST_CASE("content disposition adds RFC 5987 encoding for spaces and non-attr-char ASCII") {
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, "quarterly report.pdf"),
             "attachment; filename=\"quarterly report.pdf\"; filename*=UTF-8''quarterly%20report.pdf");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, "a(b).txt"),
             "attachment; filename=\"a(b).txt\"; filename*=UTF-8''a%28b%29.txt");
}

TEST_CASE("content disposition escapes quotes and backslashes in the quoted fallback") {
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Inline, "a\"b\\c.txt"),
             "inline; filename=\"a\\\"b\\\\c.txt\"; filename*=UTF-8''a%22b%5Cc.txt");
}

TEST_CASE("content disposition replaces non-ASCII bytes in the fallback and percent-encodes UTF-8") {
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, "\xE6\x8A\xA5\xE5\x91\x8A.txt"),
             "attachment; filename=\"______.txt\"; filename*=UTF-8''%E6%8A%A5%E5%91%8A.txt");
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, "\xC3\xA9.pdf"),
             "attachment; filename=\"__.pdf\"; filename*=UTF-8''%C3%A9.pdf");
}

TEST_CASE("content disposition strips control bytes including CR, LF, NUL and DEL") {
    const std::string name{"a\r\nb\0c\x7F.txt", 11};
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Attachment, name),
             "attachment; filename=\"abc.txt\"");
    const std::string controls{"\r\n\0\x7F", 4};
    CHECK_EQ(kale::format_content_disposition(kale::ContentDispositionType::Inline, controls), "inline");
}

TEST_CASE("content disposition neutralizes header injection attempts") {
    const std::string name = "evil\r\nX-Injected: 1.txt";
    const std::string header = kale::format_content_disposition(kale::ContentDispositionType::Attachment, name);
    CHECK_EQ(header, "attachment; filename=\"evilX-Injected: 1.txt\"; filename*=UTF-8''evilX-Injected%3A%201.txt");
    CHECK_EQ(header.find('\r'), std::string::npos);
    CHECK_EQ(header.find('\n'), std::string::npos);
    CHECK_EQ(header.find('\0'), std::string::npos);
}

TEST_CASE("content disposition value survives Context::set_header round-trip") {
    kale::HttpServer server;
    server.GET("/download", [](kale::Context &ctx) {
        ctx.set_header("Content-Disposition",
                       kale::format_content_disposition(kale::ContentDispositionType::Attachment,
                                                        "\xE6\x8A\xA5\xE5\x91\x8A.pdf"));
        ctx.string("ok");
    });
    REQUIRE_EQ(server.start("127.0.0.1", 0), 0);
    const auto headers = coke::sync_wait(fetch_headers(
        "http://127.0.0.1:" + std::to_string(server.listen_port()) + "/download"));
    CHECK_EQ(header_value(headers, "Content-Disposition"),
             "attachment; filename=\"______.pdf\"; filename*=UTF-8''%E6%8A%A5%E5%91%8A.pdf");
    server.stop();
}
