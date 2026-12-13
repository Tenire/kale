#include "doctest/doctest.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include "coke/http/http_client.h"
#include "coke/task.h"
#include "coke/wait.h"
#include <fcntl.h>
#include <sys/stat.h>
#include "kale/core/compress.h"
#include "kale/core/error_response.h"
#include "kale/core/http_error.h"
#include "kale/middleware/compression.h"
#include "kale/core/http_server.h"
#include "kale/http/file_cache.h"
#include "kale/http/static_files.h"
#include "workflow/HttpUtil.h"
#include "workflow/WFTaskFactory.h"

// Supply this executable's FileCache definitions before the linker searches
// libkale_http. The normal library has no checkpoint or test dependency.
#define KALE_TEST_FILE_CACHE_HASH
#include "http/file_cache.cpp"
#undef KALE_TEST_FILE_CACHE_HASH

namespace {

constexpr std::string_view cold_hash_payload = "static-cache-cold-hash-checkpoint";
constexpr auto hash_test_deadline = std::chrono::seconds(5);

struct HashPause {
    std::mutex mutex;
    std::condition_variable cv;
    bool armed{false};
    bool entered{false};
    bool released{false};
    bool expired{false};
};

HashPause hash_pause;

} // namespace

void kale::test_file_cache_before_hash(std::string_view content) {
    if (content != cold_hash_payload) return;
    std::unique_lock lock(hash_pause.mutex);
    if (!hash_pause.armed) return;
    hash_pause.entered = true;
    hash_pause.cv.notify_all();
    if (!hash_pause.cv.wait_for(lock, 3 * hash_test_deadline, [] { return hash_pause.released; })) {
        hash_pause.expired = true;
    }
}

namespace {

class ScopedTempDir {
public:
    explicit ScopedTempDir(std::string_view prefix = "kale_static_test_") {
        static std::atomic<uint64_t> counter{0};
        uint64_t id = counter.fetch_add(1, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
                (std::string(prefix) + std::to_string(::getpid()) + "_" + std::to_string(id));
        std::filesystem::create_directories(path_);
    }

    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    ScopedTempDir(const ScopedTempDir &) = delete;
    ScopedTempDir &operator=(const ScopedTempDir &) = delete;

    const std::filesystem::path &path() const noexcept { return path_; }
    std::string str() const { return path_.string(); }

    std::string file_path(std::string_view rel) const {
        return (path_ / rel).string();
    }

    std::string write_file(std::string_view rel, std::string_view content) const {
        auto full = path_ / rel;
        if (full.has_parent_path()) {
            std::filesystem::create_directories(full.parent_path());
        }
        std::ofstream ofs(full, std::ios::binary);
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        return full.string();
    }

    bool create_symlink(std::string_view target, std::string_view link_name) const {
        std::error_code ec;
        std::filesystem::create_symlink(path_ / target, path_ / link_name, ec);
        return !ec;
    }

    bool create_directory_symlink(std::string_view target, std::string_view link_name) const {
        std::error_code ec;
        std::filesystem::create_directory_symlink(path_ / target, path_ / link_name, ec);
        return !ec;
    }

private:
    std::filesystem::path path_;
};

struct HttpResponse {
    int state{-1};
    int status{0};
    std::string body;
    std::map<std::string, std::string, std::less<>> headers;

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

class TestStaticServer {
public:
    ~TestStaticServer() {
        if (server_.is_running()) {
            server_.stop();
        }
    }

    void start() {
        REQUIRE_EQ(server_.start("127.0.0.1", 0), 0);
        base_url_ = "http://127.0.0.1:" + std::to_string(server_.listen_port());
    }

    HttpResponse get(std::string path, std::map<std::string, std::string> hdrs = {}) {
        return coke::sync_wait(http_request(base_url_ + path, "GET", std::move(hdrs)));
    }

    HttpResponse head(std::string path, std::map<std::string, std::string> hdrs = {}) {
        return coke::sync_wait(http_request(base_url_ + path, "HEAD", std::move(hdrs)));
    }

    HttpResponse post(std::string path, std::map<std::string, std::string> hdrs = {}) {
        return coke::sync_wait(http_request(base_url_ + path, "POST", std::move(hdrs)));
    }

    kale::HttpServer &server() { return server_; }
    const std::string &base_url() const { return base_url_; }

private:
    kale::HttpServer server_;
    std::string base_url_;
};

} // namespace

TEST_SUITE("static_cache") {

TEST_CASE("StaticFiles: Basic GET, binary integrity, MIME types, and HEAD semantics") {
    ScopedTempDir tmp;
    tmp.write_file("hello.txt", "Hello Kale Static Server!");
    tmp.write_file("style.css", "body { margin: 0; }");
    tmp.write_file("script.js", "console.log('test');");

    // Binary payload with non-printable and NUL bytes
    std::string binary_data;
    binary_data.resize(4096);
    for (size_t i = 0; i < binary_data.size(); ++i) {
        binary_data[i] = static_cast<char>(i & 0xFF);
    }
    tmp.write_file("sample.bin", binary_data);

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(tmp.str()));
    srv.server().HEAD("/static/*filepath", kale::static_files(tmp.str()));
    srv.start();

    SUBCASE("Plain text file serving") {
        auto res = srv.get("/static/hello.txt");
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, "Hello Kale Static Server!");
        CHECK_EQ(res.header("Content-Type"), "text/plain; charset=utf-8");
        CHECK_EQ(res.header("Content-Length"), std::to_string(std::strlen("Hello Kale Static Server!")));
        CHECK_EQ(res.header("Accept-Ranges"), "bytes");
        CHECK_FALSE(res.header("ETag").empty());
        CHECK_FALSE(res.header("Last-Modified").empty());
    }

    SUBCASE("CSS and JS MIME types") {
        auto res_css = srv.get("/static/style.css");
        CHECK_EQ(res_css.status, 200);
        CHECK_EQ(res_css.header("Content-Type"), "text/css; charset=utf-8");

        auto res_js = srv.get("/static/script.js");
        CHECK_EQ(res_js.status, 200);
        CHECK_EQ(res_js.header("Content-Type"), "application/javascript; charset=utf-8");
    }

    SUBCASE("Binary data integrity") {
        auto res_bin = srv.get("/static/sample.bin");
        CHECK_EQ(res_bin.status, 200);
        CHECK_EQ(res_bin.body.size(), binary_data.size());
        CHECK_EQ(res_bin.body, binary_data);
    }

    SUBCASE("HEAD method sets headers but transmits zero body") {
        auto res_head = srv.head("/static/hello.txt");
        CHECK_EQ(res_head.status, 200);
        CHECK_EQ(res_head.body, "");
        CHECK_EQ(res_head.header("Content-Length"), std::to_string(std::strlen("Hello Kale Static Server!")));
        CHECK_EQ(res_head.header("Content-Type"), "text/plain; charset=utf-8");
        CHECK_FALSE(res_head.header("ETag").empty());
        CHECK_FALSE(res_head.header("Last-Modified").empty());
    }

    SUBCASE("Method Not Allowed on non-GET/HEAD") {
        auto res_post = srv.post("/static/hello.txt");
        CHECK_EQ(res_post.status, 405);
        CHECK_EQ(res_post.header("Allow"), "GET, HEAD");
    }

    SUBCASE("Non-existent file returns 404") {
        auto res_404 = srv.get("/static/non_existent.txt");
        CHECK_EQ(res_404.status, 404);
    }
}

TEST_CASE("StaticFiles: RFC 7233 Byte Range requests and If-Range validation") {
    ScopedTempDir tmp;
    std::string alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    tmp.write_file("alphabet.txt", alphabet);

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(tmp.str()));
    srv.start();

    auto full_res = srv.get("/static/alphabet.txt");
    REQUIRE_EQ(full_res.status, 200);
    std::string etag = full_res.header("ETag");
    std::string last_mod = full_res.header("Last-Modified");
    REQUIRE_FALSE(etag.empty());

    SUBCASE("Standard closed range: bytes=0-9") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-9"}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, "0123456789");
        CHECK_EQ(res.header("Content-Range"), "bytes 0-9/" + std::to_string(alphabet.size()));
        CHECK_EQ(res.header("Content-Length"), "10");
    }

    SUBCASE("Suffix range: bytes=-10") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=-10"}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, alphabet.substr(alphabet.size() - 10));
        CHECK_EQ(res.header("Content-Length"), "10");
    }

    SUBCASE("Open-ended range: bytes=10-") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=10-"}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, alphabet.substr(10));
        CHECK_EQ(res.header("Content-Length"), std::to_string(alphabet.size() - 10));
    }

    SUBCASE("Range unit is matched case-insensitively") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "BYTES=10-14"}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, alphabet.substr(10, 5));
        CHECK_EQ(res.header("Content-Range"), "bytes 10-14/" + std::to_string(alphabet.size()));
    }

    SUBCASE("Multi-range falls back to 200 OK per RFC 9110 §14.2") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-1,3-4"}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, alphabet);
        CHECK(res.header("Content-Range").empty());
        CHECK_EQ(res.header("Content-Length"), std::to_string(alphabet.size()));
    }

    SUBCASE("Oversized suffix length clamps to the whole body") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=-99999999999999999999999999"}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, alphabet);
        CHECK_EQ(res.header("Content-Length"), std::to_string(alphabet.size()));
    }

    SUBCASE("Malformed If-Range value ignores Range and returns 200 OK") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-4"}, {"If-Range", "\""}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, alphabet);
    }

    SUBCASE("Unsatisfiable range: bytes=100-200") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=100-200"}});
        CHECK_EQ(res.status, 416);
        CHECK_EQ(res.header("Content-Range"), "bytes */" + std::to_string(alphabet.size()));
        CHECK_EQ(res.header("Content-Length"), "0");
    }

    SUBCASE("If-Range with matching strong ETag satisfies range") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-4"}, {"If-Range", etag}});
        CHECK_EQ(res.status, 206);
        CHECK_EQ(res.body, "01234");
    }

    SUBCASE("If-Range with mismatched ETag ignores Range and returns 200 OK full body") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-4"}, {"If-Range", "\"mismatched-etag\""}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, alphabet);
    }

    SUBCASE("If-Range with weak ETag ignores Range per RFC 7233") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-4"}, {"If-Range", "W/" + etag}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, alphabet);
    }

    SUBCASE("If-Range with an HTTP-date ignores Range because static mtime is not a strong validator") {
        auto res = srv.get("/static/alphabet.txt", {{"Range", "bytes=0-4"}, {"If-Range", last_mod}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, alphabet);
    }
}

TEST_CASE("StaticFiles: RFC 7232 Conditional validators and precedence rules") {
    ScopedTempDir tmp;
    tmp.write_file("resource.txt", "Resource representation data");

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(tmp.str()));
    srv.start();

    auto init_res = srv.get("/static/resource.txt");
    REQUIRE_EQ(init_res.status, 200);
    std::string etag = init_res.header("ETag");
    std::string last_mod = init_res.header("Last-Modified");

    SUBCASE("If-None-Match matching returns 304 Not Modified") {
        auto res = srv.get("/static/resource.txt", {{"If-None-Match", etag}});
        CHECK_EQ(res.status, 304);
        CHECK_EQ(res.body, "");
        CHECK_EQ(res.header("ETag"), etag);
        CHECK_EQ(res.header("Last-Modified"), last_mod);
        CHECK(res.header("Content-Length").empty());
    }

    SUBCASE("If-None-Match weak tag matching returns 304") {
        auto res = srv.get("/static/resource.txt", {{"If-None-Match", "W/" + etag}});
        CHECK_EQ(res.status, 304);
    }

    SUBCASE("If-None-Match wildcard * returns 304") {
        auto res = srv.get("/static/resource.txt", {{"If-None-Match", "*"}});
        CHECK_EQ(res.status, 304);
    }

    SUBCASE("If-None-Match mismatch returns 200 OK") {
        auto res = srv.get("/static/resource.txt", {{"If-None-Match", "\"different-tag\""}});
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, "Resource representation data");
    }

    SUBCASE("If-None-Match suppresses If-Modified-Since per RFC 7232 §3.3") {
        // If-None-Match differs (demands 200), even if If-Modified-Since is in the future
        auto res = srv.get("/static/resource.txt", {
            {"If-None-Match", "\"different-tag\""},
            {"If-Modified-Since", "Sun, 01 Jan 2035 00:00:00 GMT"}
        });
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, "Resource representation data");
    }

    SUBCASE("If-Modified-Since evaluated when If-None-Match absent") {
        auto res_future = srv.get("/static/resource.txt", {
            {"If-Modified-Since", "Sun, 01 Jan 2035 00:00:00 GMT"}
        });
        CHECK_EQ(res_future.status, 304);

        auto res_past = srv.get("/static/resource.txt", {
            {"If-Modified-Since", "Sun, 01 Jan 2000 00:00:00 GMT"}
        });
        CHECK_EQ(res_past.status, 200);
    }

    SUBCASE("If-Match mismatch returns 412 Precondition Failed") {
        auto res = srv.get("/static/resource.txt", {{"If-Match", "\"wrong-tag\""}});
        CHECK_EQ(res.status, 412);
    }

    SUBCASE("If-Match matching succeeds with 200 OK") {
        auto res = srv.get("/static/resource.txt", {{"If-Match", etag}});
        CHECK_EQ(res.status, 200);
    }
}

TEST_CASE("StaticFiles: Directory index resolution and 301 trailing-slash redirect") {
    ScopedTempDir tmp;
    tmp.write_file("index.html", "<h1>Root Index</h1>");
    tmp.write_file("docs/index.html", "<h1>Docs Index</h1>");
    tmp.write_file("docs/guide.txt", "Guide details");

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(tmp.str()));
    srv.start();

    SUBCASE("Directory request with trailing slash serves index.html") {
        auto res = srv.get("/static/docs/");
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, "<h1>Docs Index</h1>");
        CHECK_EQ(res.header("Content-Type"), "text/html; charset=utf-8");
    }

    SUBCASE("Directory request without trailing slash redirects 301 to trailing slash") {
        auto res = srv.get("/static/docs");
        CHECK_EQ(res.status, 301);
        CHECK_EQ(res.header("Location"), "/static/docs/");
    }

    SUBCASE("Redirect preserves query parameters safely") {
        auto res = srv.get("/static/docs?view=full&lang=en");
        CHECK_EQ(res.status, 301);
        CHECK_EQ(res.header("Location"), "/static/docs/?view=full&lang=en");
    }
}

TEST_CASE("StaticFiles: Traversal, NUL, encoded separators, and symlink security") {
    ScopedTempDir tmp;
    tmp.write_file("public.txt", "public content");
    tmp.write_file("sub/file.txt", "nested content");

    kale::StaticFilesConfig sym_cfg;
    sym_cfg.root_dir = tmp.str();
    sym_cfg.url_prefix = "/static_sym";
    sym_cfg.allow_symlinks = true;

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(tmp.str()));
    srv.server().GET("/static_sym/*filepath", kale::static_files(sym_cfg));
    srv.start();

    SUBCASE("Direct .. traversal is forbidden (403)") {
        auto res = srv.get("/static/../secret.txt");
        CHECK_EQ(res.status, 403);
    }

    SUBCASE("Nested .. traversal is forbidden (403)") {
        auto res = srv.get("/static/sub/../../secret.txt");
        CHECK_EQ(res.status, 403);
    }

    SUBCASE("Encoded slash %2f is rejected (400)") {
        auto res = srv.get("/static/sub%2ffile.txt");
        CHECK_EQ(res.status, 400);
    }

    SUBCASE("NUL character is rejected (400)") {
        auto res = srv.get("/static/public.txt%00");
        CHECK_EQ(res.status, 400);
    }

    SUBCASE("Symlinks under O_NOFOLLOW policy are rejected (403)") {
        if (tmp.create_symlink("public.txt", "symlink_file.txt")) {
            auto res = srv.get("/static/symlink_file.txt");
            CHECK_EQ(res.status, 403);
        }
    }

    SUBCASE("Internal file symlink: default rejects, allow_symlinks=true serves exact expected bytes") {
        REQUIRE(tmp.create_symlink("public.txt", "symlink_file_allow.txt"));
        auto res_default = srv.get("/static/symlink_file_allow.txt");
        CHECK_EQ(res_default.status, 403);

        auto res_allow = srv.get("/static_sym/symlink_file_allow.txt");
        CHECK_EQ(res_allow.status, 200);
        CHECK_EQ(res_allow.body, "public content");
    }

    SUBCASE("Internal directory symlink: default rejects, allow_symlinks=true serves exact expected bytes") {
        REQUIRE(tmp.create_directory_symlink("sub", "symlink_dir"));
        auto res_default = srv.get("/static/symlink_dir/file.txt");
        CHECK_EQ(res_default.status, 403);

        auto res_allow = srv.get("/static_sym/symlink_dir/file.txt");
        CHECK_EQ(res_allow.status, 200);
        CHECK_EQ(res_allow.body, "nested content");
    }
}

TEST_CASE("FileCache: Capacity bounds, payload budget eviction, and mtime invalidation") {
    ScopedTempDir tmp;
    tmp.write_file("file1.txt", "1111111111"); // 10 bytes
    tmp.write_file("file2.txt", "2222222222"); // 10 bytes
    tmp.write_file("file3.txt", "3333333333"); // 10 bytes

    kale::FileCacheConfig cfg;
    cfg.capacity = 2; // Maximum 2 entries
    cfg.max_cache_bytes = 25; // Maximum 25 bytes
    cfg.check_mtime = true;

    auto cache = std::make_shared<kale::FileCache>(cfg);

    kale::StaticFilesConfig files_cfg;
    files_cfg.root_dir = tmp.str();
    files_cfg.enable_cache = true;
    files_cfg.cache_config = cfg;

    TestStaticServer srv;
    srv.server().GET("/static/*filepath", kale::static_files(files_cfg, cache));
    srv.start();

    SUBCASE("LRU capacity eviction bounds resident entry count") {
        srv.get("/static/file1.txt");
        srv.get("/static/file2.txt");
        CHECK_EQ(cache->size(), 2);
        CHECK_EQ(cache->resident_bytes(), 20);

        // Fetching third file evicts oldest (file1.txt)
        srv.get("/static/file3.txt");
        CHECK_EQ(cache->size(), 2);
        CHECK_EQ(cache->resident_bytes(), 20);
        CHECK_EQ(cache->get_resident(tmp.file_path("file1.txt")), nullptr);
        CHECK_NE(cache->get_resident(tmp.file_path("file2.txt")), nullptr);
        CHECK_NE(cache->get_resident(tmp.file_path("file3.txt")), nullptr);
    }

    SUBCASE("Mtime change triggers stale invalidation and content reload") {
        auto res1 = srv.get("/static/file1.txt");
        CHECK_EQ(res1.body, "1111111111");

        // Delay to ensure timestamp tick
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        tmp.write_file("file1.txt", "UPDATED_CONTENT");

        auto res2 = srv.get("/static/file1.txt");
        CHECK_EQ(res2.status, 200);
        CHECK_EQ(res2.body, "UPDATED_CONTENT");
    }

    SUBCASE("Cache clear empties resident table without invalidating active references") {
        auto res = srv.get("/static/file2.txt");
        CHECK_EQ(res.status, 200);
        auto entry_ref = cache->get_resident(tmp.file_path("file2.txt"));
        REQUIRE_NE(entry_ref, nullptr);

        cache->clear();
        CHECK_EQ(cache->size(), 0);
        CHECK_EQ(cache->resident_bytes(), 0);
        // Active entry pin survives cache clear
        CHECK_EQ(entry_ref->content, "2222222222");
    }
}

TEST_CASE("StaticFiles: Shared FileCache isolates distinct roots with identical relative paths") {
    ScopedTempDir root_a;
    ScopedTempDir root_b;
    root_a.write_file("file.txt", "PAYLOAD_ALPHA_12345");
    root_b.write_file("file.txt", "PAYLOAD_BRAVO_67890");

    kale::FileCacheConfig cache_cfg;
    cache_cfg.check_mtime = false;
    kale::FileCache cache(cache_cfg);

    kale::StaticFilesConfig cfg_a;
    cfg_a.root_dir = root_a.str();
    cfg_a.url_prefix = "/static_a";
    cfg_a.enable_cache = true;
    cfg_a.cache_config = cache_cfg;

    kale::StaticFilesConfig cfg_b;
    cfg_b.root_dir = root_b.str();
    cfg_b.url_prefix = "/static_b";
    cfg_b.enable_cache = true;
    cfg_b.cache_config = cache_cfg;

    TestStaticServer srv;
    srv.server().GET("/static_a/*filepath", kale::static_files(cfg_a, cache));
    srv.server().GET("/static_b/*filepath", kale::static_files(cfg_b, cache));
    srv.start();

    auto res_a1 = srv.get("/static_a/file.txt");
    CHECK_EQ(res_a1.status, 200);
    CHECK_EQ(res_a1.body, "PAYLOAD_ALPHA_12345");

    auto res_b = srv.get("/static_b/file.txt");
    CHECK_EQ(res_b.status, 200);
    CHECK_EQ(res_b.body, "PAYLOAD_BRAVO_67890");

    auto res_a2 = srv.get("/static_a/file.txt");
    CHECK_EQ(res_a2.status, 200);
    CHECK_EQ(res_a2.body, "PAYLOAD_ALPHA_12345");
}

TEST_CASE("FileCache: Pre-compression populates variants and tracks resident_bytes") {
    ScopedTempDir dir;
    std::string html_payload;
    for (int i = 0; i < 100; ++i) {
        html_payload += "<div>Hello Kale Precompressed Static Asset</div>";
    }
    std::string html_path = dir.write_file("index.html", html_payload);
    std::string png_path = dir.write_file("img.png", html_payload);
    std::string small_path = dir.write_file("small.html", "<html>hi</html>");

    kale::FileCacheConfig cfg;
    cfg.precompress = true;
    cfg.min_compress_size = 1024;
    kale::FileCache cache(cfg);

    auto load_file = [&](const std::string &path, const std::string &mime) {
        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        REQUIRE(fd >= 0);
        struct stat st{};
        REQUIRE(::fstat(fd, &st) == 0);
        auto entry = coke::sync_wait(cache.get_or_load(
            path, fd, static_cast<size_t>(st.st_size), st.st_mtim, mime
        ));
        ::close(fd);
        return entry;
    };

    auto html_entry = load_file(html_path, "text/html; charset=utf-8");
    REQUIRE(html_entry != nullptr);
    CHECK_FALSE(html_entry->zstd_content.empty());
    CHECK_FALSE(html_entry->gzip_content.empty());
    CHECK(html_entry->zstd_content.size() < html_entry->content.size());
    CHECK(html_entry->gzip_content.size() < html_entry->content.size());
    size_t expected_bytes = html_entry->content.size() +
                            html_entry->zstd_content.size() +
                            html_entry->gzip_content.size();
    CHECK_EQ(cache.resident_bytes(), expected_bytes);

    auto png_entry = load_file(png_path, "image/png");
    REQUIRE(png_entry != nullptr);
    CHECK(png_entry->zstd_content.empty());
    CHECK(png_entry->gzip_content.empty());
    expected_bytes += png_entry->content.size();
    CHECK_EQ(cache.resident_bytes(), expected_bytes);

    auto small_entry = load_file(small_path, "text/html");
    REQUIRE(small_entry != nullptr);
    CHECK(small_entry->zstd_content.empty());
    CHECK(small_entry->gzip_content.empty());
    expected_bytes += small_entry->content.size();
    CHECK_EQ(cache.resident_bytes(), expected_bytes);

    cache.clear();
    CHECK_EQ(cache.resident_bytes(), 0);
}

TEST_CASE("StaticFiles: Negotiated pre-compression, ETag, Range, and compression middleware") {
    ScopedTempDir dir;
    std::string js_payload;
    for (int i = 0; i < 100; ++i) {
        js_payload += "console.log('kale precompressed static asset bundle');\n";
    }
    dir.write_file("app.js", js_payload);

    kale::StaticFilesConfig cfg;
    cfg.root_dir = dir.str();
    cfg.url_prefix = "/assets";
    cfg.enable_cache = true;
    cfg.cache_config.precompress = true;
    cfg.cache_config.min_compress_size = 512;

    TestStaticServer srv;
    srv.server().use(kale::compression());
    srv.server().GET("/assets/*filepath", kale::static_files(cfg));
    srv.start();

    // 1. Accept-Encoding: zstd, gzip -> zstd variant
    auto res_zstd = srv.get("/assets/app.js", {{"Accept-Encoding", "zstd, gzip"}});
    CHECK_EQ(res_zstd.status, 200);
    CHECK_EQ(res_zstd.header("Content-Encoding"), "zstd");
    CHECK_EQ(res_zstd.header("Vary"), "Accept-Encoding");
    std::string zstd_etag = res_zstd.header("ETag");
    CHECK(zstd_etag.find("-zstd\"") != std::string::npos);
    CHECK_EQ(res_zstd.header("Content-Length"), std::to_string(res_zstd.body.size()));
    std::string unzstd_out;
    REQUIRE(kale::Compress::unzstd(res_zstd.body, unzstd_out));
    CHECK_EQ(unzstd_out, js_payload);

    // 2. Accept-Encoding: gzip -> gzip variant
    auto res_gzip = srv.get("/assets/app.js", {{"Accept-Encoding", "gzip"}});
    CHECK_EQ(res_gzip.status, 200);
    CHECK_EQ(res_gzip.header("Content-Encoding"), "gzip");
    CHECK_EQ(res_gzip.header("Vary"), "Accept-Encoding");
    std::string gzip_etag = res_gzip.header("ETag");
    CHECK(gzip_etag.find("-gzip\"") != std::string::npos);
    std::string ungzip_out;
    REQUIRE(kale::Compress::ungzip(res_gzip.body, ungzip_out));
    CHECK_EQ(ungzip_out, js_payload);

    // 3. No Accept-Encoding -> identity
    auto res_id = srv.get("/assets/app.js");
    CHECK_EQ(res_id.status, 200);
    CHECK(res_id.header("Content-Encoding").empty());
    CHECK_EQ(res_id.header("Vary"), "Accept-Encoding");
    std::string id_etag = res_id.header("ETag");
    CHECK(id_etag.find("-zstd") == std::string::npos);
    CHECK(id_etag.find("-gzip") == std::string::npos);
    CHECK_EQ(res_id.body, js_payload);

    // 4. Conditional 304 with matching representation ETag vs 200 with mismatched identity ETag
    auto res_304 = srv.get("/assets/app.js", {
        {"Accept-Encoding", "zstd"},
        {"If-None-Match", zstd_etag}
    });
    CHECK_EQ(res_304.status, 304);
    CHECK_EQ(res_304.header("Vary"), "Accept-Encoding");

    auto res_200_mismatch = srv.get("/assets/app.js", {
        {"Accept-Encoding", "zstd"},
        {"If-None-Match", id_etag}
    });
    CHECK_EQ(res_200_mismatch.status, 200);
    CHECK_EQ(res_200_mismatch.header("Content-Encoding"), "zstd");

    // 5. Range request with Accept-Encoding: zstd still serves 206 over raw bytes
    auto res_range = srv.get("/assets/app.js", {
        {"Accept-Encoding", "zstd"},
        {"Range", "bytes=0-63"}
    });
    CHECK_EQ(res_range.status, 206);
    CHECK(res_range.header("Content-Encoding").empty());
    CHECK_EQ(res_range.body, js_payload.substr(0, 64));
}

TEST_CASE("StaticFiles: serve_cached_file, SPA routing composition, and custom status") {
    ScopedTempDir dir;
    std::string index_html = "<!doctype html><html><body>SPA Root</body></html>";
    std::string error_html = "<!doctype html><html><body>Custom 404</body></html>";
    std::string favicon_data = "ICON_DATA_1234";
    std::string index_path = dir.write_file("index.html", index_html);
    std::string error_path = dir.write_file("404.html", error_html);
    std::string favicon_path = dir.write_file("favicon.ico", favicon_data);

    kale::FileCacheConfig cache_cfg;
    cache_cfg.precompress = true;
    cache_cfg.min_compress_size = 16;
    kale::FileCache custom_cache(cache_cfg);

    TestStaticServer srv;
    srv.server().GET("/api/ping", [](kale::Context &ctx) -> coke::Task<void> {
        ctx.set_status(200).string("pong");
        co_return;
    });
    srv.server().GET("/favicon.ico", [favicon_path](kale::Context &ctx) -> coke::Task<void> {
        co_await kale::serve_cached_file(ctx, favicon_path);
    });
    srv.server().GET("/custom-404", [error_path, &custom_cache](kale::Context &ctx) -> coke::Task<void> {
        co_await kale::serve_cached_file(ctx, error_path, custom_cache, {.status_code = 404});
    });
    srv.server().set_not_found_handler([index_path, &custom_cache](kale::Context &ctx) -> coke::Task<void> {
        if (ctx.header_view("Accept").find("text/html") != std::string_view::npos &&
            !ctx.path().starts_with("/api/")) {
            co_await kale::serve_cached_file(ctx, index_path, custom_cache);
            co_return;
        }
        kale::reply_error(ctx, kale::HttpError::not_found("Not Found"));
    });
    srv.start();

    auto res_fav = srv.get("/favicon.ico");
    CHECK_EQ(res_fav.status, 200);
    CHECK_EQ(res_fav.body, favicon_data);

    auto res_spa = srv.get("/dashboard/settings", {{"Accept", "text/html,application/xhtml+xml"}});
    CHECK_EQ(res_spa.status, 200);
    CHECK_EQ(res_spa.body, index_html);

    auto res_api_404 = srv.get("/api/unknown", {{"Accept", "text/html"}});
    CHECK_EQ(res_api_404.status, 404);

    auto res_custom_404 = srv.get("/custom-404");
    CHECK_EQ(res_custom_404.status, 404);
    CHECK_EQ(res_custom_404.body, error_html);
}

TEST_CASE("FileCache: KALE-018 lock reduction, coalesced waiters, failure wakeup, eviction, and conditional 304/412") {
    ScopedTempDir dir;

    SUBCASE("Resident HTTP hit completes while unrelated cold hashing is paused") {
        const std::string a_data = "RESIDENT_A_DATA";
        const auto a_path = dir.write_file("a.txt", a_data);
        const auto b_path = dir.write_file("b.txt", cold_hash_payload);

        kale::FileCacheConfig cfg;
        cfg.precompress = false;
        kale::FileCache cache(cfg);
        kale::StaticFilesConfig files;
        files.root_dir = dir.str();
        files.url_prefix = "/files";
        TestStaticServer srv;
        srv.server().GET("/files/*filepath", kale::static_files(files, cache));
        srv.start();

        auto warm = srv.get("/files/a.txt");
        REQUIRE_EQ(warm.status, 200);
        auto entry_a = cache.get_resident(a_path);
        REQUIRE(entry_a);
        REQUIRE_EQ(warm.header("ETag"), entry_a->etag);
        REQUIRE_FALSE(cache.get_resident(b_path));

        {
            std::lock_guard lock(hash_pause.mutex);
            hash_pause.armed = true;
            hash_pause.entered = hash_pause.released = hash_pause.expired = false;
        }
        auto cold = std::async(std::launch::async, [&] { return srv.get("/files/b.txt"); });
        bool entered;
        {
            std::unique_lock lock(hash_pause.mutex);
            entered = hash_pause.cv.wait_for(lock, hash_test_deadline, [] { return hash_pause.entered; });
        }
        std::future<HttpResponse> hit;
        if (entered) {
            hit = std::async(std::launch::async, [&] { return srv.get("/files/a.txt"); });
        }
        const bool hit_ready = entered && hit.wait_for(hash_test_deadline) == std::future_status::ready;
        bool stayed_paused;
        {
            std::lock_guard lock(hash_pause.mutex);
            stayed_paused = hash_pause.entered && !hash_pause.expired;
            hash_pause.armed = false;
            hash_pause.released = true;
        }
        hash_pause.cv.notify_all();

        const auto cold_response = cold.get();
        REQUIRE_MESSAGE(entered, "Cold file never reached the hash checkpoint");
        REQUIRE_MESSAGE(stayed_paused, "Cold hash escaped before the test released it");
        REQUIRE_MESSAGE(hit_ready, "Resident GET did not complete while cold hashing was paused");
        const auto resident_response = hit.get();
        CHECK_EQ(resident_response.state, 0);
        CHECK_EQ(resident_response.status, 200);
        CHECK_EQ(resident_response.body, a_data);
        CHECK_EQ(resident_response.header("ETag"), entry_a->etag);
        CHECK_EQ(cache.get_resident(a_path).get(), entry_a.get());
        const auto entry_b = cache.get_resident(b_path);
        REQUIRE(entry_b);
        CHECK_EQ(cold_response.status, 200);
        CHECK_EQ(cold_response.body, cold_hash_payload);
        CHECK_EQ(cold_response.header("ETag"), entry_b->etag);
        CHECK_EQ(cache.size(), 2U);
        CHECK_EQ(cache.resident_bytes(), a_data.size() + cold_hash_payload.size());
    }

    SUBCASE("Coalesced same-key waiters receive the identical entry and ETag") {
        std::string payload(8192, 'K');
        std::string path = dir.write_file("coalesce.txt", payload);

        kale::FileCacheConfig cfg;
        cfg.precompress = true;
        cfg.min_compress_size = 512;
        kale::FileCache cache(cfg);

        constexpr size_t kWaiters = 8;
        std::vector<int> fds(kWaiters, -1);
        struct stat st{};
        for (size_t i = 0; i < kWaiters; ++i) {
            fds[i] = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
            REQUIRE(fds[i] >= 0);
            if (i == 0) {
                REQUIRE(::fstat(fds[i], &st) == 0);
            }
        }

        std::atomic<size_t> ready{0};
        std::atomic<bool> go{false};
        std::vector<std::shared_ptr<const kale::FileCacheEntry>> results(kWaiters);
        std::vector<std::thread> threads;
        threads.reserve(kWaiters);

        for (size_t i = 0; i < kWaiters; ++i) {
            threads.emplace_back([&, i]() {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                results[i] = coke::sync_wait(cache.get_or_load(
                    path, fds[i], static_cast<size_t>(st.st_size), st.st_mtim, "text/plain"
                ));
            });
        }

        while (ready.load(std::memory_order_acquire) < kWaiters) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);

        for (auto &t : threads) {
            t.join();
        }
        for (int fd : fds) {
            ::close(fd);
        }

        REQUIRE(results[0] != nullptr);
        CHECK_FALSE(results[0]->etag.empty());
        for (size_t i = 1; i < kWaiters; ++i) {
            REQUIRE(results[i] != nullptr);
            CHECK_EQ(results[i].get(), results[0].get());
            CHECK_EQ(results[i]->etag, results[0]->etag);
        }
        CHECK_EQ(cache.size(), 1U);
    }

    SUBCASE("Load failure wakes all waiters with nullptr and leaves cache clean") {
        std::string valid_payload = "RECOVERED_CONTENT";
        std::string path = dir.write_file("fail_then_ok.txt", valid_payload);

        kale::FileCache cache;
        constexpr size_t kWaiters = 4;
        std::atomic<size_t> ready{0};
        std::atomic<bool> go{false};
        std::vector<std::shared_ptr<const kale::FileCacheEntry>> results(kWaiters);
        std::vector<std::thread> threads;
        threads.reserve(kWaiters);

        timespec fake_mtime{12345, 0};
        for (size_t i = 0; i < kWaiters; ++i) {
            threads.emplace_back([&, i]() {
                ready.fetch_add(1, std::memory_order_acq_rel);
                while (!go.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
                results[i] = coke::sync_wait(cache.get_or_load(
                    path, -1, 1024, fake_mtime, "text/plain"
                ));
            });
        }

        while (ready.load(std::memory_order_acquire) < kWaiters) {
            std::this_thread::yield();
        }
        go.store(true, std::memory_order_release);

        for (auto &t : threads) {
            t.join();
        }

        for (const auto &entry : results) {
            CHECK_EQ(entry, nullptr);
        }
        CHECK_EQ(cache.size(), 0U);
        CHECK_EQ(cache.resident_bytes(), 0U);

        int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        REQUIRE(fd >= 0);
        struct stat st{};
        REQUIRE(::fstat(fd, &st) == 0);
        auto recovered = coke::sync_wait(cache.get_or_load(
            path, fd, static_cast<size_t>(st.st_size), st.st_mtim, "text/plain"
        ));
        ::close(fd);
        REQUIRE(recovered != nullptr);
        CHECK_EQ(recovered->content, valid_payload);
        CHECK_EQ(cache.size(), 1U);
        CHECK_EQ(cache.resident_bytes(), valid_payload.size());
    }

    SUBCASE("Byte-budget eviction and conditional 304/412 responses") {
        std::string p1 = dir.write_file("e1.txt", std::string(16, '1'));
        std::string p2 = dir.write_file("e2.txt", std::string(16, '2'));
        std::string p3 = dir.write_file("e3.txt", std::string(40, '3')); // > max_cache_bytes

        kale::FileCacheConfig cfg;
        cfg.capacity = 10;
        cfg.max_cache_bytes = 24;
        kale::FileCache cache(cfg);

        auto load = [&](const std::string &p) {
            int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
            REQUIRE(fd >= 0);
            struct stat st{};
            REQUIRE(::fstat(fd, &st) == 0);
            auto e = coke::sync_wait(cache.get_or_load(
                p, fd, static_cast<size_t>(st.st_size), st.st_mtim, "text/plain"
            ));
            ::close(fd);
            return e;
        };

        auto e1 = load(p1);
        REQUIRE(e1 != nullptr);
        CHECK_EQ(cache.resident_bytes(), 16U);

        auto e2 = load(p2);
        REQUIRE(e2 != nullptr);
        CHECK_EQ(cache.size(), 1U);
        CHECK_EQ(cache.resident_bytes(), 16U);
        CHECK_EQ(cache.get_resident(p1), nullptr);
        CHECK_EQ(cache.get_resident(p2).get(), e2.get());

        auto e3 = load(p3);
        REQUIRE(e3 != nullptr);
        CHECK_EQ(cache.size(), 0U);
        CHECK_EQ(cache.resident_bytes(), 0U);

        kale::StaticFilesConfig s_cfg;
        s_cfg.root_dir = dir.str();
        s_cfg.url_prefix = "/cond";
        TestStaticServer srv;
        srv.server().GET("/cond/*filepath", kale::static_files(s_cfg, cache));
        srv.start();

        auto ok_res = srv.get("/cond/e2.txt");
        REQUIRE_EQ(ok_res.status, 200);
        std::string etag = ok_res.header("ETag");
        REQUIRE_FALSE(etag.empty());

        auto res_304 = srv.get("/cond/e2.txt", {{"If-None-Match", etag}});
        CHECK_EQ(res_304.status, 304);

        auto res_412 = srv.get("/cond/e2.txt", {{"If-Match", "\"wrong\""}});
        CHECK_EQ(res_412.status, 412);
    }
}

TEST_CASE("StaticFiles: M5 external FileCache options, dual max_file_size gate, zstd, and isolation") {
    ScopedTempDir dir_a;
    ScopedTempDir dir_b;

    std::string payload_4k;
    payload_4k.reserve(4096);
    const std::string unit = "console.log('kale_m5_zstd_4096_bytes_check');\n"; // 46 bytes
    while (payload_4k.size() + unit.size() <= 4096) {
        payload_4k.append(unit);
    }
    payload_4k.append(4096 - payload_4k.size(), 'x');
    REQUIRE_EQ(payload_4k.size(), 4096U);

    dir_a.write_file("bundle.js", payload_4k);
    std::string payload_b(4096, 'B');
    dir_b.write_file("bundle.js", payload_b);

    SUBCASE("Internal cache on vs off with 4096 compressible bytes and zstd") {
        kale::StaticFilesConfig on_cfg;
        on_cfg.root_dir = dir_a.str();
        on_cfg.url_prefix = "/on";
        on_cfg.enable_cache = true;
        on_cfg.cache_config.precompress = true;
        on_cfg.cache_config.min_compress_size = 1024;

        kale::StaticFilesConfig off_cfg = on_cfg;
        off_cfg.url_prefix = "/off";
        off_cfg.enable_cache = false;

        TestStaticServer srv;
        srv.server().GET("/on/*filepath", kale::static_files(on_cfg));
        srv.server().GET("/off/*filepath", kale::static_files(off_cfg));
        srv.start();

        auto res_on = srv.get("/on/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(res_on.status, 200);
        CHECK_EQ(res_on.header("Content-Encoding"), "zstd");
        CHECK_EQ(res_on.header("Vary"), "Accept-Encoding");
        std::string decoded;
        REQUIRE(kale::Compress::unzstd(res_on.body, decoded));
        CHECK_EQ(decoded, payload_4k);

        auto res_off = srv.get("/off/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(res_off.status, 200);
        CHECK(res_off.header("Content-Encoding").empty());
        CHECK(res_off.header("Vary").empty());
        CHECK(res_off.header("ETag").starts_with("W/\""));
        CHECK_EQ(res_off.body, payload_4k);
    }

    SUBCASE("External FileCache owns precompress/variant settings without mutation") {
        kale::FileCacheConfig ext_zstd_cfg;
        ext_zstd_cfg.precompress = true;
        ext_zstd_cfg.min_compress_size = 1024;
        kale::FileCache ext_zstd(ext_zstd_cfg);

        kale::FileCacheConfig ext_plain_cfg;
        ext_plain_cfg.precompress = false;
        kale::FileCache ext_plain(ext_plain_cfg);

        kale::StaticFilesConfig cfg_to_zstd;
        cfg_to_zstd.root_dir = dir_a.str();
        cfg_to_zstd.url_prefix = "/ext_zstd";
        cfg_to_zstd.enable_cache = true;
        cfg_to_zstd.cache_config.precompress = false;

        kale::StaticFilesConfig cfg_to_plain;
        cfg_to_plain.root_dir = dir_a.str();
        cfg_to_plain.url_prefix = "/ext_plain";
        cfg_to_plain.enable_cache = true;
        cfg_to_plain.cache_config.precompress = true;
        cfg_to_plain.cache_config.min_compress_size = 512;

        TestStaticServer srv;
        srv.server().GET("/ext_zstd/*filepath", kale::static_files(cfg_to_zstd, ext_zstd));
        srv.server().GET("/ext_plain/*filepath", kale::static_files(cfg_to_plain, ext_plain));
        srv.start();

        auto res_zstd = srv.get("/ext_zstd/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(res_zstd.status, 200);
        CHECK_EQ(res_zstd.header("Content-Encoding"), "zstd");
        std::string decoded;
        REQUIRE(kale::Compress::unzstd(res_zstd.body, decoded));
        CHECK_EQ(decoded, payload_4k);

        auto res_plain = srv.get("/ext_plain/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(res_plain.status, 200);
        CHECK(res_plain.header("Content-Encoding").empty());
        CHECK_EQ(res_plain.body, payload_4k);
    }

    SUBCASE("Dual max_file_size gate in both directions and disabled cache") {
        kale::FileCacheConfig large_ext_cfg;
        large_ext_cfg.max_file_size = 8192;
        large_ext_cfg.precompress = true;
        large_ext_cfg.min_compress_size = 1024;
        auto large_ext = std::make_shared<kale::FileCache>(large_ext_cfg);

        kale::StaticFilesConfig small_static_cfg;
        small_static_cfg.root_dir = dir_a.str();
        small_static_cfg.url_prefix = "/gate_static";
        small_static_cfg.enable_cache = true;
        small_static_cfg.cache_config.max_file_size = 2048;

        kale::FileCacheConfig small_ext_cfg;
        small_ext_cfg.max_file_size = 2048;
        small_ext_cfg.precompress = true;
        small_ext_cfg.min_compress_size = 1024;
        kale::FileCache small_ext(small_ext_cfg);

        kale::StaticFilesConfig large_static_cfg;
        large_static_cfg.root_dir = dir_a.str();
        large_static_cfg.url_prefix = "/gate_ext";
        large_static_cfg.enable_cache = true;
        large_static_cfg.cache_config.max_file_size = 8192;

        kale::StaticFilesConfig disabled_cfg;
        disabled_cfg.root_dir = dir_a.str();
        disabled_cfg.url_prefix = "/disabled_ext";
        disabled_cfg.enable_cache = false;
        disabled_cfg.cache_config.max_file_size = 8192;

        kale::StaticFilesConfig null_ptr_cfg;
        null_ptr_cfg.root_dir = dir_a.str();
        null_ptr_cfg.url_prefix = "/null_ext";
        null_ptr_cfg.enable_cache = true;

        kale::StaticFilesConfig allow_cfg = large_static_cfg;
        allow_cfg.url_prefix = "/allow";

        TestStaticServer srv;
        srv.server().GET("/gate_static/*filepath", kale::static_files(small_static_cfg, large_ext));
        srv.server().GET("/gate_ext/*filepath", kale::static_files(large_static_cfg, small_ext));
        srv.server().GET("/disabled_ext/*filepath", kale::static_files(disabled_cfg, *large_ext));
        srv.server().GET("/null_ext/*filepath", kale::static_files(null_ptr_cfg, std::shared_ptr<kale::FileCache>{}));
        srv.server().GET("/allow/*filepath", kale::static_files(allow_cfg, large_ext));
        srv.start();

        auto r1 = srv.get("/gate_static/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(r1.status, 200);
        CHECK(r1.header("Content-Encoding").empty());
        CHECK(r1.header("ETag").starts_with("W/\""));
        CHECK_EQ(large_ext->size(), 0U);

        auto r2 = srv.get("/gate_ext/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(r2.status, 200);
        CHECK(r2.header("Content-Encoding").empty());
        CHECK(r2.header("ETag").starts_with("W/\""));
        CHECK_EQ(small_ext.size(), 0U);

        auto r3 = srv.get("/disabled_ext/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(r3.status, 200);
        CHECK(r3.header("Content-Encoding").empty());
        CHECK(r3.header("ETag").starts_with("W/\""));
        CHECK_EQ(large_ext->size(), 0U);

        auto r4 = srv.get("/null_ext/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(r4.status, 200);
        CHECK(r4.header("Content-Encoding").empty());
        CHECK(r4.header("ETag").starts_with("W/\""));

        auto r5 = srv.get("/allow/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(r5.status, 200);
        CHECK_EQ(r5.header("Content-Encoding"), "zstd");
        CHECK_EQ(large_ext->size(), 1U);
    }

    SUBCASE("Shared external FileCache isolates roots and respects per-handler settings") {
        kale::FileCacheConfig shared_cfg;
        shared_cfg.precompress = true;
        shared_cfg.min_compress_size = 1024;
        shared_cfg.max_file_size = 8192;
        kale::FileCache shared_cache(shared_cfg);

        kale::StaticFilesConfig cfg_a;
        cfg_a.root_dir = dir_a.str();
        cfg_a.url_prefix = "/a";
        cfg_a.enable_cache = true;
        cfg_a.cache_config.max_file_size = 8192;

        kale::StaticFilesConfig cfg_b;
        cfg_b.root_dir = dir_b.str();
        cfg_b.url_prefix = "/b";
        cfg_b.enable_cache = true;
        cfg_b.cache_config.max_file_size = 2048;

        TestStaticServer srv;
        srv.server().GET("/a/*filepath", kale::static_files(cfg_a, shared_cache));
        srv.server().GET("/b/*filepath", kale::static_files(cfg_b, shared_cache));
        srv.start();

        auto ra = srv.get("/a/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(ra.status, 200);
        CHECK_EQ(ra.header("Content-Encoding"), "zstd");
        std::string decoded_a;
        REQUIRE(kale::Compress::unzstd(ra.body, decoded_a));
        CHECK_EQ(decoded_a, payload_4k);
        CHECK_EQ(shared_cache.size(), 1U);

        auto rb = srv.get("/b/bundle.js", {{"Accept-Encoding", "zstd"}});
        CHECK_EQ(rb.status, 200);
        CHECK(rb.header("Content-Encoding").empty());
        CHECK(rb.header("ETag").starts_with("W/\""));
        CHECK_EQ(rb.body, payload_b);
        CHECK_EQ(shared_cache.size(), 1U);
    }
}

TEST_CASE("FileCache: static_files and serve_cached_file merge equivalent path spellings") {
    ScopedTempDir tmp;
    ScopedTempDir other_tmp;

    const std::string html = "<!doctype html><html><body>Aliased UI Index</body></html>";
    const std::string other_html = "<!doctype html><html><body>Unrelated UI Index</body></html>";
    tmp.write_file("site/ui/index.html", html);
    other_tmp.write_file("site/ui/index.html", other_html);

    kale::FileCacheConfig cache_cfg;
    cache_cfg.check_mtime = false;
    kale::FileCache cache(cache_cfg);

    const std::string site = (tmp.path() / "site").string();
    const std::string site_dot = tmp.str() + "/./site";
    const std::string site_slash = tmp.str() + "//site";
    const std::string html_path = (tmp.path() / "site/ui/index.html").string();
    const std::string html_path_dot = tmp.str() + "/./site/ui/index.html";
    const std::string html_path_slash = tmp.str() + "//site/ui/index.html";
    const std::string other_root = (other_tmp.path() / "site").string();
    const std::string other_html_path = (other_tmp.path() / "site/ui/index.html").string();

    auto static_cfg = [](std::string root, std::string prefix) {
        kale::StaticFilesConfig cfg;
        cfg.root_dir = std::move(root);
        cfg.url_prefix = std::move(prefix);
        cfg.enable_cache = true;
        return cfg;
    };

    TestStaticServer srv;
    srv.server().GET("/plain/*filepath", kale::static_files(static_cfg(site, "/plain"), cache));
    srv.server().GET("/dot/*filepath", kale::static_files(static_cfg(site_dot, "/dot"), cache));
    srv.server().GET("/slash/*filepath", kale::static_files(static_cfg(site_slash, "/slash"), cache));
    srv.server().GET("/other/*filepath", kale::static_files(static_cfg(other_root, "/other"), cache));
    srv.server().GET("/served_plain", [html_path, &cache](kale::Context &ctx) -> coke::Task<void> {
        co_await kale::serve_cached_file(ctx, html_path, cache);
    });
    srv.server().GET("/served_dot", [html_path_dot, &cache](kale::Context &ctx) -> coke::Task<void> {
        co_await kale::serve_cached_file(ctx, html_path_dot, cache);
    });
    srv.server().GET("/served_slash", [html_path_slash, &cache](kale::Context &ctx) -> coke::Task<void> {
        co_await kale::serve_cached_file(ctx, html_path_slash, cache);
    });
    srv.start();

    auto res_plain = srv.get("/plain/ui/index.html");
    REQUIRE_EQ(res_plain.status, 200);
    CHECK_EQ(res_plain.body, html);
    const std::string etag = res_plain.header("ETag");
    REQUIRE_FALSE(etag.empty());
    auto entry = cache.get_resident(html_path);
    REQUIRE_NE(entry, nullptr);
    const auto *stable_entry = entry.get();
    CHECK_EQ(cache.size(), 1U);
    CHECK_EQ(cache.resident_bytes(), html.size());

    struct AliasRoute {
        const char *route;
        const std::string *cache_key;
    };
    const AliasRoute aliases[] = {
        {"/dot/ui/index.html", &html_path_dot},
        {"/slash/ui/index.html", &html_path_slash},
        {"/served_plain", &html_path},
        {"/served_dot", &html_path_dot},
        {"/served_slash", &html_path_slash},
    };
    for (const auto &alias : aliases) {
        auto res = srv.get(alias.route);
        CHECK_EQ(res.status, 200);
        CHECK_EQ(res.body, html);
        CHECK_EQ(res.header("ETag"), etag);
        CHECK_EQ(cache.get_resident(*alias.cache_key).get(), stable_entry);
    }

    CHECK_EQ(cache.size(), 1U);
    CHECK_EQ(cache.resident_bytes(), html.size());
    CHECK_EQ(cache.get_resident(html_path).get(), stable_entry);
    CHECK_EQ(cache.get_resident(html_path_dot).get(), stable_entry);
    CHECK_EQ(cache.get_resident(html_path_slash).get(), stable_entry);

    auto res_other = srv.get("/other/ui/index.html");
    CHECK_EQ(res_other.status, 200);
    CHECK_EQ(res_other.body, other_html);
    CHECK_EQ(cache.size(), 2U);
    CHECK_EQ(cache.resident_bytes(), html.size() + other_html.size());
    auto other_entry = cache.get_resident(other_html_path);
    REQUIRE_NE(other_entry, nullptr);
    CHECK_NE(other_entry.get(), stable_entry);

    auto res_repeat = srv.get("/served_slash");
    CHECK_EQ(res_repeat.status, 200);
    CHECK_EQ(res_repeat.body, html);
    CHECK_EQ(cache.size(), 2U);
    CHECK_EQ(cache.resident_bytes(), html.size() + other_html.size());
    CHECK_EQ(cache.get_resident(html_path).get(), stable_entry);
}

TEST_CASE("FileCache: key_for canonicalizes separators and standalone dots only") {
    const std::string canonical = kale::FileCache::key_for("ui/index.html");
    CHECK_EQ(canonical, "ui/index.html");
    CHECK_EQ(kale::FileCache::key_for("./ui/index.html"), canonical);
    CHECK_EQ(kale::FileCache::key_for("ui//index.html"), canonical);
    CHECK_EQ(kale::FileCache::key_for(".//ui//./index.html"), canonical);
    CHECK_EQ(kale::FileCache::key_for("/srv/site//ui/./index.html"), "/srv/site/ui/index.html");

    CHECK_NE(kale::FileCache::key_for("/ui/index.html"), canonical);
    CHECK_NE(kale::FileCache::key_for("/ui"), kale::FileCache::key_for("ui"));

    CHECK_EQ(kale::FileCache::key_for("ui/../index.html"), "ui/../index.html");
    CHECK_NE(kale::FileCache::key_for("ui/../index.html"), kale::FileCache::key_for("index.html"));
    CHECK_EQ(kale::FileCache::key_for("ui/./../index.html"), "ui/../index.html");

    CHECK_EQ(kale::FileCache::key_for("ui/.hidden"), "ui/.hidden");
    CHECK_EQ(kale::FileCache::key_for("./ui/.env"), "ui/.env");
    CHECK_NE(kale::FileCache::key_for("ui/.hidden"), kale::FileCache::key_for("ui/hidden"));
}

} // TEST_SUITE("static_cache")
