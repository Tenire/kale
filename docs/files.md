# Static File Serving & Byte-Range Downloads

This guide explains how to serve static assets, configure in-memory LRU caching, and implement asynchronous file streaming with RFC 9110 §14 byte-range support in Kale.

The complete runnable code for this guide is located at [`examples/file_service.cpp`](../examples/file_service.cpp).

---

## Building and Running

Compile and launch the file service example using native `xmake`:

```bash
# Build the binary target
xmake build example_file_service

# Run on default port 8080 from repository root
xmake run example_file_service

# Or run on an OS-assigned ephemeral port
xmake run example_file_service 0
```

### Environment Variables & Working Directory

By default, the service resolves assets from `examples/assets` relative to the current working directory. You can point the service to an alternative directory by setting `KALE_EXAMPLE_FILES`:

```bash
KALE_EXAMPLE_FILES=/var/www/static xmake run example_file_service 8080
```

When started, the service prints its listening URL:
```
Listening on http://127.0.0.1:8080/
```

Press `Ctrl+C` or send `SIGTERM` to gracefully stop the service.

---

## Architecture & Minimal Libraries

File serving in Kale is split across two core layers:

| Component | Header | Library | Description |
|---|---|---|---|
| `static_files` | `#include "kale/http/static_files.h"` | `kale_http` | Router handler for filesystem trees with ETag and caching |
| `FileCache` | `#include "kale/http/file_cache.h"` | `kale_http` | Coroutine-safe LRU cache avoiding cache stampedes |
| `send_file` / `send_file_range` | `#include "kale/http/file_response.h"` | `kale_http` | Direct coroutine file streaming using non-blocking `coke::pread` |
| Byte-range helpers | `#include "kale/http/range.h"` | `kale_http` | Zero-allocation `Range` / `If-Range` parsing, resolution, and response helpers |
| `format_content_disposition` | `#include "kale/http/content_disposition.h"` | `kale_http` | RFC 6266 / RFC 5987 `Content-Disposition` builder |
| `Context` | `#include "kale/core/context.h"` | `kale_core` | Core request/response context |

---

## Static File Serving (`static_files`)

The `static_files` helper creates a `kale::Handler` that serves files under a specified root directory. It automatically matches against a Radix Tree wildcard parameter (`*filepath`).

```cpp
#include <string>

// Convenience headers (active):
#include <kale/core.h>
#include <kale/http.h>

// Precise headers (alternative; comment the convenience group before enabling):
// #include "kale/core/http_server.h"
// #include "kale/http/static_files.h"

void configure_static_routes(kale::HttpServer &server, const std::string &files_dir) {
    server.GET("/static/*filepath", kale::static_files(files_dir));
    server.HEAD("/static/*filepath", kale::static_files(files_dir));
}
```

### Features Built into `static_files`

1. **Automatic MIME Types**: Infers `Content-Type` based on file extension (e.g., `.html` -> `text/html; charset=utf-8`, `.txt` -> `text/plain; charset=utf-8`, `.css` -> `text/css; charset=utf-8`).
2. **HTTP Caching Headers**: Generates strong `ETag` and `Last-Modified` timestamps.
3. **Conditional Requests**: Evaluates `If-None-Match` and `If-Modified-Since` headers and returns `304 Not Modified` without transmitting file bodies.
4. **Path Traversal Protection**: Inspects each path segment, rejects `..` traversal with `403 Forbidden`, and prevents escaping the configured root directory.
5. **Symlink Boundary Enforcement**: Rejects symlinks by default (`allow_symlinks = false`) to avoid leaking files outside the intended web root.

---

## In-Memory LRU File Caching

For high-throughput endpoints serving frequent small assets, configure an in-memory LRU cache using `StaticFilesConfig`:

```cpp
#include <string>

// Convenience headers (active):
#include <kale/core.h>
#include <kale/http.h>

// Precise headers (alternative; comment the convenience group before enabling):
// #include "kale/core/http_server.h"
// #include "kale/http/file_cache.h"
// #include "kale/http/static_files.h"

void configure_cached_routes(kale::HttpServer &server, const std::string &files_dir) {
    kale::StaticFilesConfig cache_cfg;
    cache_cfg.root_dir = files_dir;
    cache_cfg.url_prefix = "/cached";
    cache_cfg.enable_cache = true;
    cache_cfg.cache_config.capacity = 512;
    cache_cfg.cache_config.max_file_size = 2 * 1024 * 1024;
    cache_cfg.cache_config.check_mtime = true;

    server.GET("/cached/*filepath", kale::static_files(cache_cfg));
    server.HEAD("/cached/*filepath", kale::static_files(cache_cfg));
}
```

Cached files are loaded asynchronously using `coke::LruCache`'s `get_or_create` coroutine mechanism, preventing the "thundering herd" problem when many concurrent requests access an uncached file simultaneously.

---

## Direct Asynchronous File & Range Streaming

When you need custom routing logic, access control, or custom headers (such as `Content-Disposition: attachment`), use `kale::send_file` and `kale::send_file_range`:

```cpp
#include <filesystem>
#include <string>
#include <string_view>

#include "coke/task.h"

// Convenience headers (active):
#include <kale/core.h>
#include <kale/stream.h>
#include <kale/http/content_disposition.h>

// Precise headers (alternative; comment the convenience group before enabling):
// #include "kale/core/context.h"
// #include "kale/core/http_server.h"
// #include "kale/http/file_response.h"
// #include "kale/http/content_disposition.h"

void register_download_route(kale::HttpServer &server, const std::string &files_dir) {
    server.GET("/download/:filename", [files_dir](kale::Context &ctx) -> coke::Task<void> {
        std::string_view filename = ctx.param("filename");

        if (filename.empty() || filename.find('/') != std::string_view::npos ||
            filename.find('\\') != std::string_view::npos || filename == ".." || filename == ".") {
            ctx.set_status(kale::HttpStatus::Forbidden).string("403 Forbidden: Invalid filename\n");
            co_return;
        }

        std::filesystem::path target = std::filesystem::path(files_dir) / filename;
        std::error_code ec;
        if (!std::filesystem::is_regular_file(target, ec)) {
            ctx.set_status(kale::HttpStatus::NotFound).string("404 Not Found: File not found\n");
            co_return;
        }

        ctx.set_header("Content-Disposition",
                       kale::format_content_disposition(
                           kale::ContentDispositionType::Attachment, filename));

        if (ctx.has_header("Range")) {
            co_await kale::send_file_range(ctx, target.string(), ctx.header("Range"));
        } else {
            co_await kale::send_file(ctx, target.string());
        }
    });
}
```

### Protocol Details & Status Codes

- **Full File Request (`send_file`)**: Returns `200 OK` with `Content-Type`, `Content-Length`, and streamed body blocks.
- **Valid Byte Range (`send_file_range`)**: When `Range: bytes=0-20` is sent, returns `206 Partial Content`, `Content-Range: bytes 0-20/357`, and transmits exactly 21 bytes.
- **Unsatisfiable Range**: If the requested offset exceeds the file length (e.g. `bytes=5000-6000`), returns `416 Range Not Satisfiable` with `Content-Range: bytes */357`.
- **Case-insensitive unit**: `Range: BYTES=0-20` is accepted (RFC 9110 §14.1).
- **Multi-range requests** (`bytes=0-1,3-4`) are not encoded as `multipart/byteranges`; the `Range` header is ignored and the full `200 OK` response is served, as permitted by RFC 9110 §14.2.
- **Oversized offsets** saturate instead of wrapping: `bytes=0-18446744073709551615` clamps to the end of the file.
- **`If-Range`** is honored only for a strong entity-tag match or an `HTTP-date` that exactly equals a `Last-Modified` value the origin treats as a strong validator; mismatches, weak validators, and static-file mtimes (which are not proven strong) cause the full `200 OK` response.

### Range Helper API

For custom storage backends or manual response construction, `kale/http/range.h` exposes the same zero-allocation parsing used by `static_files` and `send_file_range`:

```cpp
#include "kale/http/range.h"

kale::ResolvedByteRange range = kale::parse_byte_range(header_value, total_size);
if (range.status == kale::ByteRangeResolveStatus::Satisfiable) {
    kale::apply_partial_content_headers(ctx, range); // 206 + Content-Range + Content-Length
} else if (range.status == kale::ByteRangeResolveStatus::Unsatisfiable) {
    kale::reply_range_not_satisfiable(ctx, total_size); // 416 + Content-Range: bytes */N
}
```

The two-stage API (`parse_byte_range_spec` followed by `resolve_byte_range`) lets callers cache the syntactic parse while resolving against the actual representation size. `evaluate_if_range` evaluates `If-Range` independently, and `format_content_range` / `format_unsatisfiable_content_range` build header values directly.

### Serving Generated Representations

`kale/http/representation.h` wraps conditional evaluation, range selection, framing, and bounded streaming for bodies produced on demand:

```cpp
#include <algorithm>
#include <cstring>
#include <utility>

#include "kale/http/representation.h"

using namespace kale;

// The task owns the callable. The destination span is valid until each read completes.
struct InMemoryBody {
    std::string bytes; // owned by the callable, not by the request
};

coke::Task<RepresentationResult> serve_generated(Context &ctx) {
    RepresentationMetadata meta;
    meta.content_type = "application/octet-stream";
    meta.etag = "\"generated-v1\"";
    meta.length = 4096;

    RepresentationReader reader =
        [body = InMemoryBody{std::string(4096, 'x')}](uint64_t offset,
                                                     std::span<char> buffer) -> coke::Task<std::size_t> {
            const std::size_t available = offset < body.bytes.size()
                                              ? body.bytes.size() - offset
                                              : 0;
            const std::size_t count = std::min(buffer.size(), available);
            if (count != 0) std::memcpy(buffer.data(), body.bytes.data() + offset, count);
            co_return count;
        };

    co_return co_await serve_representation(ctx, std::move(meta), std::move(reader));
}
```

`serve_representation` evaluates preconditions before `Range`, ignores `Range` for `HEAD`, and never invokes the reader for metadata-only outcomes: `304`, `412`, `416`, `HEAD`, and zero-length representations. A nonempty `GET` reads the first bytes before committing, so an early source failure still becomes a normal `500`; after commitment the body is streamed with the declared `Content-Length`, and a short, oversized, or throwing source aborts the stream instead of ending it. Because the response is committed as a stream, outer compression middleware leaves the representation, `HEAD`, and zero-length bodies untouched. `RepresentationResult` separates `Completed` (including staged HTTP error/304 replies) from `Disconnected`, `SourceFailed`, and `TransportFailed`. Both serving overloads throw `std::logic_error` if the response has been sent or streaming has already started.

### Opening a Source for the Selected Interval

Use `prepare_representation(ctx, metadata)` when opening the source requires an exact byte interval. It neither opens the source nor modifies the response. `plan.status()` reports the planned HTTP status; `plan.body_interval()` gives an absolute `offset` and `length`, or no interval when no representation bytes will be sent.

If the plan has an interval, the application can open that interval once and adapt the open stream to a `RepresentationReader`. The reader receives absolute offsets into the complete representation, not offsets relative to the open interval. Pass the reader and `std::move(plan)` to `serve_representation`; for a plan without an interval, pass an empty reader.

If opening fails, discard the plan before calling `serve_representation`. If the application has authorized a replacement representation, prepare a new plan from its metadata against the same request. Do not reuse the original interval or validators. A plan is move-only and valid only with its originating live `Context`. Once serving starts, use the normal transfer result; a failure is not a request to serve a replacement.

### Caching Application-Provided Bytes

Use `kale/http/content_cache.h` for optional, in-process storage of application-provided content. The application authorizes access, selects the representation, and chooses a key that identifies its version and variant. Call `ContentCache::get(key)` for an exact lookup, and `put(key, bytes)` only when the application wants to retain the complete payload. A miss does not start a read. For example, a small range miss can go straight to the source without filling the whole object into the cache.

On a hit, capture the immutable payload handle by value in a `RepresentationReader`, and use the selected representation's own length and validators. A handle remains valid if `erase`, `clear`, replacement, or eviction removes its entry. The cache byte limit counts resident payloads, not payloads still held by readers. Encoded variants can be stored under separate keys; selection and compression stay with the application.

---

## Practical `curl` Interactions

### 1. Fetching a Static File

```bash
curl -i http://127.0.0.1:8080/static/hello.txt
```

Response:
```http
HTTP/1.1 200 OK
Accept-Ranges: bytes
Content-Length: 357
Content-Type: text/plain; charset=utf-8
ETag: "165-..."
Last-Modified: Sat, 08 Nov 2026 15:01:00 GMT
Server: Kale

Hello from Kale C++20 Framework!
This is a sample text asset served by Kale's asynchronous file service.
...
```

### 2. Validating 304 Not Modified Caching

```bash
curl -i -H 'If-None-Match: "165-..."' http://127.0.0.1:8080/static/hello.txt
```

Response:
```http
HTTP/1.1 304 Not Modified
ETag: "165-..."
Server: Kale
```

### 3. Requesting a Byte Range (RFC 9110 §14)

```bash
curl -i -H "Range: bytes=0-25" http://127.0.0.1:8080/download/hello.txt
```

Response:
```http
HTTP/1.1 206 Partial Content
Accept-Ranges: bytes
Content-Disposition: attachment; filename="hello.txt"
Content-Length: 26
Content-Range: bytes 0-25/357
Content-Type: text/plain; charset=utf-8
Server: Kale

Hello from Kale C++20 Fram
```

### 4. Unsatisfiable Range Handling

```bash
curl -i -H "Range: bytes=9000-9500" http://127.0.0.1:8080/download/hello.txt
```

Response:
```http
HTTP/1.1 416 Range Not Satisfiable
Content-Range: bytes */357
Server: Kale
```

---

## Security & Concurrency Considerations

1. **Non-Blocking File I/O**: File reads are executed via `coke::pread` on worker threads, preventing physical worker threads from stalling while reading slow storage.
2. **Finite Request Bounds**: Global body size limits configured on `HttpServerParams` protect against memory exhaustion attacks.
3. **No Root Escapes**: Both `static_files` and custom download endpoints strictly prohibit traversal (`..`) and absolute path injection.
