# Content-Disposition Downloads

Kale formats `Content-Disposition` response headers with
`kale::format_content_disposition`, implementing RFC 6266 disposition types and
the RFC 5987 `filename*` extended parameter. Use it to choose between inline
rendering and attachment downloads without hand-building header strings.

```cpp
#include <string>
#include <string_view>
#include <kale/http/content_disposition.h>
#include <kale/core.h>

kale::Handler download(std::string_view filename, std::string_view body) {
    return [filename = std::string(filename), body = std::string(body)](kale::Context &ctx) {
        ctx.set_header("Content-Disposition",
                       kale::format_content_disposition(kale::ContentDispositionType::Attachment, filename));
        ctx.set_header("Content-Type", "application/octet-stream");
        ctx.string(body);
    };
}
```

`format_content_disposition` is a pure, allocation-bounded formatter; it does
not touch the response itself. Assign its result with `Context::set_header`.

## API

```cpp
namespace kale {

enum class ContentDispositionType { Inline, Attachment };

std::string format_content_disposition(ContentDispositionType type,
                                       std::string_view filename = "");

} // namespace kale
```

- `ContentDispositionType::Inline` emits `inline`; `Attachment` emits
  `attachment`.
- An absent or empty `filename` produces the bare disposition with no filename
  parameters.

## Formatting Contract

| Input filename | Generated header |
|---|---|
| `""` | `attachment` |
| `report.pdf` | `attachment; filename="report.pdf"` |
| `quarterly report.pdf` | `attachment; filename="quarterly report.pdf"; filename*=UTF-8''quarterly%20report.pdf` |
| `a"b\c.txt` | `inline; filename="a\"b\\c.txt"; filename*=UTF-8''a%22b%5Cc.txt` |
| `报告.txt` | `attachment; filename="______.txt"; filename*=UTF-8''%E6%8A%A5%E5%91%8A.txt` |

Rules applied in order:

1. Control bytes (`0x00`–`0x1F` and `0x7F`) are removed before formatting,
   which neutralizes CRLF and NUL header-injection attempts.
2. A quoted ASCII fallback is always written for a non-empty cleaned filename.
   `"` and `\` are backslash-escaped; bytes outside printable ASCII are
   replaced with `_`.
3. When the cleaned filename contains any byte outside the RFC 5987
   `attr-char` set (including spaces, quotes and non-ASCII UTF-8 bytes), the
   header also carries `filename*=UTF-8''...` with strict uppercase
   percent-encoding.

Clients that understand RFC 5987 prefer `filename*` and decode the UTF-8 name;
older clients fall back to the quoted ASCII parameter, so no filename is
truncated and no control byte reaches the wire.

## Verification

```bash
# Ask for an attachment download with a UTF-8 filename
curl -sD - -o /dev/null \
  "http://127.0.0.1:8080/download?name=report.pdf"
# Content-Disposition: attachment; filename="report.pdf"
```

Register the header before the first body write. The header value contains no
CR/LF bytes, so it is safe to pass through proxies and access logs unchanged.
