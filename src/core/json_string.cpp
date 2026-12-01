#include "kale/core/internal/json_string.h"

#include <cstddef>

namespace kale::json_serialization {

void append_string(std::string &out, std::string_view text) {
    constexpr char hex[] = "0123456789abcdef";
    out.push_back('"');
    std::size_t run_start = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto ch = static_cast<unsigned char>(text[i]);
        std::string_view escape;
        switch (ch) {
            case '"': escape = "\\\""; break;
            case '\\': escape = "\\\\"; break;
            case '\b': escape = "\\b"; break;
            case '\f': escape = "\\f"; break;
            case '\n': escape = "\\n"; break;
            case '\r': escape = "\\r"; break;
            case '\t': escape = "\\t"; break;
            default: break;
        }
        if (escape.empty() && ch >= 0x20) continue;
        out.append(text.substr(run_start, i - run_start));
        if (escape.empty()) {
            const char unicode[] = {'\\', 'u', '0', '0', hex[ch >> 4], hex[ch & 0x0f]};
            out.append(unicode, sizeof(unicode));
        } else {
            out.append(escape);
        }
        run_start = i + 1;
    }
    if (run_start < text.size()) out.append(text.substr(run_start));
    out.push_back('"');
}

} // namespace kale::json_serialization
