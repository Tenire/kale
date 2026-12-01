#include "kale/http/form.h"

#include "core/http_text.h"

#include "kale/core/context.h"
#include "kale/core/http_util.h"
#include "http/multipart_parser.h"

namespace kale {

namespace {

bool is_multipart_form_data(std::string_view ct) noexcept {
    constexpr std::string_view prefix = "multipart/form-data";
    if (!case_insensitive_equal(ct.substr(0, prefix.size()), prefix)) return false;
    if (ct.size() > prefix.size()) {
        char c = ct[prefix.size()];
        if (c != ';' && c != ' ' && c != '\t') return false;
    }
    return true;
}

} // namespace

std::map<std::string, std::string, std::less<>> parse_form(const Context &ctx) {
    if (!is_multipart_form_data(ctx.content_type())) return split_query(ctx.req_body());
    std::map<std::string, std::string, std::less<>> params;
    for (const auto &part : parse_multipart(ctx)) {
        if (part.filename.empty()) params.insert_or_assign(part.name, std::string(part.data));
    }
    return params;
}

std::string form(const Context &ctx, std::string_view key) {
    if (key.empty()) return {};
    if (is_multipart_form_data(ctx.content_type())) {
        const auto boundary = MultiPartParser::extract_boundary(ctx.content_type());
        if (boundary.empty()) return {};
        auto match = MultiPartParser::find_field(ctx.req_body(), boundary, key);
        return match ? std::string(*match) : std::string{};
    }

    std::string_view q = ctx.req_body();
    while (!q.empty()) {
        size_t amp = q.find('&');
        std::string_view field = (amp != std::string_view::npos) ? q.substr(0, amp) : q;
        if (!field.empty()) {
            size_t eq = field.find('=');
            std::string_view raw_k = (eq != std::string_view::npos) ? field.substr(0, eq) : field;
            if (!raw_k.empty() && url_decode_matches(raw_k, key)) {
                std::string_view raw_v = (eq != std::string_view::npos) ? field.substr(eq + 1) : std::string_view{};
                return url_decode(raw_v);
            }
        }
        if (amp == std::string_view::npos) break;
        q.remove_prefix(amp + 1);
    }
    return {};
}

bool has_form(const Context &ctx, std::string_view key) {
    if (key.empty()) return false;
    if (is_multipart_form_data(ctx.content_type())) {
        const auto boundary = MultiPartParser::extract_boundary(ctx.content_type());
        if (boundary.empty()) return false;
        return MultiPartParser::find_field(ctx.req_body(), boundary, key).has_value();
    }

    std::string_view q = ctx.req_body();
    while (!q.empty()) {
        size_t amp = q.find('&');
        std::string_view field = (amp != std::string_view::npos) ? q.substr(0, amp) : q;
        if (!field.empty()) {
            size_t eq = field.find('=');
            std::string_view raw_k = (eq != std::string_view::npos) ? field.substr(0, eq) : field;
            if (!raw_k.empty() && url_decode_matches(raw_k, key)) {
                return true;
            }
        }
        if (amp == std::string_view::npos) break;
        q.remove_prefix(amp + 1);
    }
    return false;
}

} // namespace kale
