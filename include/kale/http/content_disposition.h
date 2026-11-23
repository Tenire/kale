/**
 * @file content_disposition.h
 * @brief RFC 6266 `Content-Disposition` header formatter.
 */
#ifndef KALE_CONTENT_DISPOSITION_H
#define KALE_CONTENT_DISPOSITION_H

#include <string>
#include <string_view>

namespace kale {

enum class ContentDispositionType {
    Inline,
    Attachment
};

std::string format_content_disposition(ContentDispositionType type, std::string_view filename = "");

} // namespace kale

#endif // KALE_CONTENT_DISPOSITION_H
