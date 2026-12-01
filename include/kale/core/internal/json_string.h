#ifndef KALE_CORE_INTERNAL_JSON_STRING_H
#define KALE_CORE_INTERNAL_JSON_STRING_H

#include <string>
#include <string_view>

namespace kale::json_serialization {

// Used by installed serialization templates; not a public API.
void append_string(std::string &out, std::string_view text);

} // namespace kale::json_serialization

#endif // KALE_CORE_INTERNAL_JSON_STRING_H
