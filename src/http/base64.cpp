#include "http/base64.h"

#include "http/base64_codec.h"

namespace kale {
std::string Base64::encode_url(const unsigned char *data, size_t len) {
    return encode_base64_bytes({data, len}, Base64Alphabet::Url, false);
}

std::optional<std::string> Base64::decode_url(std::string_view input) {
    return decode_base64_bytes<std::string>(input, Base64Alphabet::Url, Base64Padding::Optional);
}

std::string Base64::encode(const unsigned char *data, size_t len) {
    return encode_base64_bytes({data, len}, Base64Alphabet::Standard, true);
}

std::optional<std::string> Base64::decode(std::string_view input) {
    return decode_base64_bytes<std::string>(input, Base64Alphabet::Standard, Base64Padding::Required);
}

} // namespace kale
