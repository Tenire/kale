#ifndef KALE_CORE_PATH_SEGMENTS_H
#define KALE_CORE_PATH_SEGMENTS_H

#include <string_view>

namespace kale::detail {

// Skip empty and "." components; callers decide how to handle "..".
inline std::string_view next_path_segment(std::string_view &remaining) noexcept {
    while (!remaining.empty()) {
        const auto start = remaining.find_first_not_of('/');
        if (start == std::string_view::npos) {
            remaining = {};
            break;
        }
        remaining.remove_prefix(start);

        const auto end = remaining.find('/');
        const auto segment = remaining.substr(0, end);
        remaining.remove_prefix(end == std::string_view::npos ? remaining.size() : end + 1);
        if (segment != ".") {
            return segment;
        }
    }
    return {};
}

} // namespace kale::detail

#endif // KALE_CORE_PATH_SEGMENTS_H
