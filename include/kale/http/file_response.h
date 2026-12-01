#ifndef KALE_FILE_RESPONSE_H
#define KALE_FILE_RESPONSE_H

#include <cstddef>
#include <string_view>

#include "coke/task.h"

namespace kale {

class Context;

// Sends [start, end). Returns zero on success or negative errno.
coke::Task<int> send_file(Context &ctx, std::string_view path, size_t start = 0, size_t end = static_cast<size_t>(-1));

// Returns zero on success or negative errno; an unsatisfied range stages 416.
coke::Task<int> send_file_range(Context &ctx, std::string_view path, std::string_view range_header);

} // namespace kale

#endif // KALE_FILE_RESPONSE_H
