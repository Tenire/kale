#ifndef KALE_UPLOAD_H
#define KALE_UPLOAD_H

#include <string>
#include <string_view>

#include "coke/task.h"
#include "kale/http/multipart.h"
namespace kale {

class Context;

// Returns zero or negative errno; a missing file field returns -ENOENT.
coke::Task<int> save_upload(const Context &ctx, std::string_view field, std::string dest, bool append = false);

// Returns zero or negative errno.
coke::Task<int> save_body(const Context &ctx, std::string dest, bool append = false);

// Keep file.data alive until completion. Returns zero or negative errno.
coke::Task<int> save_form_file(const FormFile &file, std::string dest, bool append = false);

} // namespace kale

#endif // KALE_UPLOAD_H
