#ifndef KALE_UTIL_FILE_UTIL_H
#define KALE_UTIL_FILE_UTIL_H

#include <string>
#include <string_view>

#include "coke/task.h"

namespace kale {


// Owns the descriptor; destructor dispatches close to the file executor.
class FileDescriptor {
public:
    explicit FileDescriptor(int fd) noexcept : fd_(fd) {}
    ~FileDescriptor();
    FileDescriptor(const FileDescriptor &) = delete;
    FileDescriptor &operator=(const FileDescriptor &) = delete;

    int get() const noexcept { return fd_; }
    coke::Task<int> close();

private:
    int fd_;
};


class FileUtil {
public:
    FileUtil() = delete;

    // Borrows filepath and data until completion. Returns zero or negative errno.
    static coke::Task<int> write_file(
        const std::string &filepath,
        std::string_view data,
        bool append = false
    );

};

} // namespace kale

#endif // KALE_UTIL_FILE_UTIL_H
