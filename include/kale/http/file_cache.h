#ifndef KALE_FILE_CACHE_H
#define KALE_FILE_CACHE_H

#include <cstddef>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>

#include "coke/task.h"

namespace kale {

struct FileCacheEntry {
    std::string path_key;
    std::string content;
    std::string zstd_content;
    std::string gzip_content;
    std::string etag;
    std::string last_modified;
    std::string mime_type;
    timespec mtime{};
    size_t size{0};
};

struct FileCacheConfig {
    size_t capacity{1024};
    size_t max_file_size{4 * 1024 * 1024};
    size_t max_cache_bytes{64 * 1024 * 1024}; // Zero disables the byte limit.
    bool check_mtime{true};
    bool precompress{false};
    size_t min_compress_size{1024};
    int zstd_level{9};
    int gzip_level{6};
};

/**
 * @brief In-memory LRU file cache with coalesced loads.
 * Resident byte accounting excludes payloads held only by readers.
 */
class FileCache {
public:
    explicit FileCache(FileCacheConfig config = {});
    ~FileCache();

    FileCache(const FileCache &) = delete;
    FileCache &operator=(const FileCache &) = delete;
    FileCache(FileCache &&) noexcept;
    FileCache &operator=(FileCache &&) noexcept;

    /// Collapse repeated / and standalone . in cache keys without resolving .. or symlinks.
    /// Both load and lookup use this spelling; relative and absolute keys stay distinct.
    static std::string key_for(std::string_view path);

    std::shared_ptr<const FileCacheEntry> get_resident(const std::string &path_key) const;

    /// Keep open_fd open until completion. A failed load returns nullptr.
    coke::Task<std::shared_ptr<const FileCacheEntry>> get_or_load(
        std::string path_key,
        int open_fd,
        size_t file_size,
        timespec mtime,
        std::string mime_type
    );

    void clear();

    size_t size() const noexcept;

    size_t capacity() const noexcept;

    size_t resident_bytes() const noexcept;

    size_t max_cache_bytes() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kale

#endif // KALE_FILE_CACHE_H
