#ifndef KALE_HTTP_CONTENT_CACHE_H
#define KALE_HTTP_CONTENT_CACHE_H

#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

namespace kale {

struct ContentCacheConfig {
    std::size_t max_entries{1024};
    std::size_t max_bytes{64 * 1024 * 1024};
};

// Thread-safe LRU storage keyed by the application. Either limit at zero disables storage.
// The byte limit counts resident payload sizes, not handles retained by readers or overhead.
class ContentCache {
public:
    explicit ContentCache(ContentCacheConfig config = {});
    ~ContentCache();

    ContentCache(const ContentCache &) = delete;
    ContentCache &operator=(const ContentCache &) = delete;

    // A hit becomes most recently used. The immutable payload survives removal and eviction.
    std::shared_ptr<const std::string> get(std::string_view key) const;

    // Replaces an exact key. Rejected writes leave existing entries unchanged.
    bool put(std::string key, std::string bytes);
    bool erase(std::string_view key);
    void clear();

    std::size_t size() const;
    std::size_t resident_bytes() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kale

#endif // KALE_HTTP_CONTENT_CACHE_H
