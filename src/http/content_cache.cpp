#include "kale/http/content_cache.h"

#include <list>
#include <mutex>
#include <unordered_map>
#include <utility>

namespace kale {

class ContentCache::Impl {
public:
    explicit Impl(ContentCacheConfig config) : config_(config) {}

    std::shared_ptr<const std::string> get(std::string_view key) {
        std::lock_guard lock(mutex_);
        const auto it = index_.find(key);
        if (it == index_.end()) return {};
        entries_.splice(entries_.begin(), entries_, it->second);
        return it->second->bytes;
    }

    bool put(std::string key, std::string bytes) {
        if (config_.max_entries == 0 || config_.max_bytes == 0 || bytes.size() > config_.max_bytes) {
            return false;
        }
        auto payload = std::make_shared<const std::string>(std::move(bytes));
        const auto charge = payload->size();
        std::lock_guard lock(mutex_);
        const auto it = index_.find(key);
        if (it != index_.end()) {
            auto &entry = *it->second;
            resident_bytes_ -= entry.bytes->size();
            entry.bytes.swap(payload);
            entries_.splice(entries_.begin(), entries_, it->second);
        } else {
            entries_.push_front({std::move(key), std::move(payload)});
            try {
                index_.emplace(entries_.front().key, entries_.begin());
            } catch (...) {
                entries_.pop_front();
                throw;
            }
        }

        // The new front entry is not yet charged. Subtraction avoids byte-count overflow.
        while (entries_.size() > config_.max_entries || resident_bytes_ > config_.max_bytes - charge) {
            const auto &oldest = entries_.back();
            resident_bytes_ -= oldest.bytes->size();
            index_.erase(oldest.key);
            entries_.pop_back();
        }
        resident_bytes_ += charge;
        return true;
    }

    bool erase(std::string_view key) {
        std::lock_guard lock(mutex_);
        const auto it = index_.find(key);
        if (it == index_.end()) return false;
        const auto entry = it->second;
        resident_bytes_ -= entry->bytes->size();
        index_.erase(it);
        entries_.erase(entry);
        return true;
    }

    void clear() {
        std::lock_guard lock(mutex_);
        index_.clear();
        entries_.clear();
        resident_bytes_ = 0;
    }

    std::size_t size() {
        std::lock_guard lock(mutex_);
        return entries_.size();
    }

    std::size_t resident_bytes() {
        std::lock_guard lock(mutex_);
        return resident_bytes_;
    }

private:
    struct Entry {
        std::string key;
        std::shared_ptr<const std::string> bytes;
    };

    const ContentCacheConfig config_;
    std::mutex mutex_;
    std::list<Entry> entries_;
    // Index keys borrow the corresponding list node and are removed first.
    std::unordered_map<std::string_view, std::list<Entry>::iterator> index_;
    std::size_t resident_bytes_{0};
};

ContentCache::ContentCache(ContentCacheConfig config) : impl_(std::make_unique<Impl>(config)) {}
ContentCache::~ContentCache() = default;

std::shared_ptr<const std::string> ContentCache::get(std::string_view key) const {
    return impl_->get(key);
}
bool ContentCache::put(std::string key, std::string bytes) {
    return impl_->put(std::move(key), std::move(bytes));
}
bool ContentCache::erase(std::string_view key) { return impl_->erase(key); }
void ContentCache::clear() { impl_->clear(); }
std::size_t ContentCache::size() const { return impl_->size(); }
std::size_t ContentCache::resident_bytes() const { return impl_->resident_bytes(); }

} // namespace kale
