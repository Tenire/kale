#ifndef KALE_CORE_CHECKSUM_H
#define KALE_CORE_CHECKSUM_H

#include <cstddef>
#include <string>
#include <string_view>

namespace kale {

// Not thread-safe. Nonempty updates require a valid buffer and an unfinalized accumulator.
class ChecksumVerifier {
public:
    virtual ~ChecksumVerifier() = default;

    virtual void reset() = 0;
    virtual void update(const void *buf, size_t len) = 0;
    void update(std::string_view data) { update(data.data(), data.size()); }
    // Finalizes and caches the lowercase digest until reset().
    virtual std::string hex_digest() = 0;
};

} // namespace kale

#endif // KALE_CORE_CHECKSUM_H
