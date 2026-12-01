#ifndef KALE_RESUMABLE_UPLOAD_H
#define KALE_RESUMABLE_UPLOAD_H

#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "coke/task.h"
#include "kale/core/checksum.h"

namespace kale {


struct UploadSessionInfo {
    std::string upload_id;
    std::string target_path;
    uint64_t total_size{0};
    size_t part_size{0};
    uint32_t total_parts{0};
    std::vector<uint32_t> completed_parts;
    bool is_completed{false};
};

/**
 * @brief In-memory coordinator for resumable uploads.
 * Must outlive pending tasks. Tasks return zero or negative errno; task creation may throw.
 */
class ResumableUploadCoordinator {
public:
    ResumableUploadCoordinator();
    ~ResumableUploadCoordinator();

    ResumableUploadCoordinator(const ResumableUploadCoordinator &) = delete;
    ResumableUploadCoordinator &operator=(const ResumableUploadCoordinator &) = delete;
    ResumableUploadCoordinator(ResumableUploadCoordinator &&) = delete;
    ResumableUploadCoordinator &operator=(ResumableUploadCoordinator &&) = delete;

    // Path reservations are lexical and do not resolve symlinks.
    coke::Task<int> init_session(
        std::string upload_id,
        std::string target_path,
        uint64_t total_size,
        size_t part_size
    );

    /**
     * @brief Writes a full part or the final remainder.
     * Borrows data and verifier until completion. Checksum mismatch returns -EBADMSG before writing.
     */
    coke::Task<int> write_part(
        std::string upload_id,
        uint32_t part_number,
        std::string_view data,
        std::string expected_checksum = "",
        ChecksumVerifier *verifier = nullptr
    );

    std::optional<UploadSessionInfo> get_session(const std::string &upload_id) const;

    // Returns -EBUSY until all parts finish. Borrows final_checksum to compute, not validate, a digest.
    coke::Task<int> complete_session(
        std::string upload_id,
        ChecksumVerifier *final_checksum = nullptr
    );

    // Removes partial files; returns -EBUSY while writes are active.
    coke::Task<int> abort_session(std::string upload_id);

    // Returns -EBUSY while writes are active.
    coke::Task<int> clear();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kale

#endif // KALE_RESUMABLE_UPLOAD_H
