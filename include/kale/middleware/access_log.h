#ifndef KALE_MIDDLEWARE_ACCESS_LOG_H
#define KALE_MIDDLEWARE_ACCESS_LOG_H

#include <chrono>
#include <functional>
#include <string>

#include "kale/core/router.h"

namespace kale {

struct AccessLogRecord {
    std::string method;
    std::string target;
    std::string route_pattern; // Empty for unmatched or 405 requests.
    int status_code{0};
    std::chrono::microseconds duration{0};
    std::string request_id; // Populated from RequestId attachment when present.
    bool downstream_exception{false};
    bool response_committed{false};
};

using AccessLogSink = std::function<void(AccessLogRecord)>;

// The sink runs synchronously on worker threads and must be thread-safe.
// Sink failures are isolated. Duration excludes wire delivery.
Middleware access_log(AccessLogSink sink);

} // namespace kale

#endif // KALE_MIDDLEWARE_ACCESS_LOG_H
