#include "kale/client/http_client.h"
#include "http/base64.h"
#include "kale/core/http_util.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <utility>
#include "coke/condition.h"
#include "coke/sleep.h"
#include "kale/http/json.h"
#include "workflow/EndpointParams.h"
#include "workflow/HttpMessage.h"
#include "workflow/HttpUtil.h"
#include "workflow/PackageWrapper.h"
#include "workflow/RouteManager.h"
#include "workflow/StringUtil.h"
#include "workflow/URIParser.h"
#include "workflow/WFGlobal.h"
#include "workflow/WFNameService.h"
#include "workflow/WFTaskError.h"
#include "workflow/WFTaskFactory.h"

namespace kale {

namespace {

bool is_ip_literal(const std::string &host, std::string &normalized_ip) {
    if (host.empty()) {
        return false;
    }
    std::string candidate = host;
    if (candidate.size() >= 2 && candidate.front() == '[' && candidate.back() == ']') {
        candidate = candidate.substr(1, candidate.size() - 2);
    }
    struct in_addr ipv4{};
    if (::inet_pton(AF_INET, candidate.c_str(), &ipv4) == 1) {
        normalized_ip = std::move(candidate);
        return true;
    }
    struct in6_addr ipv6{};
    if (::inet_pton(AF_INET6, candidate.c_str(), &ipv6) == 1) {
        normalized_ip = std::move(candidate);
        return true;
    }
    return false;
}

std::shared_ptr<SSL_CTX> build_verified_ssl_ctx(const HttpTlsOptions &tls, const std::string &host) {
    std::shared_ptr<SSL_CTX> ctx(SSL_CTX_new(TLS_client_method()), &SSL_CTX_free);
    if (!ctx) {
        throw HttpClientError(HttpClientError::Code::TlsError, 0, "Failed to create SSL_CTX");
    }

    if (tls.use_default_ca_paths) {
        SSL_CTX_set_default_verify_paths(ctx.get());
    }
    if (!tls.ca_file.empty() || !tls.ca_path.empty()) {
        const char *ca_f = tls.ca_file.empty() ? nullptr : tls.ca_file.c_str();
        const char *ca_p = tls.ca_path.empty() ? nullptr : tls.ca_path.c_str();
        if (SSL_CTX_load_verify_locations(ctx.get(), ca_f, ca_p) != 1) {
            throw HttpClientError(HttpClientError::Code::TlsError, 0, "Failed to load TLS CA verify locations");
        }
    }

    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

    if (tls.verify_hostname) {
        X509_VERIFY_PARAM *param = SSL_CTX_get0_param(ctx.get());
        if (!param) {
            throw HttpClientError(HttpClientError::Code::TlsError, 0, "Failed to get X509_VERIFY_PARAM");
        }
        std::string ip_str;
        if (is_ip_literal(host, ip_str)) {
            if (X509_VERIFY_PARAM_set1_ip_asc(param, ip_str.c_str()) != 1) {
                throw HttpClientError(HttpClientError::Code::TlsError, 0, "Failed to set TLS verify IP: " + ip_str);
            }
        } else {
            if (X509_VERIFY_PARAM_set1_host(param, host.c_str(), host.size()) != 1) {
                throw HttpClientError(HttpClientError::Code::TlsError, 0, "Failed to set TLS verify host: " + host);
            }
        }
    }

    return ctx;
}

std::string build_authority(const ParsedURI &parsed) {
    std::string auth;
    if (parsed.scheme) {
        auth += parsed.scheme;
        auth += "://";
    }
    if (parsed.host) {
        auth += parsed.host;
    }
    if (parsed.port && parsed.port[0]) {
        auth += ":";
        auth += parsed.port;
    }
    return auth;
}

void remove_last_path_segment(std::string &path) {
    std::size_t slash_pos = path.rfind('/');
    if (slash_pos == std::string::npos) {
        path.clear();
    } else {
        path.erase(slash_pos);
    }
}

// RFC 3986 section 5.2.4. Only literal dot segments are removed, so
// percent-encoded dots and repeated slashes inside the path are preserved.
std::string remove_dot_segments(std::string path) {
    std::string resolved;
    while (!path.empty()) {
        if (path.compare(0, 3, "../") == 0) {
            path.erase(0, 3);
        } else if (path.compare(0, 2, "./") == 0) {
            path.erase(0, 2);
        } else if (path.compare(0, 3, "/./") == 0) {
            path.replace(0, 3, "/");
        } else if (path == "/.") {
            path = "/";
        } else if (path.compare(0, 4, "/../") == 0) {
            path.replace(0, 4, "/");
            remove_last_path_segment(resolved);
        } else if (path == "/..") {
            path = "/";
            remove_last_path_segment(resolved);
        } else if (path == "." || path == "..") {
            path.clear();
        } else {
            std::size_t next = path.find('/', path.front() == '/' ? 1 : 0);
            if (next == std::string::npos) {
                resolved += path;
                path.clear();
            } else {
                resolved.append(path, 0, next);
                path.erase(0, next);
            }
        }
    }
    return resolved;
}

std::string resolve_redirect_url(const std::string &base_url, const ParsedURI &base_parsed, const std::string &location) {
    if (location.empty()) {
        return "";
    }
    if (location.rfind("http://", 0) == 0 || location.rfind("https://", 0) == 0 ||
        location.rfind("HTTP://", 0) == 0 || location.rfind("HTTPS://", 0) == 0) {
        return location;
    }
    if (location.rfind("//", 0) == 0) {
        std::string scheme = base_parsed.scheme ? base_parsed.scheme : "http";
        return scheme + ":" + location;
    }
    if (location.front() == '#') {
        auto hash_pos = base_url.find('#');
        if (hash_pos != std::string::npos) {
            return base_url.substr(0, hash_pos) + location;
        }
        return base_url + location;
    }

    std::string authority = build_authority(base_parsed);
    std::string base_path = (base_parsed.path && base_parsed.path[0]) ? base_parsed.path : "/";

    std::string_view ref(location);
    std::size_t fragment_pos = ref.find('#');
    std::string_view fragment;
    if (fragment_pos != std::string_view::npos) {
        fragment = ref.substr(fragment_pos);
        ref = ref.substr(0, fragment_pos);
    }
    std::size_t query_pos = ref.find('?');
    std::string_view ref_path = ref.substr(0, query_pos);
    std::string_view ref_query;
    if (query_pos != std::string_view::npos) {
        ref_query = ref.substr(query_pos);
    }

    std::string resolved_path;
    if (ref_path.empty()) {
        resolved_path = base_path;
    } else if (ref_path.front() == '/') {
        resolved_path = remove_dot_segments(std::string(ref_path));
    } else {
        std::size_t slash_pos = base_path.rfind('/');
        std::string dir = (slash_pos != std::string::npos) ? base_path.substr(0, slash_pos + 1) : "/";
        resolved_path = remove_dot_segments(dir + std::string(ref_path));
    }

    std::string resolved = authority + resolved_path;
    if (!ref_query.empty()) {
        resolved.append(ref_query.data(), ref_query.size());
    }
    if (!fragment.empty()) {
        resolved.append(fragment.data(), fragment.size());
    }
    return resolved;
}

bool is_redirect_status(int status) noexcept {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

bool is_stale_redirect_header(const std::string &name) {
    return strcasecmp(name.c_str(), "Content-Length") == 0 ||
           strcasecmp(name.c_str(), "Transfer-Encoding") == 0 ||
           strcasecmp(name.c_str(), "Content-Type") == 0 ||
           strcasecmp(name.c_str(), "Content-Encoding") == 0 ||
           strcasecmp(name.c_str(), "Expect") == 0;
}

} // namespace

struct StreamState {
    std::mutex mutex;
    coke::Condition cond_headers;
    coke::Condition cond_data;

    std::shared_ptr<const std::string> request_body;
    std::shared_ptr<SSL_CTX> ssl_ctx_owner;
    std::string response_reason;
    std::vector<std::pair<std::string, std::string>> response_headers;
    int status_code{0};

    bool headers_ready{false};
    bool is_chunked{false};
    bool is_completed{false};
    bool is_cancelled{false};
    bool too_large{false};
    bool total_timeout_expired{false};
    bool policy_rejected{false};
    bool eof_delivered{false};

    bool has_total_deadline{false};
    std::chrono::steady_clock::time_point total_deadline{};
    std::size_t accumulated_bytes{0};
    std::size_t effective_limit{0};

    std::deque<std::string> chunk_queue;

    int task_state{0};
    int task_error{0};
    int timeout_reason{0};

    int configured_receive_timeout{-1};
    int configured_watch_timeout{-1};

    static int clamp_rem_ms(long long rem_count) noexcept {
        if (rem_count <= 0) return 1;
        if (rem_count > std::numeric_limits<int>::max()) return std::numeric_limits<int>::max();
        return static_cast<int>(rem_count);
    }

    static int clamp_to_deadline(int configured, int rem_ms) noexcept {
        if (configured >= 0 && configured < rem_ms) {
            return configured;
        }
        return rem_ms;
    }

    void expire_total_timeout(std::unique_lock<std::mutex> &lk) noexcept {
        total_timeout_expired = true;
        chunk_queue.clear();
        if (lk.owns_lock()) {
            lk.unlock();
        }
        cond_data.notify_all();
        cond_headers.notify_all();
    }

    bool update_deadline_timeouts(WFHttpTask *t, std::unique_lock<std::mutex> &lk) noexcept {
        if (!has_total_deadline) {
            return true;
        }
        auto now = std::chrono::steady_clock::now();
        if (now >= total_deadline) {
            t->set_watch_timeout(1);
            t->set_receive_timeout(1);
            expire_total_timeout(lk);
            return false;
        }
        int rem_ms = clamp_rem_ms(std::chrono::ceil<std::chrono::milliseconds>(total_deadline - now).count());
        if (configured_watch_timeout >= 0) {
            t->set_watch_timeout(clamp_to_deadline(configured_watch_timeout, rem_ms));
        } else {
            t->set_watch_timeout(rem_ms);
        }
        t->set_receive_timeout(clamp_to_deadline(configured_receive_timeout, rem_ms));
        return true;
    }

    bool on_headers(WFHttpTask *t, const protocol::HttpResponse *resp, bool has_body) {
        std::unique_lock<std::mutex> lk(mutex);
        if (is_cancelled || total_timeout_expired) {
            t->set_receive_timeout(0);
            return false;
        }
        if (!update_deadline_timeouts(t, lk)) {
            return false;
        }
        if (headers_ready) {
            return true;
        }

        const char *sc = resp->get_status_code();
        status_code = sc ? std::atoi(sc) : 200;
        const char *msg = resp->get_reason_phrase();
        response_reason = msg ? msg : "";

        protocol::HttpHeaderCursor cursor(resp);
        std::string name, val;
        while (cursor.next(name, val)) {
            response_headers.emplace_back(std::move(name), std::move(val));
        }
        is_chunked = resp->is_chunked();

        // HEAD and 304 can advertise a representation length without sending a body.
        if (has_body) {
            for (const auto &[k, v] : response_headers) {
                if (strcasecmp(k.c_str(), "Content-Length") != 0) {
                    continue;
                }
                const char *cl = v.c_str();
                char *end = nullptr;
                unsigned long long cl_val = std::strtoull(cl, &end, 10);
                if (end != cl && cl_val > effective_limit) {
                    too_large = true;
                    t->set_receive_timeout(0);
                    headers_ready = true;
                    lk.unlock();
                    cond_headers.notify_all();
                    cond_data.notify_all();
                    return false;
                }
                break;
            }
        }

        headers_ready = true;
        lk.unlock();
        cond_headers.notify_all();
        cond_data.notify_all();
        return true;
    }

    bool on_body_fragment(WFHttpTask *t, const void *data, std::size_t len) {
        std::unique_lock<std::mutex> lk(mutex);
        if (is_cancelled || total_timeout_expired) {
            t->set_receive_timeout(0);
            return false;
        }
        if (!update_deadline_timeouts(t, lk)) {
            return false;
        }
        if (len > 0) {
            if (accumulated_bytes + len > effective_limit) {
                too_large = true;
                t->set_receive_timeout(0);
                lk.unlock();
                cond_data.notify_all();
                return false;
            }
            accumulated_bytes += len;
            chunk_queue.emplace_back(static_cast<const char *>(data), len);
            lk.unlock();
            cond_data.notify_all();
        }
        return true;
    }

    void on_complete(WFHttpTask *t, bool was_policy_rejected) {
        std::unique_lock<std::mutex> lk(mutex);
        is_completed = true;
        task_state = t->get_state();
        task_error = t->get_error();
        timeout_reason = t->get_timeout_reason();
        if (was_policy_rejected) {
            policy_rejected = true;
        }
        request_body.reset();
        ssl_ctx_owner.reset();

        if (task_state == WFT_STATE_SYS_ERROR && task_error == EMSGSIZE) {
            too_large = true;
        }

        if (total_timeout_expired || (has_total_deadline && std::chrono::steady_clock::now() >= total_deadline)) {
            expire_total_timeout(lk);
            return;
        }
        if (is_cancelled) {
            chunk_queue.clear();
            if (lk.owns_lock()) {
                lk.unlock();
            }
            cond_headers.notify_all();
            cond_data.notify_all();
            return;
        }

        lk.unlock();
        cond_headers.notify_all();
        cond_data.notify_all();
    }

    void cancel() noexcept {
        std::unique_lock<std::mutex> lk(mutex);
        if (is_cancelled) {
            return;
        }
        is_cancelled = true;
        chunk_queue.clear();
        lk.unlock();
        cond_data.notify_all();
        cond_headers.notify_all();
    }
};

namespace {

class StreamResponseWrapper : public protocol::PackageWrapper {
public:
    StreamResponseWrapper(WFHttpTask *task,
                          protocol::HttpResponse *resp,
                          std::shared_ptr<StreamState> state,
                          bool is_head)
        : protocol::PackageWrapper(resp),
          task_(task),
          resp_(resp),
          state_(std::move(state)),
          is_head_(is_head) {
        resp_->parse_zero_body();
    }

    void reset_for_new_attempt(bool is_head) {
        phase_ = Phase::Headers;
        remaining_content_length_ = 0;
        is_head_ = is_head;
        resp_->parse_zero_body();
        this->set_message(resp_);
    }

    bool is_close_delimited_eof_ok() const noexcept {
        return phase_ == Phase::CloseDelimitedBody;
    }

protected:
    int append(const void *buf, size_t *size) override {
        const char *p = static_cast<const char *>(buf);
        size_t total = *size;
        size_t offset = 0;

        while (offset < total) {
            if (phase_ == Phase::Done) {
                *size = offset;
                return 1;
            }

            if (phase_ == Phase::Headers) {
                size_t rem = total - offset;
                size_t consumed = rem;
                int ret = protocol::ProtocolWrapper::append(p + offset, &consumed);
                offset += consumed;
                if (ret < 0) {
                    *size = offset;
                    return -1;
                }

                if (ret == 1) {
                    const char *sc = resp_->get_status_code();
                    int status = sc ? std::atoi(sc) : 200;
                    if (status >= 100 && status < 200 && status != 101) {
                        *resp_ = protocol::HttpResponse();
                        resp_->parse_zero_body();
                        this->set_message(resp_);
                        continue;
                    }

                    const bool has_body = !is_head_ && status != 204 && status != 304;
                    if (!state_->on_headers(task_, resp_, has_body)) {
                        errno = state_->too_large ? EMSGSIZE : ECANCELED;
                        *size = offset;
                        return -1;
                    }

                    if (!has_body) {
                        phase_ = Phase::Done;
                        *size = offset;
                        return 1;
                    }

                    if (resp_->is_chunked()) {
                        phase_ = Phase::ChunkedBody;
                        chunk_ = protocol::HttpMessageChunk();
                        this->set_message(&chunk_);
                        continue;
                    }

                    if (resp_->has_content_length_header()) {
                        std::size_t cl_val = 0;
                        bool has_valid_cl = false;
                        for (const auto &[k, v] : state_->response_headers) {
                            if (strcasecmp(k.c_str(), "Content-Length") == 0) {
                                char *end = nullptr;
                                unsigned long long parsed_cl = std::strtoull(v.c_str(), &end, 10);
                                if (end != v.c_str()) {
                                    cl_val = static_cast<std::size_t>(parsed_cl);
                                    has_valid_cl = true;
                                }
                                break;
                            }
                        }
                        if (has_valid_cl && cl_val == 0) {
                            phase_ = Phase::Done;
                            *size = offset;
                            return 1;
                        }
                        if (has_valid_cl) {
                            remaining_content_length_ = cl_val;
                            phase_ = Phase::FixedBody;
                            continue;
                        }
                    }

                    phase_ = Phase::CloseDelimitedBody;
                    continue;
                }

                this->renew();
                *size = offset;
                return 0;
            }

            if (phase_ == Phase::FixedBody) {
                size_t avail = total - offset;
                size_t take = std::min(avail, remaining_content_length_);
                if (take > 0) {
                    if (!state_->on_body_fragment(task_, p + offset, take)) {
                        errno = state_->too_large ? EMSGSIZE : ECANCELED;
                        *size = offset;
                        return -1;
                    }
                    offset += take;
                    remaining_content_length_ -= take;
                }
                if (remaining_content_length_ == 0) {
                    phase_ = Phase::Done;
                    *size = offset;
                    return 1;
                }
                this->renew();
                *size = offset;
                return 0;
            }

            if (phase_ == Phase::ChunkedBody) {
                size_t rem = total - offset;
                size_t consumed = rem;
                int ret = protocol::ProtocolWrapper::append(p + offset, &consumed);
                offset += consumed;
                if (ret < 0) {
                    *size = offset;
                    return -1;
                }
                if (ret == 1) {
                    const void *cptr = nullptr;
                    size_t clen = 0;
                    chunk_.get_chunk_data(&cptr, &clen);
                    if (clen == 0) {
                        phase_ = Phase::Done;
                        *size = offset;
                        return 1;
                    }
                    if (!state_->on_body_fragment(task_, cptr, clen)) {
                        errno = state_->too_large ? EMSGSIZE : ECANCELED;
                        *size = offset;
                        return -1;
                    }
                    chunk_ = protocol::HttpMessageChunk();
                    this->set_message(&chunk_);
                    continue;
                }
                this->renew();
                *size = offset;
                return 0;
            }

            if (phase_ == Phase::CloseDelimitedBody) {
                size_t avail = total - offset;
                if (avail > 0) {
                    if (!state_->on_body_fragment(task_, p + offset, avail)) {
                        errno = state_->too_large ? EMSGSIZE : ECANCELED;
                        *size = offset;
                        return -1;
                    }
                    offset += avail;
                }
                this->renew();
                *size = offset;
                return 0;
            }
        }

        if (phase_ == Phase::Done) {
            *size = offset;
            return 1;
        }
        this->renew();
        *size = offset;
        return 0;
    }

private:
    enum class Phase {
        Headers,
        FixedBody,
        ChunkedBody,
        CloseDelimitedBody,
        Done
    };

    WFHttpTask *task_;
    protocol::HttpResponse *resp_;
    std::shared_ptr<StreamState> state_;
    protocol::HttpMessageChunk chunk_;
    Phase phase_{Phase::Headers};
    std::size_t remaining_content_length_{0};
    bool is_head_{false};
};

class PolicyRouterTask : public WFRouterTask {
public:
    PolicyRouterTask(enum TransportType type,
                     std::string host,
                     std::string port,
                     std::string info,
                     SSL_CTX *ssl_ctx,
                     int connect_timeout_ms,
                     EndpointPolicy policy,
                     bool *policy_rejected_flag,
                     router_callback_t &&cb)
        : WFRouterTask(std::move(cb)),
          type_(type),
          host_(std::move(host)),
          port_(std::move(port)),
          info_(std::move(info)),
          ssl_ctx_(ssl_ctx),
          connect_timeout_ms_(connect_timeout_ms),
          policy_(std::move(policy)),
          policy_rejected_flag_(policy_rejected_flag) {}

protected:
    void dispatch() override {
        WFGoTask *go = WFTaskFactory::create_go_task(
            "kale_dns",
            [this]() { this->resolve_and_route(); }
        );
        go->set_callback([this](WFGoTask *) {
            this->subtask_done();
        });
        go->start();
    }

private:
    void resolve_and_route() {
        std::string lookup_host = host_;
        if (lookup_host.size() >= 2 && lookup_host.front() == '[' && lookup_host.back() == ']') {
            lookup_host = lookup_host.substr(1, lookup_host.size() - 2);
        }

        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;

        struct addrinfo *res = nullptr;
        int gai_err = ::getaddrinfo(lookup_host.c_str(), port_.c_str(), &hints, &res);
        if (gai_err != 0 || !res) {
            this->set_state(WFT_STATE_DNS_ERROR);
            this->set_error(gai_err != 0 ? gai_err : EAI_NONAME);
            if (res) {
                ::freeaddrinfo(res);
            }
            return;
        }

        struct addrinfo *selected = nullptr;
        for (struct addrinfo *ai = res; ai != nullptr; ai = ai->ai_next) {
            if (!policy_ || policy_(ai->ai_addr, ai->ai_addrlen)) {
                selected = ai;
                break;
            }
        }

        if (!selected) {
            ::freeaddrinfo(res);
            if (policy_rejected_flag_) {
                *policy_rejected_flag_ = true;
            }
            this->set_state(WFT_STATE_SYS_ERROR);
            this->set_error(EACCES);
            return;
        }

        struct addrinfo single = *selected;
        single.ai_next = nullptr;

        struct EndpointParams ep_params = WFGlobal::get_global_settings()->endpoint_params;
        if (connect_timeout_ms_ >= 0) {
            ep_params.connect_timeout = connect_timeout_ms_;
        }
        std::string dummy_ip;
        if (type_ == TT_TCP_SSL && !is_ip_literal(host_, dummy_ip)) {
            ep_params.use_tls_sni = true;
        }

        int ret = WFGlobal::get_route_manager()->get(
            type_, &single, info_, &ep_params, host_, ssl_ctx_, this->result);
        int saved_errno = errno;
        ::freeaddrinfo(res);

        if (ret < 0) {
            this->set_state(WFT_STATE_SYS_ERROR);
            this->set_error(saved_errno != 0 ? saved_errno : EIO);
        } else {
            this->set_state(WFT_STATE_SUCCESS);
        }
    }

    enum TransportType type_;
    std::string host_;
    std::string port_;
    std::string info_;
    SSL_CTX *ssl_ctx_;
    int connect_timeout_ms_;
    EndpointPolicy policy_;
    bool *policy_rejected_flag_;
};

class KaleHttpTask : public WFComplexClientTask<protocol::HttpRequest, protocol::HttpResponse> {
public:
    KaleHttpTask(const ParsedURI &uri,
                 enum TransportType type,
                 SSL_CTX *ssl_ctx,
                 int connect_timeout_ms,
                 EndpointPolicy policy,
                 std::shared_ptr<StreamState> state,
                 bool is_head,
                 std::function<void(KaleHttpTask *, bool)> on_done)
        : WFComplexClientTask<protocol::HttpRequest, protocol::HttpResponse>(
              0,
              [this, cb = std::move(on_done)](WFNetworkTask<protocol::HttpRequest, protocol::HttpResponse> *) {
                  cb(this, policy_rejected_);
              }),
          connect_timeout_ms_(connect_timeout_ms),
          policy_(std::move(policy)),
          state_(std::move(state)),
          wrapper_(this, this->get_resp(), state_, is_head) {
        this->set_ssl_ctx(ssl_ctx);
        this->set_transport_type(type);
        this->init(uri);
    }

protected:
    int keep_alive_timeout() override {
        const auto *response = this->get_resp();
        const char *status = response->get_status_code();
        if (status != nullptr && std::strcmp(status, "101") == 0) {
            return 0;
        }
        if (!this->get_req()->is_keep_alive() || !response->is_keep_alive()) {
            return 0;
        }
        return this->keep_alive_timeo;
    }

    CommMessageIn *message_in() override {
        return &wrapper_;
    }

    bool finish_once() override {
        if (this->state == WFT_STATE_SYS_ERROR && this->error == ECONNRESET &&
            wrapper_.is_close_delimited_eof_ok()) {
            this->state = WFT_STATE_SUCCESS;
            this->error = 0;
        }
        return true;
    }

    WFRouterTask *route() override {
        if (!policy_ && !ssl_ctx_) {
            return WFComplexClientTask<protocol::HttpRequest, protocol::HttpResponse>::route();
        }
        std::string host = uri_.host ? uri_.host : "";
        std::string port = uri_.port ? uri_.port : "";
        return new PolicyRouterTask(
            type_,
            std::move(host),
            std::move(port),
            info_,
            ssl_ctx_,
            connect_timeout_ms_,
            policy_,
            &policy_rejected_,
            [this](WFRouterTask *task) {
                this->state = task->get_state();
                if (this->state == WFT_STATE_SUCCESS) {
                    this->route_result_ = std::move(*task->get_result());
                } else if (this->state == WFT_STATE_UNDEFINED) {
                    this->state = WFT_STATE_SYS_ERROR;
                    this->error = ENOSYS;
                } else {
                    this->error = task->get_error();
                }
            }
        );
    }

private:
    int connect_timeout_ms_;
    EndpointPolicy policy_;
    std::shared_ptr<StreamState> state_;
    StreamResponseWrapper wrapper_;
    bool policy_rejected_{false};
};

} // namespace

static void throw_classified_error(const StreamState &st) {
    if (st.is_cancelled) {
        throw HttpClientError(HttpClientError::Code::Aborted, 0, "Request aborted");
    }
    if (st.policy_rejected) {
        throw HttpClientError(HttpClientError::Code::ConnectError, EACCES, "Endpoint rejected by policy");
    }
    if (st.total_timeout_expired ||
        (st.has_total_deadline && std::chrono::steady_clock::now() >= st.total_deadline)) {
        throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
    }
    if (st.too_large || (st.task_state == WFT_STATE_SYS_ERROR && st.task_error == EMSGSIZE)) {
        throw HttpBodyTooLargeError(HttpClientError::Code::BodyTooLarge, st.task_error, "Response body exceeded size limit");
    }
    if ((st.task_state == WFT_STATE_SYS_ERROR && st.task_error == ETIMEDOUT) ||
        st.timeout_reason != TOR_NOT_TIMEOUT) {
        throw HttpTimeoutError(HttpClientError::Code::Timeout, st.task_error, "Request timed out");
    }
    if (st.task_state == WFT_STATE_DNS_ERROR) {
        throw HttpClientError(HttpClientError::Code::DnsError, st.task_error, "DNS resolution failed");
    }
    if (st.task_state == WFT_STATE_SSL_ERROR) {
        throw HttpClientError(HttpClientError::Code::TlsError, st.task_error, "SSL/TLS handshake failed");
    }
    if (st.task_state == WFT_STATE_SYS_ERROR && st.task_error == ECONNREFUSED) {
        throw HttpClientError(HttpClientError::Code::ConnectError, st.task_error, "Connection refused");
    }
    if (st.task_state == WFT_STATE_ABORTED) {
        throw HttpClientError(HttpClientError::Code::Aborted, st.task_error, "Request aborted");
    }
    if (st.task_state == WFT_STATE_TASK_ERROR) {
        if (st.task_error == WFT_ERR_URI_PARSE_FAILED ||
            st.task_error == WFT_ERR_URI_SCHEME_INVALID ||
            st.task_error == WFT_ERR_URI_PORT_INVALID) {
            throw HttpClientError(HttpClientError::Code::InvalidUrl, st.task_error, "Invalid URL");
        } else if (st.task_error == WFT_ERR_UPSTREAM_UNAVAILABLE) {
            throw HttpClientError(HttpClientError::Code::ConnectError, st.task_error, "Upstream unavailable");
        } else {
            throw HttpClientError(HttpClientError::Code::ProtocolError, st.task_error, "Task protocol error");
        }
    }
    std::string err_desc = st.task_error != 0 ? strerror(st.task_error) : "unknown error";
    throw HttpClientError(HttpClientError::Code::Unknown, st.task_error, "Request failed: " + err_desc);
}

HttpClientResponse::HttpClientResponse(std::shared_ptr<StreamState> state)
    : state_(std::move(state)) {}

HttpClientResponse::HttpClientResponse(HttpClientResponse &&other) noexcept
    : state_(std::move(other.state_)),
      total_read_bytes_(other.total_read_bytes_) {
    other.total_read_bytes_ = 0;
}

HttpClientResponse &HttpClientResponse::operator=(HttpClientResponse &&other) noexcept {
    if (this != &other) {
        if (state_) {
            state_->cancel();
        }
        state_ = std::move(other.state_);
        total_read_bytes_ = other.total_read_bytes_;
        other.total_read_bytes_ = 0;
    }
    return *this;
}

HttpClientResponse::~HttpClientResponse() {
    if (state_) {
        state_->cancel();
    }
}

int HttpClientResponse::status() const noexcept {
    return state_ ? state_->status_code : 0;
}

std::string_view HttpClientResponse::reason() const noexcept {
    return state_ ? std::string_view(state_->response_reason) : std::string_view{};
}

static const std::vector<std::pair<std::string, std::string>> empty_headers;

const std::vector<std::pair<std::string, std::string>> &HttpClientResponse::headers() const noexcept {
    return state_ ? state_->response_headers : empty_headers;
}

bool HttpClientResponse::has_header(std::string_view key) const noexcept {
    if (!state_) return false;
    for (const auto &[k, v] : state_->response_headers) {
        if (case_insensitive_equal(k, key)) {
            return true;
        }
    }
    return false;
}

std::string HttpClientResponse::header(std::string_view key) const {
    if (!state_) return "";
    std::string result;
    const bool is_cookie = case_insensitive_equal(key, "Cookie");
    for (const auto &[k, v] : state_->response_headers) {
        if (case_insensitive_equal(k, key)) {
            if (result.empty()) {
                result = v;
            } else {
                result.append(is_cookie ? "; " : ", ");
                result.append(v);
            }
        }
    }
    return result;
}

void HttpClientResponse::cancel() noexcept {
    if (state_) {
        state_->cancel();
    }
}

std::function<void()> HttpClientResponse::make_cancel_hook() const {
    return [st = state_]() noexcept {
        if (st) {
            st->cancel();
        }
    };
}

coke::Task<std::optional<std::string>> HttpClientResponse::read_chunk(std::size_t max_total_bytes) {
    if (!state_) {
        throw HttpClientError(HttpClientError::Code::Unknown, "Response uninitialized");
    }

    std::unique_lock<std::mutex> lk(state_->mutex);
    if (max_total_bytes < state_->effective_limit) {
        state_->effective_limit = max_total_bytes;
    }
    while (true) {
        if (state_->eof_delivered) {
            co_return std::nullopt;
        }
        if (state_->is_cancelled) {
            throw HttpClientError(HttpClientError::Code::Aborted, 0, "Response read cancelled");
        }

        if (state_->total_timeout_expired ||
            (state_->has_total_deadline && std::chrono::steady_clock::now() >= state_->total_deadline)) {
            state_->expire_total_timeout(lk);
            throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
        }

        if (state_->too_large) {
            throw HttpBodyTooLargeError(HttpClientError::Code::BodyTooLarge, EMSGSIZE, "Response body exceeded size limit");
        }
        if (!state_->chunk_queue.empty()) {
            std::string chunk = std::move(state_->chunk_queue.front());
            state_->chunk_queue.pop_front();
            if (total_read_bytes_ + chunk.size() > max_total_bytes) {
                lk.unlock();
                state_->cancel();
                throw HttpBodyTooLargeError(HttpClientError::Code::BodyTooLarge, EMSGSIZE, "Response body exceeded size limit");
            }
            total_read_bytes_ += chunk.size();
            co_return std::optional<std::string>(std::move(chunk));
        }
        if (state_->is_completed) {
            if (state_->task_state != WFT_STATE_SUCCESS) {
                throw_classified_error(*state_);
            }
            state_->eof_delivered = true;
            co_return std::nullopt;
        }

        if (state_->has_total_deadline) {
            auto now = std::chrono::steady_clock::now();
            if (now >= state_->total_deadline) {
                state_->expire_total_timeout(lk);
                throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
            }
            auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(state_->total_deadline - now);
            int ret = co_await state_->cond_data.wait_for(lk, rem);
            if (ret == coke::TOP_TIMEOUT || (state_->has_total_deadline && std::chrono::steady_clock::now() >= state_->total_deadline)) {
                state_->expire_total_timeout(lk);
                throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
            }
        } else {
            co_await state_->cond_data.wait(lk);
        }
    }
}

coke::Task<std::string> HttpClientResponse::read_body(std::size_t max_body_bytes) {
    std::string result;
    while (true) {
        auto chunk = co_await read_chunk(max_body_bytes);
        if (!chunk.has_value()) {
            break;
        }
        if (result.size() + chunk->size() > max_body_bytes) {
            cancel();
            throw HttpBodyTooLargeError(HttpClientError::Code::BodyTooLarge, EMSGSIZE, "Response body exceeded size limit");
        }
        result.append(*chunk);
    }
    co_return result;
}

coke::Task<std::string> HttpClientResponse::read_body() {
    std::size_t limit = state_ ? state_->effective_limit : static_cast<std::size_t>(16 * 1024 * 1024);
    co_return co_await read_body(limit);
}

HttpClientRequest::HttpClientRequest(std::string method, std::string url, HttpClientOptions options)
    : method_(std::move(method)),
      url_(std::move(url)),
      options_(std::move(options)),
      connect_timeout_(options_.connect_timeout),
      send_timeout_(options_.send_timeout),
      receive_timeout_(options_.receive_timeout),
      total_timeout_(options_.total_timeout),
      max_body_bytes_(options_.default_max_body_bytes),
      max_redirects_(options_.max_redirects),
      max_retries_(options_.max_retries),
      tls_(options_.tls),
      endpoint_policy_(options_.endpoint_policy) {}

HttpClientRequest &HttpClientRequest::header(std::string key, std::string value) & {
    headers_.emplace_back(std::move(key), std::move(value));
    return *this;
}

HttpClientRequest &&HttpClientRequest::header(std::string key, std::string value) && {
    return std::move(this->header(std::move(key), std::move(value)));
}

HttpClientRequest &HttpClientRequest::headers(std::vector<std::pair<std::string, std::string>> hdrs) & {
    for (auto &pair : hdrs) {
        headers_.push_back(std::move(pair));
    }
    return *this;
}

HttpClientRequest &&HttpClientRequest::headers(std::vector<std::pair<std::string, std::string>> hdrs) && {
    return std::move(this->headers(std::move(hdrs)));
}

HttpClientRequest &HttpClientRequest::body(std::string data) & {
    body_ = std::move(data);
    return *this;
}

HttpClientRequest &&HttpClientRequest::body(std::string data) && {
    return std::move(this->body(std::move(data)));
}

HttpClientRequest &HttpClientRequest::body(std::string data, std::string content_type) & {
    body_ = std::move(data);
    for (auto &pair : headers_) {
        if (strcasecmp(pair.first.c_str(), "Content-Type") == 0) {
            pair.second = std::move(content_type);
            return *this;
        }
    }
    headers_.emplace_back("Content-Type", std::move(content_type));
    return *this;
}

HttpClientRequest &&HttpClientRequest::body(std::string data, std::string content_type) && {
    return std::move(this->body(std::move(data), std::move(content_type)));
}

HttpClientRequest &HttpClientRequest::json(const Json &j) & {
    return body(j.dump(), "application/json; charset=utf-8");
}

HttpClientRequest &&HttpClientRequest::json(const Json &j) && {
    return std::move(this->json(j));
}

HttpClientRequest &HttpClientRequest::json(std::string_view raw_json) & {
    return body(std::string(raw_json), "application/json; charset=utf-8");
}

HttpClientRequest &&HttpClientRequest::json(std::string_view raw_json) && {
    return std::move(this->json(raw_json));
}

coke::Task<HttpClientResponse> HttpClientRequest::send() {
    co_return co_await execute_request(*this, false);
}

coke::Task<HttpClientResponse> HttpClientRequest::send_owned() && {
    return execute_request_owned(std::move(*this));
}

coke::Task<HttpClientResponse> HttpClientRequest::execute_request_owned(HttpClientRequest req) {
    co_return co_await execute_request(req, true);
}

coke::Task<HttpClientResponse> HttpClientRequest::execute_request(HttpClientRequest &req, bool move_body) {
    bool has_total_deadline = (req.total_timeout_.count() > 0);
    std::chrono::steady_clock::time_point total_deadline{};
    if (has_total_deadline) {
        total_deadline = std::chrono::steady_clock::now() + req.total_timeout_;
    }

    std::string current_url = req.url_;
    std::string current_method = req.method_;
    int redirects_remaining = req.max_redirects_;
    bool body_cleared_by_redirect = false;
    std::shared_ptr<const std::string> shared_body;
    if (move_body && !req.body_.empty()) {
        shared_body = std::make_shared<std::string>(std::move(req.body_));
    } else if (!move_body && !req.body_.empty()) {
        shared_body = std::make_shared<std::string>(req.body_);
    }

    while (true) {
        ParsedURI parsed;
        if (URIParser::parse(current_url, parsed) != 0 || !parsed.scheme || !parsed.host ||
            (strcasecmp(parsed.scheme, "http") != 0 && strcasecmp(parsed.scheme, "https") != 0)) {
            throw HttpClientError(HttpClientError::Code::InvalidUrl, 0, "Invalid URL: " + current_url);
        }
        if (parsed.port && parsed.port[0]) {
            char *end = nullptr;
            long port_val = std::strtol(parsed.port, &end, 10);
            if (*end != '\0' || port_val <= 0 || port_val > 65535) {
                throw HttpClientError(HttpClientError::Code::InvalidUrl, WFT_ERR_URI_PORT_INVALID,
                                      "Invalid URL port: " + std::string(parsed.port));
            }
        }

        bool is_https = (strcasecmp(parsed.scheme, "https") == 0);
        ParsedURI proxy_parsed;
        bool has_proxy = !req.options_.proxy_url.empty();
        if (has_proxy) {
            if (URIParser::parse(req.options_.proxy_url, proxy_parsed) != 0 || !proxy_parsed.scheme || !proxy_parsed.host ||
                (strcasecmp(proxy_parsed.scheme, "http") != 0 && strcasecmp(proxy_parsed.scheme, "https") != 0)) {
                throw HttpClientError(HttpClientError::Code::InvalidUrl, 0, "Invalid proxy URL: " + req.options_.proxy_url);
            }
            if (proxy_parsed.port && proxy_parsed.port[0]) {
                char *end = nullptr;
                long port_val = std::strtol(proxy_parsed.port, &end, 10);
                if (*end != '\0' || port_val <= 0 || port_val > 65535) {
                    throw HttpClientError(HttpClientError::Code::InvalidUrl, WFT_ERR_URI_PORT_INVALID,
                                          "Invalid proxy URL port: " + std::string(proxy_parsed.port));
                }
            }
            if (is_https) {
                throw HttpClientError(HttpClientError::Code::ProtocolError, 0,
                                      "HTTPS forward proxy tunneling is unsupported by chunked client");
            }
            if (strcasecmp(proxy_parsed.scheme, "https") == 0) {
                throw HttpClientError(HttpClientError::Code::ProtocolError, 0,
                                      "HTTPS proxy connection is unsupported by chunked client");
            }
            if (req.max_redirects_ > 0) {
                throw HttpClientError(HttpClientError::Code::ProtocolError, 0,
                                      "Redirect following through proxy_url is unsupported by chunked client");
            }
        }

        std::string target_host = parsed.host;
        if (parsed.port && parsed.port[0]) {
            int port_val = std::atoi(parsed.port);
            if ((is_https && port_val != 443) || (!is_https && port_val != 80)) {
                target_host += ":";
                target_host += parsed.port;
            }
        }

        std::string absolute_target_url;
        ParsedURI task_uri;
        if (!has_proxy) {
            URIParser::parse(current_url, task_uri);
        } else {
            std::string proxy_task_url = std::string("http://") + proxy_parsed.host;
            if (proxy_parsed.port && proxy_parsed.port[0]) {
                proxy_task_url += ":";
                proxy_task_url += proxy_parsed.port;
            }
            proxy_task_url += "/";
            URIParser::parse(proxy_task_url, task_uri);

            absolute_target_url = std::string("http://") + target_host;
            std::string subpath = (parsed.path && parsed.path[0]) ? parsed.path : "/";
            if (subpath.front() != '/') {
                subpath = "/" + subpath;
            }
            absolute_target_url += subpath;
            if (parsed.query && parsed.query[0]) {
                absolute_target_url += "?";
                absolute_target_url += parsed.query;
            }
        }

        std::shared_ptr<SSL_CTX> ssl_ctx_owner;
        if (is_https && (req.tls_.verify_peer || req.tls_.verify_hostname)) {
            ssl_ctx_owner = build_verified_ssl_ctx(req.tls_, parsed.host);
        }

        bool is_idempotent = (current_method == "GET" || current_method == "HEAD" || current_method == "OPTIONS" ||
                              current_method == "PUT" || current_method == "DELETE");
        int effective_retries = is_idempotent ? req.max_retries_ : 0;

        bool follow_redirect = false;
        std::string next_location;

        for (int attempt = 0; attempt <= effective_retries; ++attempt) {
            if (has_total_deadline && std::chrono::steady_clock::now() >= total_deadline) {
                throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
            }

            auto state = std::make_shared<StreamState>();
            if (!body_cleared_by_redirect && shared_body) {
                state->request_body = shared_body;
            }
            state->ssl_ctx_owner = ssl_ctx_owner;
            state->effective_limit = req.max_body_bytes_;
            state->has_total_deadline = has_total_deadline;
            state->total_deadline = total_deadline;

            bool is_head = (strcasecmp(current_method.c_str(), "HEAD") == 0);
            enum TransportType transport = (is_https && !has_proxy) ? TT_TCP_SSL : TT_TCP;
            int conn_to = req.connect_timeout_.count() >= 0 ? static_cast<int>(req.connect_timeout_.count()) : -1;

            auto *task = new KaleHttpTask(
                task_uri,
                transport,
                ssl_ctx_owner.get(),
                conn_to,
                req.endpoint_policy_,
                state,
                is_head,
                [state](KaleHttpTask *t, bool policy_rejected) {
                    state->on_complete(t, policy_rejected);
                }
            );

            std::size_t initial_limit = req.max_body_bytes_;
            if (initial_limit <= std::numeric_limits<std::size_t>::max() - 65536) {
                initial_limit += 65536;
            } else {
                initial_limit = std::numeric_limits<std::size_t>::max();
            }
            task->get_resp()->set_size_limit(initial_limit);

            state->configured_receive_timeout = req.receive_timeout_.count() >= 0 ? static_cast<int>(req.receive_timeout_.count()) : -1;
            state->configured_watch_timeout = state->configured_receive_timeout;

            if (has_total_deadline) {
                auto now = std::chrono::steady_clock::now();
                int rem_ms = StreamState::clamp_rem_ms(std::chrono::ceil<std::chrono::milliseconds>(total_deadline - now).count());
                int cfg_send = req.send_timeout_.count() >= 0 ? static_cast<int>(req.send_timeout_.count()) : -1;
                task->set_send_timeout(StreamState::clamp_to_deadline(cfg_send, rem_ms));
                task->set_receive_timeout(StreamState::clamp_to_deadline(state->configured_receive_timeout, rem_ms));
                if (state->configured_watch_timeout >= 0) {
                    task->set_watch_timeout(StreamState::clamp_to_deadline(state->configured_watch_timeout, rem_ms));
                } else {
                    task->set_watch_timeout(rem_ms);
                }
            } else {
                if (req.send_timeout_.count() >= 0) {
                    task->set_send_timeout(static_cast<int>(req.send_timeout_.count()));
                }
                if (state->configured_receive_timeout >= 0) {
                    task->set_receive_timeout(state->configured_receive_timeout);
                    task->set_watch_timeout(state->configured_receive_timeout);
                }
            }
            if (req.options_.keep_alive_timeout.count() >= 0) {
                task->set_keep_alive(static_cast<int>(req.options_.keep_alive_timeout.count()));
            }

            auto *http_req = task->get_req();
            http_req->set_method(current_method);
            std::string req_uri;
            if (has_proxy) {
                req_uri = absolute_target_url;
            } else {
                req_uri = (parsed.path && parsed.path[0]) ? parsed.path : "/";
                if (req_uri.front() != '/') {
                    req_uri = "/" + req_uri;
                }
                if (parsed.query && parsed.query[0]) {
                    req_uri += "?";
                    req_uri += parsed.query;
                }
            }
            http_req->set_request_uri(req_uri);
            http_req->set_http_version("HTTP/1.1");

            bool has_host = false;
            bool has_proxy_auth = false;
            bool has_content_length = false;
            bool has_transfer_encoding = false;
            for (const auto &[k, v] : req.headers_) {
                if (body_cleared_by_redirect && is_stale_redirect_header(k)) {
                    continue;
                }
                if (strcasecmp(k.c_str(), "Host") == 0) {
                    has_host = true;
                    http_req->set_header_pair(k, v);
                } else {
                    if (strcasecmp(k.c_str(), "Proxy-Authorization") == 0) {
                        has_proxy_auth = true;
                    } else if (strcasecmp(k.c_str(), "Content-Length") == 0) {
                        has_content_length = true;
                    } else if (strcasecmp(k.c_str(), "Transfer-Encoding") == 0) {
                        has_transfer_encoding = true;
                    }
                    http_req->add_header_pair(k, v);
                }
            }
            if (!has_host) {
                http_req->set_header_pair("Host", target_host);
            }
            if (has_proxy && !has_proxy_auth && proxy_parsed.userinfo && proxy_parsed.userinfo[0]) {
                std::string userinfo(proxy_parsed.userinfo);
                StringUtil::url_decode(userinfo);
                std::string b64 = Base64::encode(userinfo);
                http_req->add_header_pair("Proxy-Authorization", "Basic " + b64);
            }
            std::size_t req_body_size = state->request_body ? state->request_body->size() : 0;
            if (!has_content_length && !has_transfer_encoding &&
                (req_body_size > 0 ||
                 strcasecmp(current_method.c_str(), "POST") == 0 ||
                 strcasecmp(current_method.c_str(), "PUT") == 0 ||
                 strcasecmp(current_method.c_str(), "PATCH") == 0)) {
                http_req->set_header_pair("Content-Length", std::to_string(req_body_size));
            }
            if (req_body_size > 0) {
                http_req->append_output_body_nocopy(state->request_body->data(), state->request_body->size());
            }

            task->start();
            std::unique_lock<std::mutex> lk(state->mutex);
            if (has_total_deadline) {
                while (!state->headers_ready && !state->is_completed && !state->is_cancelled) {
                    auto now = std::chrono::steady_clock::now();
                    if (now >= total_deadline) {
                        state->expire_total_timeout(lk);
                        throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
                    }
                    auto rem = std::chrono::duration_cast<std::chrono::nanoseconds>(total_deadline - now);
                    int ret = co_await state->cond_headers.wait_for(lk, rem);
                    if ((ret == coke::TOP_TIMEOUT || std::chrono::steady_clock::now() >= total_deadline) &&
                        !state->headers_ready && !state->is_completed) {
                        state->expire_total_timeout(lk);
                        throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
                    }
                }
            } else {
                while (!state->headers_ready && !state->is_completed && !state->is_cancelled) {
                    co_await state->cond_headers.wait(lk);
                }
            }

            if (state->headers_ready && !state->is_cancelled) {
                if (has_total_deadline && std::chrono::steady_clock::now() >= total_deadline) {
                    state->expire_total_timeout(lk);
                    throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
                }
                if (redirects_remaining > 0 && is_redirect_status(state->status_code)) {
                    for (const auto &[k, v] : state->response_headers) {
                        if (strcasecmp(k.c_str(), "Location") == 0 && !v.empty()) {
                            next_location = v;
                            break;
                        }
                    }
                    if (!next_location.empty()) {
                        if (state->status_code == 303 && current_method != "HEAD") {
                            current_method = "GET";
                            body_cleared_by_redirect = true;
                        } else if ((state->status_code == 301 || state->status_code == 302) &&
                                   strcasecmp(current_method.c_str(), "POST") == 0) {
                            current_method = "GET";
                            body_cleared_by_redirect = true;
                        }
                        lk.unlock();
                        state->cancel();
                        current_url = resolve_redirect_url(current_url, parsed, next_location);
                        --redirects_remaining;
                        follow_redirect = true;
                        break;
                    }
                }
                HttpClientResponse resp(state);
                co_return resp;
            }

            if (attempt < effective_retries && !state->is_cancelled) {
                if (has_total_deadline && std::chrono::steady_clock::now() >= total_deadline) {
                    state->expire_total_timeout(lk);
                    throw HttpTimeoutError(HttpClientError::Code::Timeout, ETIMEDOUT, "Request timed out (total timeout exceeded)");
                }
                if (!state->too_large && !state->policy_rejected &&
                    state->task_error != WFT_ERR_URI_PARSE_FAILED &&
                    state->task_error != WFT_ERR_URI_SCHEME_INVALID &&
                    state->task_error != WFT_ERR_URI_PORT_INVALID) {
                    lk.unlock();
                    co_await coke::sleep(std::chrono::milliseconds(10));
                    continue;
                }
            }

            lk.unlock();
            throw_classified_error(*state);
        }

        if (follow_redirect) {
            continue;
        }
        throw HttpClientError(HttpClientError::Code::Unknown, "Retry exhausted without response");
    }
}

HttpClientRequest HttpClient::request(HttpMethod method, std::string url) {
    std::string method_str(method_to_string(method));
    return HttpClientRequest(std::move(method_str), std::move(url), options_);
}

HttpClientRequest HttpClient::request(std::string method, std::string url) {
    return HttpClientRequest(std::move(method), std::move(url), options_);
}

} // namespace kale
