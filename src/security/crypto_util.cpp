#include "security/crypto_util.h"
#include "kale/security/crypto.h"
#include "http/base64.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <climits>

namespace kale {
bool CryptoUtil::random_bytes(unsigned char *buf, size_t len) {
    if (len == 0) return true;
    return buf && kale::random_bytes(std::span<unsigned char>(buf, len));
}

std::string CryptoUtil::random_bytes_hex(size_t len) {
    return hex_encode(kale::random_bytes(len));
}


std::vector<unsigned char> CryptoUtil::hmac_sha256(std::string_view data, std::string_view key) {
    return hmac(DigestAlgorithm::Sha256, key, data);
}

std::string CryptoUtil::hmac_sha256_base64url(std::string_view data, std::string_view key) {
    auto digest = hmac_sha256(data, key);
    return Base64::encode_url(digest.data(), digest.size());
}
std::vector<unsigned char> CryptoUtil::hmac_sha384(std::string_view data, std::string_view key) {
    return hmac(DigestAlgorithm::Sha384, key, data);
}

std::string CryptoUtil::hmac_sha384_base64url(std::string_view data, std::string_view key) {
    auto digest = hmac_sha384(data, key);
    return Base64::encode_url(digest.data(), digest.size());
}

std::vector<unsigned char> CryptoUtil::hmac_sha512(std::string_view data, std::string_view key) {
    return hmac(DigestAlgorithm::Sha512, key, data);
}

std::string CryptoUtil::hmac_sha512_base64url(std::string_view data, std::string_view key) {
    auto digest = hmac_sha512(data, key);
    return Base64::encode_url(digest.data(), digest.size());
}


std::vector<unsigned char> CryptoUtil::sha256(std::string_view data) {
    return digest(DigestAlgorithm::Sha256, data);
}

std::string CryptoUtil::sha256_hex(std::string_view data) {
    return hex_encode(sha256(data));
}
std::optional<std::vector<unsigned char>> CryptoUtil::sign_evp(
    std::string_view data, std::string_view private_key_pem, const char *md_name) {
    if (private_key_pem.size() > INT_MAX) return std::nullopt;
    BIO *bio = BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size()));
    if (!bio) return std::nullopt;

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return std::nullopt;

    const EVP_MD *md = nullptr;
    if (md_name && *md_name) {
        md = EVP_get_digestbyname(md_name);
        if (!md) {
            EVP_PKEY_free(pkey);
            return std::nullopt;
        }
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return std::nullopt;
    }

    if (EVP_DigestSignInit(ctx, nullptr, md, nullptr, pkey) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return std::nullopt;
    }

    size_t sig_len = 0;
    if (EVP_DigestSign(ctx, nullptr, &sig_len,
                       reinterpret_cast<const unsigned char *>(data.data()), data.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return std::nullopt;
    }

    std::vector<unsigned char> sig(sig_len);
    if (EVP_DigestSign(ctx, sig.data(), &sig_len,
                       reinterpret_cast<const unsigned char *>(data.data()), data.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return std::nullopt;
    }

    sig.resize(sig_len);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return sig;
}

bool CryptoUtil::verify_evp(
    std::string_view data, const unsigned char *sig, size_t sig_len,
    std::string_view public_key_pem, const char *md_name) {
    if (!sig || sig_len == 0) return false;
    if (public_key_pem.size() > INT_MAX) return false;

    BIO *bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    if (!bio) return false;

    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return false;

    const EVP_MD *md = nullptr;
    if (md_name && *md_name) {
        md = EVP_get_digestbyname(md_name);
        if (!md) {
            EVP_PKEY_free(pkey);
            return false;
        }
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    if (EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey) != 1) {
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    int ret = EVP_DigestVerify(ctx, sig, sig_len,
                               reinterpret_cast<const unsigned char *>(data.data()), data.size());
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ret == 1;
}

} // namespace kale
