#include "doctest/doctest.h"

#include "kale/security/crypto.h"
#include "http/base64.h"

#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

TEST_SUITE("crypto") {

TEST_CASE("FIPS 180-4 digest vectors for SHA-256, SHA-384, and SHA-512") {
    // Empty input
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha256, "")),
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha384, "")),
             "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da"
             "274edebfe76f65fbd51ad2f14898b95b");
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha512, "")),
             "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
             "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e");

    // Default-constructed empty span (null data pointer)
    std::span<const uint8_t> empty_span;
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha256, empty_span)),
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    // Standard "abc" vector
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha256, "abc")),
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha384, "abc")),
             "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
             "8086072ba1e7cc2358baeca134c825a7");
    CHECK_EQ(kale::hex_encode(kale::digest(kale::DigestAlgorithm::Sha512, "abc")),
             "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
             "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    // Output lengths
    CHECK_EQ(kale::digest(kale::DigestAlgorithm::Sha256, "abc").size(), 32u);
    CHECK_EQ(kale::digest(kale::DigestAlgorithm::Sha384, "abc").size(), 48u);
    CHECK_EQ(kale::digest(kale::DigestAlgorithm::Sha512, "abc").size(), 64u);

    // Unknown enum value throws std::invalid_argument
    const auto bad_alg = static_cast<kale::DigestAlgorithm>(99);
    CHECK_THROWS_AS((void)kale::digest(bad_alg, "abc"), std::invalid_argument);
}

TEST_CASE("RFC 4231 HMAC test vectors for SHA-256, SHA-384, and SHA-512") {
    // Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
    const std::vector<uint8_t> key1(20, 0x0bu);
    const std::string_view data1_str = "Hi There";
    const std::span<const uint8_t> data1(
        reinterpret_cast<const uint8_t *>(data1_str.data()), data1_str.size());

    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha256, key1, data1)),
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha384, key1, data1)),
             "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c"
             "faea9ea9076ede7f4af152e8b2fa9cb6");
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha512, key1, data1)),
             "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
             "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");

    // Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
    const std::string_view key2 = "Jefe";
    const std::string_view data2 = "what do ya want for nothing?";
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha256, key2, data2)),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha384, key2, data2)),
             "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e"
             "8e2240ca5e69e2c78b3239ecfab21649");
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha512, key2, data2)),
             "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
             "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");

    // Empty key and empty data (including null-pointer spans)
    std::span<const uint8_t> empty_span;
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha256, empty_span, empty_span)),
             "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
    CHECK_EQ(kale::hex_encode(kale::hmac(kale::DigestAlgorithm::Sha256, "", "")),
             "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");

    // Unknown enum value throws std::invalid_argument
    const auto bad_alg = static_cast<kale::DigestAlgorithm>(42);
    CHECK_THROWS_AS((void)kale::hmac(bad_alg, key2, data2), std::invalid_argument);
}

TEST_CASE("constant_time_equals handles spans, string_views, empty, and mismatches") {
    // Empty inputs
    std::span<const uint8_t> empty_span;
    CHECK(kale::constant_time_equals(empty_span, empty_span));
    CHECK(kale::constant_time_equals(std::string_view{}, std::string_view{}));
    CHECK(kale::constant_time_equals("", ""));

    // Matching inputs
    const std::array<uint8_t, 4> a{0x01, 0x02, 0x03, 0x04};
    const std::array<uint8_t, 4> b{0x01, 0x02, 0x03, 0x04};
    CHECK(kale::constant_time_equals(std::span<const uint8_t>(a), std::span<const uint8_t>(b)));
    CHECK(kale::constant_time_equals("secret-token", "secret-token"));

    // Single-bit mismatches
    const std::array<uint8_t, 4> diff_first{0x00, 0x02, 0x03, 0x04};
    const std::array<uint8_t, 4> diff_last{0x01, 0x02, 0x03, 0x05};
    CHECK_FALSE(kale::constant_time_equals(std::span<const uint8_t>(a), std::span<const uint8_t>(diff_first)));
    CHECK_FALSE(kale::constant_time_equals(std::span<const uint8_t>(a), std::span<const uint8_t>(diff_last)));
    CHECK_FALSE(kale::constant_time_equals("secret-token", "secret-tokem"));

    // Embedded NUL bytes
    CHECK(kale::constant_time_equals(std::string_view("a\0b", 3), std::string_view("a\0b", 3)));
    CHECK_FALSE(kale::constant_time_equals(std::string_view("a\0b", 3), std::string_view("a\0c", 3)));

    // Length mismatches
    const std::array<uint8_t, 3> shorter{0x01, 0x02, 0x03};
    CHECK_FALSE(kale::constant_time_equals(std::span<const uint8_t>(a), std::span<const uint8_t>(shorter)));
    CHECK_FALSE(kale::constant_time_equals(std::span<const uint8_t>(a), empty_span));
    CHECK_FALSE(kale::constant_time_equals("abc", "abcd"));
    CHECK_FALSE(kale::constant_time_equals("", "a"));
}

TEST_CASE("random_bytes generates expected lengths for zero and non-zero requests") {
    // Zero-length span and count
    std::span<uint8_t> empty_span;
    CHECK(kale::random_bytes(empty_span));
    CHECK(kale::random_bytes(0).empty());

    // Non-zero span overload
    std::array<uint8_t, 32> buf1{};
    std::array<uint8_t, 32> buf2{};
    REQUIRE(kale::random_bytes(buf1));
    REQUIRE(kale::random_bytes(buf2));
    CHECK_FALSE(kale::constant_time_equals(
        std::span<const uint8_t>(buf1), std::span<const uint8_t>(buf2)));

    // Non-zero count overload
    auto vec1 = kale::random_bytes(32);
    auto vec2 = kale::random_bytes(32);
    CHECK_EQ(vec1.size(), 32u);
    CHECK_EQ(vec2.size(), 32u);
    CHECK_FALSE(kale::constant_time_equals(vec1, vec2));
}

TEST_CASE("hex_encode and hex_decode") {
    // Empty
    CHECK_EQ(kale::hex_encode(std::span<const uint8_t>{}), "");
    CHECK_EQ(kale::hex_encode(""), "");
    auto empty_dec = kale::hex_decode("");
    REQUIRE(empty_dec.has_value());
    CHECK(empty_dec->empty());

    // Lowercase encoding
    const std::array<uint8_t, 6> raw{0x00, 0x0f, 0x10, 0xab, 0xcd, 0xff};
    CHECK_EQ(kale::hex_encode(raw), "000f10abcdff");
    CHECK_EQ(kale::hex_encode("AZ"), "415a");

    // Decoding lowercase, uppercase, and mixed case
    const std::vector<uint8_t> expected(raw.begin(), raw.end());
    CHECK_EQ(kale::hex_decode("000f10abcdff"), expected);
    CHECK_EQ(kale::hex_decode("000F10ABCDFF"), expected);
    CHECK_EQ(kale::hex_decode("000f10AbCdFf"), expected);

    // Invalid inputs
    CHECK_FALSE(kale::hex_decode("0").has_value());
    CHECK_FALSE(kale::hex_decode("abc").has_value());
    CHECK_FALSE(kale::hex_decode("zz").has_value());
    CHECK_FALSE(kale::hex_decode("0g").has_value());
    CHECK_FALSE(kale::hex_decode(" 0").has_value());
    CHECK_FALSE(kale::hex_decode("00\n").has_value());
}

TEST_CASE("base64_encode and base64_decode RFC 4648 Section 4") {
    // RFC 4648 Section 10 vectors (padded)
    CHECK_EQ(kale::base64_encode(""), "");
    CHECK_EQ(kale::base64_encode("f"), "Zg==");
    CHECK_EQ(kale::base64_encode("fo"), "Zm8=");
    CHECK_EQ(kale::base64_encode("foo"), "Zm9v");
    CHECK_EQ(kale::base64_encode("foob"), "Zm9vYg==");
    CHECK_EQ(kale::base64_encode("fooba"), "Zm9vYmE=");
    CHECK_EQ(kale::base64_encode("foobar"), "Zm9vYmFy");

    // Unpadded encoding
    CHECK_EQ(kale::base64_encode("", false), "");
    CHECK_EQ(kale::base64_encode("f", false), "Zg");
    CHECK_EQ(kale::base64_encode("fo", false), "Zm8");
    CHECK_EQ(kale::base64_encode("foo", false), "Zm9v");
    CHECK_EQ(kale::base64_encode("foob", false), "Zm9vYg");
    CHECK_EQ(kale::base64_encode("fooba", false), "Zm9vYmE");

    // Standard alphabet characters '+' and '/'
    const std::array<uint8_t, 3> special{0xfb, 0xff, 0xfe};
    CHECK_EQ(kale::base64_encode(special), "+//+");
    auto decoded_special = kale::base64_decode("+//+");
    REQUIRE(decoded_special.has_value());
    CHECK_EQ(*decoded_special, std::vector<uint8_t>(special.begin(), special.end()));

    // Decoding padded and unpadded valid inputs
    auto to_str = [](const std::optional<std::vector<uint8_t>> &v) -> std::string {
        REQUIRE(v.has_value());
        return std::string(reinterpret_cast<const char *>(v->data()), v->size());
    };
    CHECK_EQ(to_str(kale::base64_decode("")), "");
    CHECK_EQ(to_str(kale::base64_decode("Zg==")), "f");
    CHECK_EQ(to_str(kale::base64_decode("Zg")), "f");
    CHECK_EQ(to_str(kale::base64_decode("Zm8=")), "fo");
    CHECK_EQ(to_str(kale::base64_decode("Zm8")), "fo");
    CHECK_EQ(to_str(kale::base64_decode("Zm9vYmFy")), "foobar");

    // Reject malformed inputs
    CHECK_FALSE(kale::base64_decode("A").has_value());
    CHECK_FALSE(kale::base64_decode("AAAAA").has_value());
    CHECK_FALSE(kale::base64_decode("Zg=").has_value());
    CHECK_FALSE(kale::base64_decode("Zg===").has_value());
    CHECK_FALSE(kale::base64_decode("====").has_value());
    CHECK_FALSE(kale::base64_decode("Zg=A").has_value());
    CHECK_FALSE(kale::base64_decode("Z==A").has_value());
    CHECK_FALSE(kale::base64_decode("Zm9v=").has_value());
    CHECK_FALSE(kale::base64_decode("Zm 9v").has_value());
    CHECK_FALSE(kale::base64_decode("Zm9v\n").has_value());
    CHECK_FALSE(kale::base64_decode("-__-").has_value());
    CHECK_FALSE(kale::base64_decode("Zm9v!").has_value());

    // Reject non-canonical non-zero trailing bits
    CHECK_FALSE(kale::base64_decode("Zh==").has_value());
    CHECK_FALSE(kale::base64_decode("Zh").has_value());
    CHECK_FALSE(kale::base64_decode("Zm9=").has_value());
    CHECK_FALSE(kale::base64_decode("Zm9").has_value());
}

TEST_CASE("base64url_encode and base64url_decode RFC 4648 Section 5") {
    // Unpadded vectors
    CHECK_EQ(kale::base64url_encode(""), "");
    CHECK_EQ(kale::base64url_encode("f"), "Zg");
    CHECK_EQ(kale::base64url_encode("fo"), "Zm8");
    CHECK_EQ(kale::base64url_encode("foo"), "Zm9v");
    CHECK_EQ(kale::base64url_encode("foob"), "Zm9vYg");
    CHECK_EQ(kale::base64url_encode("fooba"), "Zm9vYmE");
    CHECK_EQ(kale::base64url_encode("foobar"), "Zm9vYmFy");

    // URL-safe alphabet characters '-' and '_'
    const std::array<uint8_t, 3> special{0xfb, 0xff, 0xfe};
    CHECK_EQ(kale::base64url_encode(special), "-__-");
    auto decoded_special = kale::base64url_decode("-__-");
    REQUIRE(decoded_special.has_value());
    CHECK_EQ(*decoded_special, std::vector<uint8_t>(special.begin(), special.end()));

    // Empty decode
    auto empty_dec = kale::base64url_decode("");
    REQUIRE(empty_dec.has_value());
    CHECK(empty_dec->empty());

    // Reject '+', '/', '=', whitespace, len % 4 == 1, and non-zero trailing bits
    CHECK_FALSE(kale::base64url_decode("+//+").has_value());
    CHECK_FALSE(kale::base64url_decode("Zg==").has_value());
    CHECK_FALSE(kale::base64url_decode("Zm8=").has_value());
    CHECK_FALSE(kale::base64url_decode("Zm 9v").has_value());
    CHECK_FALSE(kale::base64url_decode("Zm9v\n").has_value());
    CHECK_FALSE(kale::base64url_decode("A").has_value());
    CHECK_FALSE(kale::base64url_decode("AAAAA").has_value());
    CHECK_FALSE(kale::base64url_decode("Zh").has_value());
    CHECK_FALSE(kale::base64url_decode("Zm9").has_value());
}

TEST_CASE("orthogonal composition of crypto primitives") {
    const auto mac = kale::hmac(
        kale::DigestAlgorithm::Sha256, "Jefe", "what do ya want for nothing?");
    const std::string encoded = kale::base64url_encode(mac);
    CHECK_EQ(encoded, "W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM");

    const auto decoded = kale::base64url_decode(encoded);
    REQUIRE(decoded.has_value());
    CHECK(kale::constant_time_equals(*decoded, mac));

    const auto sha = kale::digest(kale::DigestAlgorithm::Sha256, "abc");
    const std::string sha_hex = kale::hex_encode(sha);
    const auto sha_back = kale::hex_decode(sha_hex);
    REQUIRE(sha_back.has_value());
    CHECK(kale::constant_time_equals(*sha_back, sha));
}

TEST_CASE("internal Base64 padding rules stay distinct from public codecs") {
    CHECK_EQ(kale::Base64::decode("Zg=="), "f");
    CHECK_FALSE(kale::Base64::decode("Zg"));
    CHECK(kale::base64_decode("Zg").has_value());
    CHECK_EQ(kale::Base64::decode_url("Zg=="), "f");
    CHECK_FALSE(kale::base64url_decode("Zg=="));
    CHECK_FALSE(kale::Base64::decode_url("Zh=="));
}

} // TEST_SUITE("crypto")
