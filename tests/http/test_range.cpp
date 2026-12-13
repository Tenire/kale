#include "doctest/doctest.h"

#include <cstdint>
#include <ctime>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

#include "kale/core/http_error.h"
#include "kale/http/range.h"

TEST_SUITE("range") {

TEST_CASE("Byte-range spec parsing: units, OWS, and absent headers") {
    SUBCASE("Empty and unsupported units are ignored") {
        CHECK(kale::parse_byte_range_spec("").status == kale::ByteRangeSpecStatus::Absent);
        CHECK(kale::parse_byte_range_spec("items=0-1").status == kale::ByteRangeSpecStatus::Absent);
        CHECK(kale::parse_byte_range_spec("gzip").status == kale::ByteRangeSpecStatus::Absent);
    }

    SUBCASE("Unit is matched case-insensitively") {
        auto spec = kale::parse_byte_range_spec("BYTES=0-9");
        CHECK(spec.status == kale::ByteRangeSpecStatus::Valid);
        CHECK(spec.kind == kale::ByteRangeSpec::Kind::Closed);
        CHECK_EQ(spec.first, 0u);
        CHECK_EQ(spec.last, 9u);

        CHECK(kale::parse_byte_range_spec("Bytes=5-").status == kale::ByteRangeSpecStatus::Valid);
    }

    SUBCASE("Surrounding OWS is tolerated") {
        auto spec = kale::parse_byte_range_spec(" \t bytes=3-5 \t ");
        CHECK(spec.status == kale::ByteRangeSpecStatus::Valid);
        CHECK(spec.kind == kale::ByteRangeSpec::Kind::Closed);
        CHECK_EQ(spec.first, 3u);
        CHECK_EQ(spec.last, 5u);
    }

    SUBCASE("Multi-range is unsupported and therefore absent") {
        CHECK(kale::parse_byte_range_spec("bytes=0-1,3-4").status == kale::ByteRangeSpecStatus::Absent);
        CHECK(kale::parse_byte_range_spec("bytes=0-1, 3-4").status == kale::ByteRangeSpecStatus::Absent);
    }

    SUBCASE("Malformed single byte range is invalid") {
        for (std::string_view header : {
                 "bytes=abc-2", "bytes=5-2", "bytes=-0", "bytes=-",
                 "bytes=", "bytes=1-2-3", "bytes", "bytes=+1-2"}) {
            CHECK_MESSAGE(kale::parse_byte_range_spec(header).status == kale::ByteRangeSpecStatus::Invalid,
                          std::string(header));
        }
    }

    SUBCASE("Kinds are classified correctly") {
        CHECK(kale::parse_byte_range_spec("bytes=-5").kind == kale::ByteRangeSpec::Kind::Suffix);
        CHECK(kale::parse_byte_range_spec("bytes=5-").kind == kale::ByteRangeSpec::Kind::OpenEnded);
        CHECK(kale::parse_byte_range_spec("bytes=1-5").kind == kale::ByteRangeSpec::Kind::Closed);
    }
}

TEST_CASE("Byte-range resolution against representation size") {
    SUBCASE("Suffix range") {
        auto r = kale::parse_byte_range("bytes=-3", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.start, 7u);
        CHECK_EQ(r.end, 9u);
        CHECK_EQ(r.total, 10u);
        CHECK_EQ(r.length(), 3u);
    }

    SUBCASE("Suffix larger than the resource clamps to the whole body") {
        auto r = kale::parse_byte_range("bytes=-999", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.start, 0u);
        CHECK_EQ(r.end, 9u);
        CHECK_EQ(r.length(), 10u);
    }

    SUBCASE("Open-ended range") {
        auto r = kale::parse_byte_range("bytes=7-", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.start, 7u);
        CHECK_EQ(r.end, 9u);
        CHECK_EQ(r.length(), 3u);
    }

    SUBCASE("Closed range and end clamping") {
        auto r = kale::parse_byte_range("bytes=3-5", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.start, 3u);
        CHECK_EQ(r.end, 5u);
        CHECK_EQ(r.length(), 3u);

        auto clamped = kale::parse_byte_range("bytes=0-999", 10);
        CHECK(clamped.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(clamped.start, 0u);
        CHECK_EQ(clamped.end, 9u);
        CHECK_EQ(clamped.length(), 10u);
    }

    SUBCASE("Single-byte range") {
        auto r = kale::parse_byte_range("bytes=0-0", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.length(), 1u);
    }

    SUBCASE("Oversized decimal offsets saturate without wrapping") {
        auto r = kale::parse_byte_range("bytes=0-99999999999999999999999999", 10);
        CHECK(r.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(r.start, 0u);
        CHECK_EQ(r.end, 9u);

        auto suffix = kale::parse_byte_range("bytes=-99999999999999999999999999", 10);
        CHECK(suffix.status == kale::ByteRangeResolveStatus::Satisfiable);
        CHECK_EQ(suffix.start, 0u);
        CHECK_EQ(suffix.end, 9u);
    }

    SUBCASE("Unsatisfiable ranges") {
        for (std::string_view header : {"bytes=10-", "bytes=10-20", "bytes=5-2", "bytes=-0", "bytes=abc-2"}) {
            auto r = kale::parse_byte_range(header, 10);
            CHECK_MESSAGE(r.status == kale::ByteRangeResolveStatus::Unsatisfiable, std::string(header));
            CHECK_EQ(r.length(), 0u);
        }
        auto beyond = kale::parse_byte_range("bytes=99999999999999999999999999-", 10);
        CHECK(beyond.status == kale::ByteRangeResolveStatus::Unsatisfiable);
    }

    SUBCASE("Empty resources cannot satisfy a byte range") {
        auto empty = kale::parse_byte_range("bytes=0-", 0);
        CHECK(empty.status == kale::ByteRangeResolveStatus::Unsatisfiable);
        CHECK_EQ(empty.length(), 0u);

        auto absent = kale::parse_byte_range("items=0-1", 0);
        CHECK(absent.status == kale::ByteRangeResolveStatus::Absent);
        CHECK_EQ(absent.length(), 0u);
    }
}

TEST_CASE("If-Range precondition evaluation") {
    const std::string strong_etag = "\"abc123\"";

    SUBCASE("Empty or OWS-only If-Range is invalid and disables the range") {
        CHECK_FALSE(kale::evaluate_if_range("", strong_etag));
        CHECK_FALSE(kale::evaluate_if_range("   ", strong_etag));
        CHECK_FALSE(kale::evaluate_if_range(" \t ", strong_etag, std::time_t{0}));
    }

    SUBCASE("Strong entity-tag equality") {
        CHECK(kale::evaluate_if_range(strong_etag, strong_etag));
        CHECK_FALSE(kale::evaluate_if_range("\"other\"", strong_etag));
    }

    SUBCASE("Weak entity-tags never validate If-Range") {
        CHECK_FALSE(kale::evaluate_if_range("W/" + strong_etag, strong_etag));
        CHECK_FALSE(kale::evaluate_if_range("w/" + strong_etag, strong_etag));
        CHECK_FALSE(kale::evaluate_if_range(strong_etag, "W/" + strong_etag));
    }

    SUBCASE("Malformed quotes are rejected without reading out of bounds") {
        CHECK_FALSE(kale::evaluate_if_range("\"", strong_etag));
        CHECK_FALSE(kale::evaluate_if_range("\"abc", strong_etag));
        CHECK_FALSE(kale::evaluate_if_range("abc\"", strong_etag));
    }

    SUBCASE("HTTP-date If-Range requires an exact strong Last-Modified match") {
        std::tm tm{};
        tm.tm_year = 94; // 1994
        tm.tm_mon = 10;  // November
        tm.tm_mday = 6;
        tm.tm_hour = 8;
        tm.tm_min = 49;
        tm.tm_sec = 37;
        const std::time_t modified = timegm(&tm);

        CHECK(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:37 GMT", strong_etag, modified));
        CHECK_FALSE(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:37 GMT", strong_etag, modified - 1));
        CHECK_FALSE(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:37 GMT", strong_etag, modified + 1));
        CHECK_FALSE(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:37 GMT", strong_etag));
    }

    SUBCASE("A date later than the representation still fails without an exact match") {
        const std::time_t modified = std::time_t{784111777};
        CHECK_FALSE(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:38 GMT", strong_etag, modified));
        CHECK(kale::evaluate_if_range("Sun, 06 Nov 1994 08:49:37 GMT", strong_etag, modified));
    }

    SUBCASE("Obsolete HTTP-date formats are accepted") {
        std::tm tm{};
        tm.tm_year = 94;
        tm.tm_mon = 10;
        tm.tm_mday = 6;
        tm.tm_hour = 8;
        tm.tm_min = 49;
        tm.tm_sec = 37;
        const std::time_t modified = timegm(&tm);

        CHECK(kale::evaluate_if_range("Sunday, 06-Nov-94 08:49:37 GMT", strong_etag, modified));
        CHECK(kale::evaluate_if_range("Sun Nov  6 08:49:37 1994", strong_etag, modified));
    }

    SUBCASE("Invalid date falls back to no partial response") {
        CHECK_FALSE(kale::evaluate_if_range("not-a-date", strong_etag, std::time_t{0}));
    }
}

TEST_CASE("Content-Range formatting helpers") {
    CHECK_EQ(kale::format_content_range(0, 9, 100), "bytes 0-9/100");
    CHECK_EQ(kale::format_content_range(5, 5, 6), "bytes 5-5/6");
    CHECK_EQ(kale::format_unsatisfiable_content_range(357), "bytes */357");
    CHECK_EQ(kale::format_unsatisfiable_content_range(0), "bytes */0");
}

TEST_CASE("HttpError::range_not_satisfiable emits a scoped Content-Range header") {
    auto err = kale::HttpError::range_not_satisfiable(357);
    CHECK_EQ(err.status_code(), 416);
    CHECK_EQ(err.error_code(), "RANGE_NOT_SATISFIABLE");

    bool has_content_range = false;
    for (const auto &[key, value] : err.headers()) {
        if (key == "Content-Range") {
            has_content_range = true;
            CHECK_EQ(value, "bytes */357");
        }
    }
    CHECK(has_content_range);

    SUBCASE("Content-Range remains forbidden on non-416 errors") {
        kale::HttpError bad(400, "Bad Request");
        CHECK_THROWS_AS(bad.with_header("Content-Range", "bytes */10"), std::invalid_argument);

        kale::HttpError server_error(kale::HttpStatus::InternalServerError, "Internal Server Error");
        CHECK_THROWS_AS(server_error.with_header("Content-Range", "bytes */10"), std::invalid_argument);
    }

    SUBCASE("Other framing headers remain forbidden on 416") {
        kale::HttpError err416(kale::HttpStatus::RangeNotSatisfiable, "Range Not Satisfiable");
        CHECK_THROWS_AS(err416.with_header("Content-Length", "0"), std::invalid_argument);
        CHECK_THROWS_AS(err416.with_header("Transfer-Encoding", "chunked"), std::invalid_argument);
    }
}

}
