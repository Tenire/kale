// Headers are included directly (no umbrella) to check standalone hygiene.
#include <kale/core/http_status.h>
#include <kale/http/validator.h>
#include <kale/http/openapi.h>
#include <kale/middleware/prometheus.h>

#include "doctest/doctest.h"

#include <cstddef>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

static_assert(kale::to_status_code(kale::HttpStatus::OK) == 200);
static_assert(kale::to_status_code(kale::HttpStatus::RangeNotSatisfiable) == 416);
static_assert(kale::HttpStatus::NotFound == 404);
static_assert(404 == kale::HttpStatus::NotFound);
static_assert(kale::HttpStatus::Created != 200);
static_assert(202 != kale::HttpStatus::Created);

struct StatusDocDTO {
    int id{0};

    KALE_BIND(
        KALE_FIELD(id)
    )
};

const kale::HttpMetricSample *find_sample(const std::vector<kale::HttpMetricSample> &samples,
                                          int status) {
    for (const auto &sample : samples) {
        if (sample.status == status) return &sample;
    }
    return nullptr;
}

} // namespace

TEST_CASE("http status helpers convert and compare without casts") {
    CHECK_EQ(kale::to_status_code(kale::HttpStatus::PartialContent), 206);
    CHECK_EQ(kale::status_phrase(kale::HttpStatus::RangeNotSatisfiable), "Range Not Satisfiable");

    const int code = kale::to_status_code(kale::HttpStatus::InternalServerError);
    CHECK(code == kale::HttpStatus::InternalServerError);
    CHECK(kale::HttpStatus::InternalServerError == 500);
    CHECK(kale::HttpStatus::OK != 201);
    CHECK(500 != kale::HttpStatus::NotFound);
    CHECK_FALSE(500 == kale::HttpStatus::NotFound);
}

TEST_CASE("ValidationError uses the HttpStatus constructor and preserves details") {
    kale::ValidationResult result;
    result.add_error("page", "must be >= 1", "0");

    const kale::ValidationError error(result);
    CHECK_EQ(error.status_code(), 422);
    CHECK_EQ(error.status_code(), kale::HttpStatus::UnprocessableEntity);
    CHECK_EQ(error.error_code(), "VALIDATION_FAILED");
    REQUIRE_EQ(error.details().count("page"), 1u);
    CHECK_EQ(error.details().at("page"), "must be >= 1");

    CHECK_THROWS_AS(result.throw_if_invalid(), kale::ValidationError);
    kale::ValidationResult valid;
    CHECK_NOTHROW(valid.throw_if_invalid());
}

TEST_CASE("RouteDoc::response accepts HttpStatus and int without ambiguity") {
    kale::RouteDoc doc;
    doc.response<StatusDocDTO>(kale::HttpStatus::Created, "created")
       .response(kale::HttpStatus::NotFound, "missing")
       .response<StatusDocDTO>(kale::HttpStatus::OK)
       .response<StatusDocDTO>(201, "created int")
       .response(422, "validation int");

    REQUIRE_EQ(doc.responses.count(201), 1u);
    CHECK_EQ(doc.responses.at(201).description, "created int");
    REQUIRE(doc.responses.at(201).schema.has_value());

    REQUIRE_EQ(doc.responses.count(200), 1u);
    CHECK_EQ(doc.responses.at(200).description, "");
    REQUIRE(doc.responses.at(200).schema.has_value());

    REQUIRE_EQ(doc.responses.count(404), 1u);
    CHECK_EQ(doc.responses.at(404).description, "missing");
    CHECK_FALSE(doc.responses.at(404).schema.has_value());

    REQUIRE_EQ(doc.responses.count(422), 1u);
    CHECK_EQ(doc.responses.at(422).description, "validation int");
    CHECK_FALSE(doc.responses.at(422).schema.has_value());
}

TEST_CASE("PrometheusRegistry::observe accepts HttpStatus and int without ambiguity") {
    kale::PrometheusRegistry registry;
    registry.observe("GET", "/enum", kale::HttpStatus::Created, 0.25);
    registry.observe("GET", "/int", 202, 0.5);

    const auto samples = registry.snapshot();
    const auto *enum_sample = find_sample(samples, 201);
    REQUIRE(enum_sample);
    CHECK_EQ(enum_sample->route, "/enum");
    CHECK_EQ(enum_sample->requests, 1u);
    CHECK_EQ(enum_sample->duration_seconds, 0.25);
    const auto *int_sample = find_sample(samples, 202);
    REQUIRE(int_sample);
    CHECK_EQ(int_sample->route, "/int");

    CHECK_THROWS_AS(registry.observe("GET", "/enum", kale::HttpStatus::OK, -1.0), std::invalid_argument);
    CHECK_THROWS_AS(registry.observe("GET", "/enum", kale::HttpStatus::OK,
                                     std::numeric_limits<double>::infinity()),
                    std::invalid_argument);
    CHECK_THROWS_AS(registry.observe("GET", "/enum", kale::HttpStatus::OK,
                                     std::numeric_limits<double>::quiet_NaN()),
                    std::invalid_argument);
}
