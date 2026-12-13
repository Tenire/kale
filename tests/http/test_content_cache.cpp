#include <atomic>
#include <string>
#include <thread>
#include <vector>

#include <doctest/doctest.h>

#include "kale/http/content_cache.h"

TEST_CASE("content cache hits refresh recency and pinned bytes survive eviction") {
    kale::ContentCache cache({.max_entries = 2, .max_bytes = 16});
    REQUIRE(cache.put("original:v1", "abc"));
    REQUIRE(cache.put("thumbnail:v1", "de"));
    auto thumb = cache.get("thumbnail:v1");
    REQUIRE(thumb);
    const auto original = cache.get("original:v1");
    REQUIRE(original);
    REQUIRE(cache.put("thumbnail:v2", "different"));
    CHECK_FALSE(cache.get("thumbnail:v1"));
    CHECK_EQ(*thumb, "de");
    CHECK_EQ(cache.get("original:v1"), original);
    CHECK_EQ(cache.size(), 2);
    CHECK_EQ(cache.resident_bytes(), 12);
}

TEST_CASE("cache replacement and byte bounds do not invalidate existing readers") {
    kale::ContentCache cache({.max_entries = 8, .max_bytes = 6});
    REQUIRE(cache.put("a", "old"));
    auto old = cache.get("a");
    REQUIRE(old);
    REQUIRE(cache.put("b", "abc"));
    CHECK_FALSE(cache.put("a", "too large"));
    CHECK_EQ(cache.get("a"), old);
    CHECK_EQ(cache.resident_bytes(), 6);
    REQUIRE(cache.put("a", "new!"));
    auto current = cache.get("a");
    REQUIRE(current);
    CHECK_EQ(*current, "new!");
    CHECK_EQ(*old, "old");
    CHECK_FALSE(cache.get("b"));
    CHECK_EQ(cache.resident_bytes(), 4);
    CHECK(cache.erase("a"));
    CHECK_FALSE(cache.erase("a"));
    CHECK_FALSE(cache.get("a"));
    CHECK_EQ(*current, "new!");
    CHECK_EQ(cache.resident_bytes(), 0);
}

TEST_CASE("cache distinguishes an empty hit from a miss and erases binary keys") {
    kale::ContentCache cache({.max_entries = 2, .max_bytes = 8});
    const std::string key("x\0y", 3);
    REQUIRE(cache.put(key, ""));
    auto empty = cache.get(key);
    REQUIRE(empty);
    CHECK(empty->empty());
    CHECK_FALSE(cache.get("x"));
    cache.clear();
    CHECK_FALSE(cache.get(key));
    CHECK_EQ(cache.size(), 0);
    CHECK_EQ(cache.resident_bytes(), 0);
    CHECK(empty->empty());

    kale::ContentCache disabled({.max_entries = 0, .max_bytes = 8});
    CHECK_FALSE(disabled.put("key", "value"));
    CHECK_FALSE(disabled.get("key"));
}

TEST_CASE("conflicting operations do not mutate a pinned cache hit") {
    kale::ContentCache cache({.max_entries = 1, .max_bytes = 64});
    REQUIRE(cache.put("shared", "pinned"));
    auto pinned = cache.get("shared");
    REQUIRE(pinned);
    std::atomic<bool> valid{true};
    std::vector<std::jthread> writers;
    for (int id = 0; id < 4; ++id) {
        writers.emplace_back([&, id] {
            const auto bytes = std::string(32, static_cast<char>('a' + id));
            for (int i = 0; i < 50; ++i) {
                cache.put("shared", bytes);
                auto hit = cache.get("shared");
                cache.erase("shared");
                if (hit && (hit->size() != 32 || *hit != std::string(32, hit->front()))) {
                    valid.store(false);
                }
            }
        });
    }
    writers.clear();
    CHECK(valid.load());
    CHECK_EQ(*pinned, "pinned");
    CHECK_EQ(cache.size(), 0);
    CHECK_EQ(cache.resident_bytes(), 0);
}
