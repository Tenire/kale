/**
 * @file field_desc.h
 * @brief Declarative field descriptors, DTO macros, and reflection traits for Kale.
 */
#ifndef KALE_HTTP_FIELD_DESC_H
#define KALE_HTTP_FIELD_DESC_H

#include <concepts>
#include <cstddef>
#include <optional>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace kale {

template <typename T>
struct is_string_view : std::false_type {};

template <typename CharT, typename Traits>
struct is_string_view<std::basic_string_view<CharT, Traits>> : std::true_type {};

template <typename T>
inline constexpr bool is_string_view_v = is_string_view<std::remove_cvref_t<T>>::value;

template <typename T>
struct is_optional : std::false_type {};

template <typename U>
struct is_optional<std::optional<U>> : std::true_type {
    using value_type = U;
};

template <typename T>
inline constexpr bool is_optional_v = is_optional<std::remove_cvref_t<T>>::value;

template <typename T>
struct is_vector : std::false_type {};

template <typename U>
struct is_vector<std::vector<U>> : std::true_type {
    using value_type = U;
};

template <typename T>
inline constexpr bool is_vector_v = is_vector<std::remove_cvref_t<T>>::value;

/**
 * @brief Tri-state value wrapper for HTTP PATCH semantics: Absent, Null, or Value.
 */
template <typename T>
class PatchField {
public:
    using value_type = T;

    PatchField() noexcept = default;
    PatchField(const PatchField &) = default;
    PatchField(PatchField &&) = default;
    PatchField &operator=(const PatchField &) = default;
    PatchField &operator=(PatchField &&) = default;

    PatchField(std::nullptr_t) noexcept : state_(State::Null), value_(std::nullopt) {}

    PatchField &operator=(std::nullptr_t) noexcept {
        state_ = State::Null;
        value_.reset();
        return *this;
    }

    PatchField(const T &v)
        requires (std::copy_constructible<T> && !std::same_as<T, std::nullptr_t>)
        : state_(State::Value), value_(v) {}

    PatchField(T &&v)
        requires (std::move_constructible<T> && !std::same_as<T, std::nullptr_t>)
        : state_(State::Value), value_(std::move(v)) {}

    template <typename U>
        requires (!std::same_as<std::remove_cvref_t<U>, PatchField<T>> &&
                  !std::same_as<std::remove_cvref_t<U>, T> &&
                  !std::same_as<std::remove_cvref_t<U>, std::nullptr_t> &&
                  std::convertible_to<U, T>)
    PatchField(U &&v)
        : state_(State::Value), value_(std::forward<U>(v)) {}

    static PatchField absent() noexcept { return PatchField{}; }
    static PatchField null() noexcept { return PatchField{nullptr}; }
    static PatchField value(T v) { return PatchField(std::move(v)); }

    bool is_absent() const noexcept { return state_ == State::Absent; }
    bool is_null() const noexcept { return state_ == State::Null; }
    bool has_value() const noexcept { return state_ == State::Value; }
    bool is_present() const noexcept { return state_ != State::Absent; }

    const T &value() const {
        if (!has_value()) {
            throw std::bad_optional_access();
        }
        return *value_;
    }

    T &value() {
        if (!has_value()) {
            throw std::bad_optional_access();
        }
        return *value_;
    }

    const T &operator*() const noexcept { return *value_; }
    T &operator*() noexcept { return *value_; }
    const T *operator->() const noexcept { return value_.operator->(); }
    T *operator->() noexcept { return value_.operator->(); }

    template <typename U>
    T value_or(U &&default_value) const {
        return has_value() ? *value_ : static_cast<T>(std::forward<U>(default_value));
    }

    bool operator==(const PatchField &other) const
        requires std::equality_comparable<T> {
        if (state_ != other.state_) {
            return false;
        }
        if (state_ == State::Value) {
            return *value_ == *other.value_;
        }
        return true;
    }

private:
    enum class State : unsigned char {
        Absent,
        Null,
        Value
    };

    State state_{State::Absent};
    std::optional<T> value_;
};

template <typename T>
struct is_patch_field : std::false_type {};

template <typename U>
struct is_patch_field<PatchField<U>> : std::true_type {
    using value_type = U;
};

template <typename T>
inline constexpr bool is_patch_field_v = is_patch_field<std::remove_cvref_t<T>>::value;

template <typename Class, typename Member, typename... Rules>
struct FieldDesc {
    std::string_view key;
    Member Class::*member;
    std::tuple<Rules...> rules;

    using class_type = Class;
    using member_type = Member;
    using rules_type = std::tuple<Rules...>;

    constexpr const std::tuple<Rules...> &constraints() const noexcept {
        return rules;
    }
};

template <typename Class, typename Member>
FieldDesc(std::string_view, Member Class::*) -> FieldDesc<Class, Member>;

template <typename Class, typename Member, typename... Rules>
FieldDesc(std::string_view, Member Class::*, std::tuple<Rules...>) -> FieldDesc<Class, Member, Rules...>;

template <typename T>
concept HasKaleFields = requires(const T &t) {
    t.__kale_fields();
};

// DTO declarative field binding macros.
#define KALE_FIELD(field, ...) \
    ::kale::FieldDesc{#field, &__kale_self::field, std::make_tuple(__VA_ARGS__)}

#define KALE_BIND(...) \
    const auto &__kale_fields() const { \
        using __kale_self = std::remove_cvref_t<decltype(*this)>; \
        static const auto fields = std::make_tuple(__VA_ARGS__); \
        return fields; \
    }

} // namespace kale

#endif // KALE_HTTP_FIELD_DESC_H
