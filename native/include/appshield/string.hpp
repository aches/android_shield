#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#if defined(__GNUC__) || defined(__clang__)
#define APP_SHIELD_HIDDEN __attribute__((visibility("hidden")))
#define APP_SHIELD_NOINLINE __attribute__((noinline))
#else
#error "AppShield Native currently supports Clang and GCC toolchains"
#endif

// Use a persisted, per-build value in production. This fallback makes standalone
// header use reproducible; neither this seed nor the encoded bytes are secrets.
#ifndef APP_SHIELD_BUILD_SEED
#define APP_SHIELD_BUILD_SEED 0x415050534849454cULL
#endif

namespace appshield {
namespace detail {

constexpr std::uint64_t streamWord(std::uint64_t seed, std::size_t index) noexcept {
    std::uint64_t value = seed + 0x9e3779b97f4a7c15ULL * (index + 1);
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ULL;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebULL;
    return value ^ (value >> 31);
}

template <std::size_t N>
struct EncodedLiteral {
    std::array<std::uint8_t, N> bytes{};
    std::uint64_t seed{};
};

template <std::size_t N>
constexpr EncodedLiteral<N> encodeLiteral(const char (&text)[N], std::uint64_t seed) noexcept {
    EncodedLiteral<N> result{{}, seed};
    for (std::size_t index = 0; index < N; ++index) {
        result.bytes[index] = static_cast<std::uint8_t>(text[index]) ^
            static_cast<std::uint8_t>(streamWord(seed, index));
    }
    return result;
}

// Separate, non-inline runtime calls and volatile reads prevent constant folding
// back to clear text, including with LTO. The release binary is still scanned.
APP_SHIELD_HIDDEN APP_SHIELD_NOINLINE void decodeLiteral(
    const std::uint8_t* encoded, char* destination, std::size_t length,
    std::uint64_t seed) noexcept;

APP_SHIELD_HIDDEN APP_SHIELD_NOINLINE void eraseBytes(
    void* destination, std::size_t length) noexcept;

} // namespace detail

// Owns the decoded bytes. No shared plaintext cache or thread-local state.
// Pointers/views require a named owner and remain valid only during its lifetime.
template <std::size_t N>
class DecodedString final {
    static_assert(N > 0, "A string literal includes its terminating NUL");
    std::array<char, N> bytes_{};

public:
    explicit DecodedString(const detail::EncodedLiteral<N>& encoded) noexcept {
        detail::decodeLiteral(encoded.bytes.data(), bytes_.data(), N, encoded.seed);
    }

    DecodedString(const DecodedString&) = delete;
    DecodedString& operator=(const DecodedString&) = delete;

    DecodedString(DecodedString&& other) noexcept {
        for (std::size_t index = 0; index < N; ++index) bytes_[index] = other.bytes_[index];
        detail::eraseBytes(other.bytes_.data(), N);
    }

    DecodedString& operator=(DecodedString&& other) noexcept {
        if (this != &other) {
            detail::eraseBytes(bytes_.data(), N);
            for (std::size_t index = 0; index < N; ++index) bytes_[index] = other.bytes_[index];
            detail::eraseBytes(other.bytes_.data(), N);
        }
        return *this;
    }

    ~DecodedString() { detail::eraseBytes(bytes_.data(), N); }

    constexpr std::size_t size() const noexcept { return N - 1; }
    const char* data() const & noexcept { return bytes_.data(); }
    const char* data() const && = delete;
    const char* c_str() const & noexcept { return bytes_.data(); }
    const char* c_str() const && = delete;
    std::string_view view() const & noexcept { return {bytes_.data(), N - 1}; }
    std::string_view view() const && = delete;
};

} // namespace appshield

// Only accepts a narrow (UTF-8 byte) string literal/constexpr char array. constexpr
// material is mandatory: evaluating a runtime string here is a compile error.
#define SHIELD_STRING(text) \
    ([]() { \
        static constexpr auto appshield_encoded_literal = ::appshield::detail::encodeLiteral( \
            text, static_cast<std::uint64_t>(APP_SHIELD_BUILD_SEED) ^ \
                ::appshield::detail::streamWord(__LINE__, __COUNTER__)); \
        return ::appshield::DecodedString<sizeof(text)>(appshield_encoded_literal); \
    }())
