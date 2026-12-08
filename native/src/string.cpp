#include "appshield/string.hpp"

namespace appshield::detail {

void decodeLiteral(const std::uint8_t* encoded, char* destination,
                   std::size_t length, std::uint64_t seed) noexcept {
    const volatile std::uint8_t* opaque = encoded;
    volatile std::uint64_t opaqueSeed = seed;
    for (std::size_t index = 0; index < length; ++index) {
        destination[index] = static_cast<char>(
            opaque[index] ^ static_cast<std::uint8_t>(streamWord(opaqueSeed, index)));
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

void eraseBytes(void* destination, std::size_t length) noexcept {
    auto* bytes = static_cast<volatile std::uint8_t*>(destination);
    for (std::size_t index = 0; index < length; ++index) bytes[index] = 0;
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

} // namespace appshield::detail
