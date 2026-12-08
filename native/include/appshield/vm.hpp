#pragma once

#include "appshield/string.hpp"

namespace appshield::vm {

// Deliberately small unsigned-integer VM for explicitly ported core functions.
// Arithmetic is modulo 2^32; shifts/rotates mask the shift count to 0..31.
enum class Opcode : std::uint8_t {
    INPUT = 0x17, CONSTANT = 0x29, ADD = 0x3b, XOR = 0x4d,
    MULTIPLY = 0x5f, ROTATE_LEFT = 0x61, SHIFT_RIGHT = 0x73,
    AND = 0x85, RETURN = 0x97
};

struct Instruction {
    Opcode opcode;
    std::uint8_t destination;
    std::uint8_t left;
    std::uint8_t right;
    std::uint32_t immediate;
};

template <std::size_t N>
struct EncodedProgram {
    std::array<std::uint8_t, N * 8> bytes{};
    std::uint64_t seed{};
};

template <std::size_t N>
constexpr EncodedProgram<N> encodeProgram(
    const Instruction (&instructions)[N], std::uint64_t seed) noexcept {
    static_assert(N > 0 && N <= 1024, "VM programs must have 1..1024 instructions");
    EncodedProgram<N> result{{}, seed};
    for (std::size_t index = 0; index < N; ++index) {
        const auto& instruction = instructions[index];
        const std::uint8_t plain[8] = {
            static_cast<std::uint8_t>(instruction.opcode), instruction.destination,
            instruction.left, instruction.right,
            static_cast<std::uint8_t>(instruction.immediate),
            static_cast<std::uint8_t>(instruction.immediate >> 8),
            static_cast<std::uint8_t>(instruction.immediate >> 16),
            static_cast<std::uint8_t>(instruction.immediate >> 24)
        };
        for (std::size_t byte = 0; byte < 8; ++byte) {
            const auto offset = index * 8 + byte;
            result.bytes[offset] = plain[byte] ^
                static_cast<std::uint8_t>(detail::streamWord(seed, offset));
        }
    }
    return result;
}

enum class Status : std::uint8_t {
    OK, INVALID_PROGRAM, INVALID_INPUT, INVALID_REGISTER, UNKNOWN_OPCODE,
    MISSING_RETURN, INSTRUCTION_LIMIT
};

struct Result {
    Status status;
    std::uint32_t value;
};

// Eight registers, at most four inputs, no memory/branch/call instructions. This
// is instruction virtualization, not an automatic C++ compiler transformation.
APP_SHIELD_HIDDEN APP_SHIELD_NOINLINE Result execute(
    const std::uint8_t* encoded, std::size_t byteCount, std::uint64_t seed,
    const std::uint32_t* inputs, std::size_t inputCount) noexcept;

} // namespace appshield::vm
