#pragma once
#include <cstddef>
#include <cstdint>

namespace appshield::method_vm {
constexpr std::size_t max_program_bytes = 20 + 4096 * 12;
enum class Status { OK, INVALID_PROGRAM, INVALID_INPUT, INVALID_STACK, DIVIDE_BY_ZERO, INSTRUCTION_LIMIT };
struct Result { Status status; std::uint32_t value; };
Result execute(const std::uint8_t* program, std::size_t bytes,
               const std::uint32_t* initialLocals, std::size_t localCount) noexcept;
}
