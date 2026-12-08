#include "appshield/vm.hpp"

namespace appshield::vm {

Result execute(const std::uint8_t* encoded, std::size_t byteCount, std::uint64_t seed,
               const std::uint32_t* inputs, std::size_t inputCount) noexcept {
    if (!encoded || !byteCount || byteCount % 8 != 0) return {Status::INVALID_PROGRAM, 0};
    if (byteCount / 8 > 1024) return {Status::INSTRUCTION_LIMIT, 0};
    if (inputCount > 4 || (inputCount && !inputs)) return {Status::INVALID_INPUT, 0};

    std::array<std::uint32_t, 8> registers{};
    const volatile std::uint8_t* opaque = encoded;
    volatile std::uint64_t opaqueSeed = seed;
    Result result{Status::MISSING_RETURN, 0};
    // Decode one instruction at a time; no reusable clear-text bytecode buffer.
    for (std::size_t offset = 0; offset < byteCount; offset += 8) {
        std::array<std::uint8_t, 8> decoded{};
        for (std::size_t byte = 0; byte < 8; ++byte) {
            decoded[byte] = opaque[offset + byte] ^
                static_cast<std::uint8_t>(detail::streamWord(opaqueSeed, offset + byte));
        }
        const auto opcode = static_cast<Opcode>(decoded[0]);
        const auto destination = decoded[1];
        const auto left = decoded[2];
        const auto right = decoded[3];
        const std::uint32_t immediate = static_cast<std::uint32_t>(decoded[4]) |
            (static_cast<std::uint32_t>(decoded[5]) << 8) |
            (static_cast<std::uint32_t>(decoded[6]) << 16) |
            (static_cast<std::uint32_t>(decoded[7]) << 24);
        detail::eraseBytes(decoded.data(), decoded.size());

        // All three encoded register fields must be canonical, even when unused.
        // Registers hold no pointers; all program-dependent accesses are checked.
        if (destination >= registers.size() || left >= registers.size() || right >= registers.size()) {
            result.status = Status::INVALID_REGISTER;
            break;
        }
        switch (opcode) {
        case Opcode::INPUT:
            if (immediate >= inputCount) result.status = Status::INVALID_INPUT;
            else registers[destination] = inputs[immediate];
            break;
        case Opcode::CONSTANT: registers[destination] = immediate; break;
        case Opcode::ADD: registers[destination] = registers[left] + registers[right]; break;
        case Opcode::XOR: registers[destination] = registers[left] ^ registers[right]; break;
        case Opcode::MULTIPLY: registers[destination] = registers[left] * registers[right]; break;
        case Opcode::ROTATE_LEFT: {
            const auto shift = immediate & 31;
            registers[destination] = (registers[left] << shift) |
                (registers[left] >> ((32 - shift) & 31));
            break;
        }
        case Opcode::SHIFT_RIGHT: registers[destination] = registers[left] >> (immediate & 31); break;
        case Opcode::AND: registers[destination] = registers[left] & registers[right]; break;
        case Opcode::RETURN: result = {Status::OK, registers[left]}; break;
        default: result.status = Status::UNKNOWN_OPCODE; break;
        }
        if (result.status != Status::MISSING_RETURN) break;
    }
    detail::eraseBytes(registers.data(), sizeof(registers));
    return result;
}

} // namespace appshield::vm
