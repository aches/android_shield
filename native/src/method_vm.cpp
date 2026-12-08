#include "appshield/method_vm.hpp"
#include <array>

namespace appshield::method_vm {
namespace {
std::uint32_t word(const std::uint8_t* p) noexcept {
    return std::uint32_t(p[0]) | (std::uint32_t(p[1]) << 8) |
        (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[3]) << 24);
}
std::uint32_t stream(std::uint32_t seed, std::uint32_t index) noexcept {
    auto x = seed + 0x9e3779b9u * (index + 1);
    x = (x ^ (x >> 16)) * 0x7feb352du;
    x = (x ^ (x >> 15)) * 0x846ca68bu;
    return x ^ (x >> 16);
}
std::int64_t signedValue(std::uint32_t value) noexcept {
    return value <= 0x7fffffffu ? std::int64_t(value) : std::int64_t(value) - 0x100000000ll;
}
// State is erased on all exits, including malformed programs and arithmetic exceptions.
struct State {
    std::array<std::uint32_t, 256> stack{}, locals{};
    ~State() {
        volatile std::uint32_t* s = stack.data();
        volatile std::uint32_t* l = locals.data();
        for (std::size_t i = 0; i < 256; ++i) { s[i] = 0; l[i] = 0; }
    }
};
}

Result execute(const std::uint8_t* program, std::size_t bytes,
               const std::uint32_t* initialLocals, std::size_t localCount) noexcept {
    if (!program || bytes < 20 || bytes > max_program_bytes || word(program) != 0x41535631u)
        return {Status::INVALID_PROGRAM, 0};
    const auto maxStack = word(program + 4), maxLocals = word(program + 8);
    const auto count = word(program + 12), seed = word(program + 16);
    if (!maxStack || maxStack > 256 || maxLocals > 256 || !count || count > 4096 || bytes != 20 + count * 12)
        return {Status::INVALID_PROGRAM, 0};
    if (localCount > maxLocals || (localCount && !initialLocals)) return {Status::INVALID_INPUT, 0};
    // Reject invalid instructions even if a branch would make them unreachable.
    for (std::uint32_t pc = 0; pc < count; ++pc) {
        const auto* p = program + 20 + pc * 12;
        auto op = word(p) ^ stream(seed, pc * 3);
        auto a = word(p + 4) ^ stream(seed, pc * 3 + 1);
        auto b = word(p + 8) ^ stream(seed, pc * 3 + 2);
        if (op == 1) { if (b) return {Status::INVALID_PROGRAM, 0}; }
        else if (op >= 2 && op <= 4) {
            if (a >= maxLocals || (op != 4 && b)) return {Status::INVALID_PROGRAM, 0};
        } else if (op >= 30 && op <= 42) {
            if (a >= count || b) return {Status::INVALID_PROGRAM, 0};
        } else if (op == 5 || op == 6 || (op >= 10 && op <= 24) || op == 50) {
            if (a || b) return {Status::INVALID_PROGRAM, 0};
        } else return {Status::INVALID_PROGRAM, 0};
    }
    State state;
    for (std::size_t i = 0; i < localCount; ++i) state.locals[i] = initialLocals[i];
    std::uint32_t pc = 0, size = 0;
    for (std::uint32_t steps = 0; steps < 10000000; ++steps) {
        if (pc >= count) return {Status::INVALID_PROGRAM, 0};
        const auto* p = program + 20 + pc * 12;
        auto op = word(p) ^ stream(seed, pc * 3);
        auto a = word(p + 4) ^ stream(seed, pc * 3 + 1);
        auto b = word(p + 8) ^ stream(seed, pc * 3 + 2);
        ++pc;
        if (op == 1 || op == 2 || op == 6) {
            if (size >= maxStack || (op == 6 && !size)) return {Status::INVALID_STACK, 0};
            auto value = op == 1 ? a : op == 2 ? state.locals[a] : state.stack[size - 1];
            state.stack[size++] = value;
        } else if (op == 3 || op == 5) {
            if (!size) return {Status::INVALID_STACK, 0};
            auto value = state.stack[--size];
            if (op == 3) state.locals[a] = value;
        } else if (op == 4) state.locals[a] += b;
        else if (op == 15 || (op >= 22 && op <= 24)) {
            if (!size) return {Status::INVALID_STACK, 0};
            auto& value = state.stack[size - 1];
            if (op == 15) value = 0u - value;
            else if (op == 22) value = (value & 0xffu) | ((value & 0x80u) ? 0xffffff00u : 0u);
            else if (op == 23) value &= 0xffffu;
            else value = (value & 0xffffu) | ((value & 0x8000u) ? 0xffff0000u : 0u);
        } else if (op >= 10 && op <= 21) {
            if (size < 2) return {Status::INVALID_STACK, 0};
            const auto right = state.stack[--size];
            auto& left = state.stack[size - 1];
            switch (op) {
            case 10: left += right; break;
            case 11: left -= right; break;
            case 12: left *= right; break;
            case 13: case 14:
                if (!right) return {Status::DIVIDE_BY_ZERO, 0};
                // int64 math handles Java MIN_VALUE / -1 without C++ overflow.
                left = static_cast<std::uint32_t>(op == 13 ? signedValue(left) / signedValue(right) : signedValue(left) % signedValue(right));
                break;
            case 16: left <<= (right & 31u); break;
            case 17: {
                auto shift = right & 31u;
                auto sign = left & 0x80000000u;
                left >>= shift;
                if (sign && shift) left |= 0xffffffffu << (32u - shift);
                break;
            }
            case 18: left >>= (right & 31u); break;
            case 19: left &= right; break;
            case 20: left |= right; break;
            case 21: left ^= right; break;
            default: return {Status::INVALID_PROGRAM, 0};
            }
        } else if (op == 30) pc = a;
        else if (op >= 31 && op <= 42) {
            const bool binary = op >= 37;
            if (size < (binary ? 2u : 1u)) return {Status::INVALID_STACK, 0};
            const auto right = binary ? signedValue(state.stack[--size]) : 0;
            const auto left = signedValue(state.stack[--size]);
            const auto condition = binary ? op - 37 : op - 31;
            const bool branch = condition == 0 ? left == right : condition == 1 ? left != right :
                condition == 2 ? left < right : condition == 3 ? left >= right : condition == 4 ? left > right : left <= right;
            if (branch) pc = a;
        } else if (op == 50) {
            if (!size) return {Status::INVALID_STACK, 0};
            return {Status::OK, state.stack[size - 1]};
        } else return {Status::INVALID_PROGRAM, 0};
    }
    return {Status::INSTRUCTION_LIMIT, 0};
}
}
