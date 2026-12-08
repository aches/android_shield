#include <cstddef>
#include <cstdint>
#include <cstring>
#include <jni.h>

#if APP_SAMPLE_PROTECTED
#include "appshield/string.hpp"
#include "appshield/vm.hpp"
#endif

#define SAMPLE_EXPORT extern "C" __attribute__((visibility("default")))

// A defined internal canary must disappear from the protected dynamic exports.
// It remains available in the separately retained debugging artifact.
std::uint32_t appshield_sample_internal_canary(std::uint32_t value) {
    return value ^ 0xfeedface;
}

SAMPLE_EXPORT std::uint32_t appshield_sample_fingerprint(
    std::uint32_t orderId, std::uint32_t amountCents, std::uint32_t regionCode) {
#if APP_SAMPLE_PROTECTED
    using appshield::vm::Instruction;
    using appshield::vm::Opcode;
    // Only this explicitly selected integer algorithm is manually ported to VM
    // instructions. The unprotected implementation is excluded by preprocessing.
    static constexpr Instruction instructions[] = {
        {Opcode::INPUT,       0, 0, 0, 0},
        {Opcode::INPUT,       1, 0, 0, 1},
        {Opcode::INPUT,       2, 0, 0, 2},
        {Opcode::CONSTANT,    3, 0, 0, 0x9e3779b9},
        {Opcode::XOR,         0, 0, 3, 0},
        {Opcode::CONSTANT,    3, 0, 0, 33},
        {Opcode::MULTIPLY,    1, 1, 3, 0},
        {Opcode::ADD,         0, 0, 1, 0},
        {Opcode::ROTATE_LEFT, 0, 0, 0, 7},
        {Opcode::CONSTANT,    3, 0, 0, 0x85ebca6b},
        {Opcode::MULTIPLY,    2, 2, 3, 0},
        {Opcode::XOR,         0, 0, 2, 0},
        {Opcode::CONSTANT,    3, 0, 0, 0xc2b2ae35},
        {Opcode::MULTIPLY,    0, 0, 3, 0},
        {Opcode::SHIFT_RIGHT, 1, 0, 0, 16},
        {Opcode::XOR,         0, 0, 1, 0},
        {Opcode::CONSTANT,    3, 0, 0, 0x7fffffff},
        {Opcode::AND,         0, 0, 3, 0},
        {Opcode::RETURN,      0, 0, 0, 0}
    };
    static constexpr auto program = appshield::vm::encodeProgram(
        instructions, static_cast<std::uint64_t>(APP_SHIELD_BUILD_SEED) ^ 0xb61e63a8df409c27ULL);
    const std::uint32_t inputs[] = {orderId, amountCents, regionCode};
    const auto result = appshield::vm::execute(
        program.bytes.data(), program.bytes.size(), program.seed, inputs, 3);
    return result.status == appshield::vm::Status::OK ? result.value : UINT32_MAX;
#else
    std::uint32_t value = orderId ^ 0x9e3779b9;
    value += amountCents * 33;
    value = (value << 7) | (value >> 25);
    value ^= regionCode * 0x85ebca6b;
    value *= 0xc2b2ae35;
    return (value ^ (value >> 16)) & 0x7fffffff;
#endif
}

// Length-aware C ABI demonstrates UTF-8 and an embedded NUL without returning a
// dangling pointer to a temporary decoded owner. The final terminator is omitted.
SAMPLE_EXPORT std::size_t appshield_sample_text(char* destination, std::size_t capacity) {
#if APP_SAMPLE_PROTECTED
    auto text = SHIELD_STRING("AppShield.Native.Secret.v1|https://internal.example.invalid/orders|用户|\0tail-Δ");
    const auto length = text.size();
    if (destination && capacity >= length) std::memcpy(destination, text.data(), length);
#else
    static constexpr char text[] = "AppShield.Native.Secret.v1|https://internal.example.invalid/orders|用户|\0tail-Δ";
    const auto length = sizeof(text) - 1;
    if (destination && capacity >= length) std::memcpy(destination, text, length);
#endif
    return length;
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jint JNICALL Java_appshield_sample_NativeCore_fingerprint(
    JNIEnv*, jclass, jint orderId, jint amountCents, jint regionCode) {
    return static_cast<jint>(appshield_sample_fingerprint(
        static_cast<std::uint32_t>(orderId), static_cast<std::uint32_t>(amountCents),
        static_cast<std::uint32_t>(regionCode)));
}
