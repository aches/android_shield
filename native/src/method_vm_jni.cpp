#include "appshield/method_vm.hpp"
#include <jni.h>
#include <array>
#include <cstring>

namespace {
void fail(JNIEnv* env, const char* type, const char* message) {
    jclass exception = env->FindClass(type);
    if (exception) { env->ThrowNew(exception, message); env->DeleteLocalRef(exception); }
}
}

extern "C" JNIEXPORT jint JNICALL Java_com_appshield_runtime_ShieldVm_execute(
    JNIEnv* env, jclass, jstring programHex, jintArray initialLocals) {
    using namespace appshield::method_vm;
    if (!programHex || !initialLocals) {
        fail(env, "java/lang/IllegalStateException", "VM_INVALID_INPUT");
        return 0;
    }
    const auto chars = env->GetStringLength(programHex);
    const auto localCount = env->GetArrayLength(initialLocals);
    if (chars < 40 || static_cast<std::size_t>(chars) > max_program_bytes * 2 || (chars & 1) || localCount > 256 ||
        env->GetStringUTFLength(programHex) != chars) {
        fail(env, "java/lang/IllegalStateException", "VM_INVALID_INPUT");
        return 0;
    }
    const char* hex = env->GetStringUTFChars(programHex, nullptr);
    if (!hex) return 0; // JVM has already installed the allocation exception.
    std::array<std::uint8_t, max_program_bytes> program{};
    bool valid = true;
    for (jsize i = 0; i < chars; ++i) {
        const char c = hex[i];
        int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (digit < 0) { valid = false; break; }
        if ((i & 1) == 0) program[static_cast<std::size_t>(i) / 2] = static_cast<std::uint8_t>(digit << 4);
        else program[static_cast<std::size_t>(i) / 2] |= static_cast<std::uint8_t>(digit);
    }
    env->ReleaseStringUTFChars(programHex, hex);
    if (!valid) {
        fail(env, "java/lang/IllegalStateException", "VM_INVALID_PROGRAM");
        return 0;
    }
    std::array<jint, 256> javaLocals{};
    std::array<std::uint32_t, 256> locals{};
    env->GetIntArrayRegion(initialLocals, 0, localCount, javaLocals.data());
    if (env->ExceptionCheck()) return 0;
    for (jsize i = 0; i < localCount; ++i) locals[static_cast<std::size_t>(i)] = static_cast<std::uint32_t>(javaLocals[static_cast<std::size_t>(i)]);
    const auto result = execute(program.data(), static_cast<std::size_t>(chars) / 2, locals.data(), static_cast<std::size_t>(localCount));
    volatile std::uint8_t* bytes = program.data();
    for (std::size_t i = 0; i < static_cast<std::size_t>(chars) / 2; ++i) bytes[i] = 0;
    volatile jint* old = javaLocals.data();
    volatile std::uint32_t* values = locals.data();
    for (jsize i = 0; i < localCount; ++i) { old[i] = 0; values[i] = 0; }
    if (result.status != Status::OK) {
        const char* message = result.status == Status::DIVIDE_BY_ZERO ? "VM_DIVIDE_BY_ZERO" :
            result.status == Status::INSTRUCTION_LIMIT ? "VM_INSTRUCTION_LIMIT" :
            result.status == Status::INVALID_STACK ? "VM_INVALID_STACK" :
            result.status == Status::INVALID_INPUT ? "VM_INVALID_INPUT" : "VM_INVALID_PROGRAM";
        fail(env, result.status == Status::DIVIDE_BY_ZERO ? "java/lang/ArithmeticException" : "java/lang/IllegalStateException", message);
        return 0;
    }
    static_assert(sizeof(jint) == sizeof(result.value));
    jint value;
    std::memcpy(&value, &result.value, sizeof(value));
    return value;
}
