#include "appshield/string.hpp"
#include "appshield/vm.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
    std::abort(); } } while (false)

static auto initializedBeforeMain = SHIELD_STRING("static-initialization");

int main() {
    auto empty = SHIELD_STRING("");
    CHECK(empty.size() == 0 && empty.c_str()[0] == '\0');
    auto text = SHIELD_STRING("用户🙂\0tail");
    constexpr char expected[] = "用户🙂\0tail";
    CHECK(text.size() == sizeof(expected) - 1);
    CHECK(text.view() == std::string_view(expected, sizeof(expected) - 1));
    CHECK(text.data()[text.size()] == '\0');
    CHECK(initializedBeforeMain.view() == "static-initialization");
    static_assert(!std::is_copy_constructible_v<decltype(text)>);
    static_assert(!std::is_copy_assignable_v<decltype(text)>);

    auto moved = std::move(text);
    CHECK(moved.view() == std::string_view(expected, sizeof(expected) - 1));
    for (std::size_t index = 0; index <= text.size(); ++index) CHECK(text.data()[index] == 0);
    auto assigned = SHIELD_STRING("用户🙂\0tail");
    assigned = std::move(moved);
    CHECK(assigned.view() == std::string_view(expected, sizeof(expected) - 1));
    for (std::size_t index = 0; index <= moved.size(); ++index) CHECK(moved.data()[index] == 0);
    auto& sameOwner = assigned;
    assigned = std::move(sameOwner);
    CHECK(assigned.view() == std::string_view(expected, sizeof(expected) - 1));

    std::uint8_t raw[] = {1, 2, 3, 4, 5};
    appshield::detail::eraseBytes(raw, sizeof(raw));
    for (auto byte : raw) CHECK(byte == 0);
    constexpr auto encoded = appshield::detail::encodeLiteral("destructor-wipe", 17);
    using Wiped = appshield::DecodedString<sizeof("destructor-wipe")>;
    alignas(Wiped) unsigned char storage[sizeof(Wiped)];
    auto* owner = new (storage) Wiped(encoded);
    CHECK(owner->view() == "destructor-wipe");
    owner->~Wiped();
    for (auto byte : storage) CHECK(byte == 0);

    std::atomic<bool> threadsOk{true};
    std::vector<std::thread> threads;
    for (int number = 0; number < 8; ++number) {
        threads.emplace_back([&] {
            for (int iteration = 0; iteration < 2000; ++iteration) {
                auto concurrent = SHIELD_STRING("parallel-用户\0byte");
                constexpr char reference[] = "parallel-用户\0byte";
                if (concurrent.view() != std::string_view(reference, sizeof(reference) - 1)) threadsOk = false;
            }
        });
    }
    for (auto& thread : threads) thread.join();
    CHECK(threadsOk.load());

    using appshield::vm::Instruction;
    using appshield::vm::Opcode;
    using appshield::vm::Status;
    constexpr Instruction rotate[] = {
        {Opcode::INPUT, 0, 0, 0, 0}, {Opcode::ROTATE_LEFT, 1, 0, 0, 32},
        {Opcode::RETURN, 0, 1, 0, 0}
    };
    constexpr auto program = appshield::vm::encodeProgram(rotate, 123);
    const std::uint32_t input[] = {0xffffffff};
    auto result = appshield::vm::execute(program.bytes.data(), program.bytes.size(), program.seed, input, 1);
    CHECK(result.status == Status::OK && result.value == UINT32_MAX);
    CHECK(appshield::vm::execute(nullptr, 8, 0, input, 1).status == Status::INVALID_PROGRAM);
    CHECK(appshield::vm::execute(program.bytes.data(), 7, 0, input, 1).status == Status::INVALID_PROGRAM);
    CHECK(appshield::vm::execute(program.bytes.data(), program.bytes.size(), program.seed, nullptr, 1).status == Status::INVALID_INPUT);
    CHECK(appshield::vm::execute(program.bytes.data(), program.bytes.size(), program.seed, input, 0).status == Status::INVALID_INPUT);
    CHECK(appshield::vm::execute(program.bytes.data(), 1025 * 8, 0, input, 1).status == Status::INSTRUCTION_LIMIT);

    constexpr Instruction missing[] = {{Opcode::CONSTANT, 0, 0, 0, 123}};
    constexpr auto noReturn = appshield::vm::encodeProgram(missing, 11);
    CHECK(appshield::vm::execute(noReturn.bytes.data(), noReturn.bytes.size(), noReturn.seed, nullptr, 0).status == Status::MISSING_RETURN);
    constexpr Instruction badRegister[] = {{Opcode::CONSTANT, 8, 0, 0, 123}};
    constexpr auto invalidRegister = appshield::vm::encodeProgram(badRegister, 11);
    CHECK(appshield::vm::execute(invalidRegister.bytes.data(), invalidRegister.bytes.size(), invalidRegister.seed, nullptr, 0).status == Status::INVALID_REGISTER);
    constexpr Instruction unknown[] = {{static_cast<Opcode>(0xff), 0, 0, 0, 123}};
    constexpr auto invalidOpcode = appshield::vm::encodeProgram(unknown, 11);
    CHECK(appshield::vm::execute(invalidOpcode.bytes.data(), invalidOpcode.bytes.size(), invalidOpcode.seed, nullptr, 0).status == Status::UNKNOWN_OPCODE);
    std::puts("PASS: UTF-8, embedded NUL, empty, static init, move, wipe, 8-thread decode, VM/error semantics");
}
