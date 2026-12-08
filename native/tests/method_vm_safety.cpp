#include "appshield/method_vm.hpp"
#include <array>
#include <cassert>
#include <cstdint>
#include <random>
#include <vector>

static void put(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) out.push_back(static_cast<std::uint8_t>(value >> shift));
}
static std::vector<std::uint8_t> program(std::initializer_list<std::array<std::uint32_t, 3>> operations) {
    std::vector<std::uint8_t> out;
    for (auto value : {0x41535631u, 2u, 2u, static_cast<unsigned>(operations.size()), 123u}) put(out, value);
    unsigned index = 0;
    for (const auto& instruction : operations) for (auto value : instruction) {
        auto x = 123u + 0x9e3779b9u * (++index);
        x = (x ^ (x >> 16)) * 0x7feb352du;
        x = (x ^ (x >> 15)) * 0x846ca68bu;
        put(out, value ^ x ^ (x >> 16));
    }
    return out;
}
int main() {
    using namespace appshield::method_vm;
    std::uint32_t locals[]{0x80000000u, 0xffffffffu};
    for (unsigned op : {10u,11u,12u,13u,14u,16u,17u,18u,19u,20u,21u}) {
        auto code = program({{2,0,0},{2,1,0},{op,0,0},{50,0,0}});
        assert(execute(code.data(), code.size(), locals, 2).status == Status::OK);
        for (std::size_t length = 0; length < code.size(); ++length)
            assert(execute(code.data(), length, locals, 2).status == Status::INVALID_PROGRAM);
    }
    auto loop = program({{30,0,0}});
    assert(execute(loop.data(), loop.size(), locals, 2).status == Status::INSTRUCTION_LIMIT);
    auto underflow = program({{10,0,0},{50,0,0}});
    assert(execute(underflow.data(), underflow.size(), locals, 2).status == Status::INVALID_STACK);
    std::mt19937 random(71821);
    for (unsigned i = 0; i < 10000; ++i) {
        auto code = program({{2,0,0},{2,1,0},{10,0,0},{50,0,0}});
        for (unsigned j = 0; j < 4; ++j) code[random() % code.size()] = static_cast<std::uint8_t>(random());
        (void)execute(code.data(), code.size(), locals, 2);
    }
}
