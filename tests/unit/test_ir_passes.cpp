#include "luauvex/pipeline/driver.hpp"

#include <iostream>

int run_ir_passes_tests() {
    int fails = 0;
    auto check = [&](bool cond, const char* name) {
        if (!cond) {
            std::cerr << "FAIL [ir_passes]: " << name << "\n";
            ++fails;
        }
    };

    const char* sample = R"luau(
        local function make_acc(init: number)
            local total = init
            return function(delta: number)
                total += delta
                return total
            end
        end
        local acc = make_acc(10)
        return acc(5)
    )luau";

    luauvex::ObfuscatorDriver driver;

    luauvex::ObfuscateOptions opts1;
    opts1.dialect = luauvex::TargetDialect::Luau;
    opts1.profile = luauvex::ProtectionProfile::Vm;
    opts1.seed = 123456789ULL;
    opts1.generate_source_map = true;

    auto r1 = driver.obfuscate(sample, opts1, "test.luau");
    auto r2 = driver.obfuscate(sample, opts1, "test.luau");

    check(r1.success, "VM obfuscation succeeds");
    check(r1.output_code == r2.output_code, "Deterministic build with same seed");
    check(!r1.source_map_json.empty(), "Source map generated");

    luauvex::ObfuscateOptions opts2 = opts1;
    opts2.seed = 987654321ULL;
    auto r3 = driver.obfuscate(sample, opts2, "test.luau");
    check(r3.success && r3.output_code != r1.output_code, "Polymorphic output differs with new seed");

    for (auto prof : {luauvex::ProtectionProfile::Lite,
                      luauvex::ProtectionProfile::Balanced,
                      luauvex::ProtectionProfile::Hardened,
                      luauvex::ProtectionProfile::Vm}) {
        luauvex::ObfuscateOptions po = opts1;
        po.profile = prof;
        auto rp = driver.obfuscate(sample, po, "test.luau");
        check(rp.success && !rp.output_code.empty(), "Profile builds cleanly");
    }

    return fails;
}
