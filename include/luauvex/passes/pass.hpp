#pragma once

#include "luauvex/core/diagnostics.hpp"
#include "luauvex/core/rng.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/ir/cfg_ir.hpp"

#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace luauvex {

enum class ProtectionProfile : uint8_t {
    Lite,
    Balanced,
    Hardened,
    Vm,
};

[[nodiscard]] std::optional<ProtectionProfile> parse_profile_name(std::string_view name) noexcept;
[[nodiscard]] std::string_view profile_to_string(ProtectionProfile p) noexcept;

struct PassContext {
    const DialectFeatures& features;
    CryptoRng& rng;
    DiagnosticEngine& diag;
    ProtectionProfile profile = ProtectionProfile::Vm;
};

class IrPass {
public:
    virtual ~IrPass() = default;
    [[nodiscard]] virtual std::string_view name() const noexcept = 0;
    virtual void run(IrModule& module, PassContext& ctx) = 0;
};

class PassManager {
public:
    void add_pass(std::unique_ptr<IrPass> pass);
    void run_all(IrModule& module, PassContext& ctx);

    static void populate_for_profile(PassManager& pm, ProtectionProfile profile);

private:
    std::vector<std::unique_ptr<IrPass>> passes_;
};

std::unique_ptr<IrPass> make_constant_obf_pass();
std::unique_ptr<IrPass> make_opaque_predicates_pass();
std::unique_ptr<IrPass> make_cff_pass();

}
