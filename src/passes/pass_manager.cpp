#include "luauvex/passes/pass.hpp"
#include "luauvex/ir/ir_verifier.hpp"

#include <algorithm>
#include <cctype>
#include <string>

namespace luauvex {

std::optional<ProtectionProfile> parse_profile_name(std::string_view name) noexcept {
    std::string lower(name);
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower == "lite") return ProtectionProfile::Lite;
    if (lower == "balanced") return ProtectionProfile::Balanced;
    if (lower == "hardened") return ProtectionProfile::Hardened;
    if (lower == "vm" || lower == "virtualize") return ProtectionProfile::Vm;
    return std::nullopt;
}

std::string_view profile_to_string(ProtectionProfile p) noexcept {
    switch (p) {
    case ProtectionProfile::Lite:     return "lite";
    case ProtectionProfile::Balanced: return "balanced";
    case ProtectionProfile::Hardened: return "hardened";
    case ProtectionProfile::Vm:       return "vm";
    }
    return "vm";
}

void PassManager::add_pass(std::unique_ptr<IrPass> pass) {
    passes_.push_back(std::move(pass));
}

void PassManager::run_all(IrModule& module, PassContext& ctx) {
    for (auto& p : passes_) {
        p->run(module, ctx);
#ifndef NDEBUG
        (void)IrVerifier::verify(module, ctx.diag);
#endif
    }
}

void PassManager::populate_for_profile(PassManager& pm, ProtectionProfile profile) {
    switch (profile) {
    case ProtectionProfile::Lite:
        pm.add_pass(make_constant_obf_pass());
        break;
    case ProtectionProfile::Balanced:
        pm.add_pass(make_constant_obf_pass());
        pm.add_pass(make_opaque_predicates_pass());
        break;
    case ProtectionProfile::Hardened:
        pm.add_pass(make_constant_obf_pass());
        pm.add_pass(make_opaque_predicates_pass());
        pm.add_pass(make_cff_pass());
        break;
    case ProtectionProfile::Vm:
        pm.add_pass(make_constant_obf_pass());
        pm.add_pass(make_opaque_predicates_pass());
        pm.add_pass(make_cff_pass());
        break;
    }
}

}
