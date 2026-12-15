#pragma once

#include "luauvex/codegen/codegen.hpp"
#include "luauvex/core/diagnostics.hpp"
#include "luauvex/dialect/dialect.hpp"
#include "luauvex/passes/pass.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace luauvex {

struct ObfuscateOptions {
    TargetDialect dialect = TargetDialect::Luau;
    ProtectionProfile profile = ProtectionProfile::Vm;
    NameMangleStyle mangle_style = NameMangleStyle::Confusable;
    uint64_t seed = 0;
    bool allow_fenv_emulation = false;
    bool enable_integrity_check = true;
    bool generate_source_map = false;
    bool minify = true;
};

struct ObfuscateResult {
    bool success = false;
    std::string output_code;
    std::string source_map_json;
    std::string diagnostics_text;
};

class ObfuscatorDriver {
public:
    [[nodiscard]] ObfuscateResult obfuscate(std::string_view source,
                                            const ObfuscateOptions& opts,
                                            std::string_view filename = "<input>");
};

}
