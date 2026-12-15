#pragma once

#include "luauvex/core/diagnostics.hpp"
#include "luauvex/ir/cfg_ir.hpp"

namespace luauvex {

class IrVerifier {
public:
    static bool verify(const IrModule& module, DiagnosticEngine& diag);
};

}
