#include "luauvex/ir/cfg_ir.hpp"

namespace luauvex {

ConstId IrModule::add_nil() {
    for (uint32_t i = 0; i < constants.size(); ++i) {
        if (constants[i].kind == IrConst::Kind::Nil) return ConstId{i};
    }
    ConstId id{static_cast<uint32_t>(constants.size())};
    constants.push_back(IrConst{IrConst::Kind::Nil, false, 0.0, 0, {}});
    return id;
}

ConstId IrModule::add_bool(bool v) {
    for (uint32_t i = 0; i < constants.size(); ++i) {
        if (constants[i].kind == IrConst::Kind::Bool && constants[i].bool_val == v) {
            return ConstId{i};
        }
    }
    ConstId id{static_cast<uint32_t>(constants.size())};
    constants.push_back(IrConst{IrConst::Kind::Bool, v, 0.0, 0, {}});
    return id;
}

ConstId IrModule::add_number(double v) {
    for (uint32_t i = 0; i < constants.size(); ++i) {
        if (constants[i].kind == IrConst::Kind::Number && constants[i].num_val == v) {
            return ConstId{i};
        }
    }
    ConstId id{static_cast<uint32_t>(constants.size())};
    constants.push_back(IrConst{IrConst::Kind::Number, false, v, 0, {}});
    return id;
}

ConstId IrModule::add_int64(int64_t v) {
    for (uint32_t i = 0; i < constants.size(); ++i) {
        if (constants[i].kind == IrConst::Kind::Int64 && constants[i].int_val == v) {
            return ConstId{i};
        }
    }
    ConstId id{static_cast<uint32_t>(constants.size())};
    constants.push_back(IrConst{IrConst::Kind::Int64, false, static_cast<double>(v), v, {}});
    return id;
}

ConstId IrModule::add_string(std::string_view s) {
    for (uint32_t i = 0; i < constants.size(); ++i) {
        if (constants[i].kind == IrConst::Kind::String && constants[i].str_val == s) {
            return ConstId{i};
        }
    }
    ConstId id{static_cast<uint32_t>(constants.size())};
    constants.push_back(IrConst{IrConst::Kind::String, false, 0.0, 0, std::string(s)});
    return id;
}

}
