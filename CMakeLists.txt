cmake_minimum_required(VERSION 3.20)
project(luauvex VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(cmake/CompilerWarnings.cmake)

add_library(luauvex_core STATIC
    src/core/arena.cpp
    src/core/interner.cpp
    src/core/rng.cpp
    src/core/diagnostics.cpp
    src/dialect/dialect.cpp
    src/frontend/lexer.cpp
    src/frontend/parser.cpp
    src/sema/sema.cpp
    src/ir/cfg_ir.cpp
    src/ir/ir_builder.cpp
    src/ir/ir_verifier.cpp
    src/passes/pass_manager.cpp
    src/passes/constant_obf.cpp
    src/passes/opaque_predicates.cpp
    src/passes/cff_pass.cpp
    src/vm/visa.cpp
    src/vm/vm_compiler.cpp
    src/codegen/name_mangler.cpp
    src/codegen/native_emitter.cpp
    src/codegen/vm_synthesizer.cpp
    src/pipeline/driver.cpp
)

target_include_directories(luauvex_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
luauvex_set_warnings(luauvex_core)

add_executable(luauvex
    src/cli/main.cpp
)
target_link_libraries(luauvex PRIVATE luauvex_core)
luauvex_set_warnings(luauvex)

enable_testing()
add_executable(luauvex_tests
    tests/unit/test_main.cpp
    tests/unit/test_lexer_parser.cpp
    tests/unit/test_ir_passes.cpp
    tests/differential/test_differential.cpp
)
target_link_libraries(luauvex_tests PRIVATE luauvex_core)
luauvex_set_warnings(luauvex_tests)

# Pass paths to luau.exe and lua.exe if found on host for differential tests
find_program(LUAU_EXECUTABLE luau)
find_program(LUA_EXECUTABLE lua)
if(LUAU_EXECUTABLE)
    target_compile_definitions(luauvex_tests PRIVATE LUAUVEX_LUAU_BIN="${LUAU_EXECUTABLE}")
endif()
if(LUA_EXECUTABLE)
    target_compile_definitions(luauvex_tests PRIVATE LUAUVEX_LUA_BIN="${LUA_EXECUTABLE}")
endif()

add_test(NAME luauvex_all_tests COMMAND luauvex_tests)
