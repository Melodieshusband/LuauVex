#include <iostream>

int run_lexer_parser_tests();
int run_ir_passes_tests();
int run_differential_tests();

int main() {
    int failures = 0;
    failures += run_lexer_parser_tests();
    failures += run_ir_passes_tests();
    failures += run_differential_tests();

    if (failures == 0) {
        std::cout << "[ALL TESTS PASSED]\n";
        return 0;
    }
    std::cerr << "[TESTS FAILED: " << failures << "]\n";
    return 1;
}
