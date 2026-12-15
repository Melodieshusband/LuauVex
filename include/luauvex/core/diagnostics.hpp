#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace luauvex {

struct SourceSpan {
    uint32_t offset = 0;
    uint32_t length = 0;
    uint32_t line   = 1;
    uint32_t column = 1;
};

enum class DiagSeverity : uint8_t {
    Note,
    Warning,
    Error,
};

struct Diagnostic {
    DiagSeverity severity = DiagSeverity::Error;
    SourceSpan span{};
    std::string message;
};

class DiagnosticEngine {
public:
    void report(DiagSeverity sev, SourceSpan span, std::string message);
    void error(SourceSpan span, std::string message);
    void warning(SourceSpan span, std::string message);

    [[nodiscard]] bool has_errors() const noexcept { return error_count_ > 0; }
    [[nodiscard]] size_t error_count() const noexcept { return error_count_; }
    [[nodiscard]] const std::vector<Diagnostic>& diagnostics() const noexcept {
        return diagnostics_;
    }

    [[nodiscard]] std::string format_all(std::string_view filename = "<input>") const;
    void clear();

private:
    std::vector<Diagnostic> diagnostics_;
    size_t error_count_ = 0;
};

}
