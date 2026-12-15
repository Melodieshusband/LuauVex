#include "luauvex/core/diagnostics.hpp"

#include <sstream>

namespace luauvex {

void DiagnosticEngine::report(DiagSeverity sev, SourceSpan span, std::string message) {
    if (sev == DiagSeverity::Error) {
        ++error_count_;
    }
    diagnostics_.push_back(Diagnostic{sev, span, std::move(message)});
}

void DiagnosticEngine::error(SourceSpan span, std::string message) {
    report(DiagSeverity::Error, span, std::move(message));
}

void DiagnosticEngine::warning(SourceSpan span, std::string message) {
    report(DiagSeverity::Warning, span, std::move(message));
}

std::string DiagnosticEngine::format_all(std::string_view filename) const {
    std::ostringstream oss;
    for (const auto& d : diagnostics_) {
        const char* tag = "error";
        if (d.severity == DiagSeverity::Warning) tag = "warning";
        else if (d.severity == DiagSeverity::Note) tag = "note";
        oss << filename << ":" << d.span.line << ":" << d.span.column << ": " << tag << ": "
            << d.message << "\n";
    }
    return oss.str();
}

void DiagnosticEngine::clear() {
    diagnostics_.clear();
    error_count_ = 0;
}

}
