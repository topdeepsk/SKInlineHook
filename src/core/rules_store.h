// A single global rule set: the defaults come from the header generated at configure time, and
// validation only performs structural checks.
#ifndef SKIHOOK_CORE_RULES_STORE_H
#define SKIHOOK_CORE_RULES_STORE_H

#include <atomic>
#include <cstdint>

#include <skihook/rules.h>

namespace skihook {

using Rules = skihook_rules;

// Fills the struct from the macros in the generated header; no branching at all.
Rules DefaultRules();

// Returns SKIHOOK_OK or SKIHOOK_E_INVALID_RULES.
int ValidateRules(const Rules& rules);

class RulesStore {
public:
    static RulesStore& Shared();

    // A plain copy; only called inside the api layer's exclusive section.
    Rules Snapshot() const;

    int Set(const Rules& rules);
    void Reset();

    std::uint32_t Generation() const { return generation_.load(std::memory_order_relaxed); }

private:
    RulesStore();

    Rules current_;
    std::atomic<std::uint32_t> generation_{0};
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_RULES_STORE_H
