#include "core/rules_store.h"

#include <cstddef>
#include <type_traits>

#include <skihook/jump_forms.h>

#include "platform/platform.h"

namespace skihook {
namespace {

// Safety net against "accidental layout changes": reordering or retyping a field must bump the major
// version as well.
static_assert(std::is_standard_layout_v<skihook_site_rules>);
static_assert(offsetof(skihook_site_rules, prefer_shortest) == 12);
static_assert(offsetof(skihook_site_rules, allow_long_landing) == 16);
/* allow_long_landing is uint8_t: it occupies 16, 17-19 are padding, and sizeof is still 20. */
static_assert(sizeof(skihook_site_rules) == 20);
static_assert(std::is_standard_layout_v<skihook_rules>);
static_assert(offsetof(skihook_rules, feature_mask) == 60);
static_assert(sizeof(skihook_rules) == 72);

// The set of temporary registers that relocation may clobber and that may be swapped, on this
// architecture. Bit index = register number.
// The x86/x64 absolute jump uses no general-purpose register (PUSH imm32;RET / JMP [RIP+0]), so there is
// no choice to offer: the bitmap must be 0.
#if defined(SKIHOOK_TARGET_ARCH_ARM64)
constexpr std::uint32_t kScratchBits = (1u << 16) | (1u << 17);  // x16(IP0) / x17(IP1)
#elif defined(SKIHOOK_TARGET_ARCH_ARM)
constexpr std::uint32_t kScratchBits = (1u << 3) | (1u << 12);  // r3 / r12(AAPCS IP)
#else
constexpr std::uint32_t kScratchBits = 0;
#endif

}  // namespace

Rules DefaultRules() {
    Rules rules{};
    rules.patch.allowed_forms = static_cast<std::uint32_t>(SKIHOOK_DEFAULT_PATCH_FORMS);
    rules.veneer.allowed_forms = static_cast<std::uint32_t>(SKIHOOK_DEFAULT_VENEER_FORMS);
    rules.relocated.allowed_forms = static_cast<std::uint32_t>(SKIHOOK_DEFAULT_RELOC_FORMS);

    rules.patch.literal_align = static_cast<std::uint8_t>(SKIHOOK_DEFAULT_LITERAL_ALIGN);
    rules.veneer.literal_align = static_cast<std::uint8_t>(SKIHOOK_DEFAULT_LITERAL_ALIGN);
    rules.relocated.literal_align = static_cast<std::uint8_t>(SKIHOOK_DEFAULT_LITERAL_ALIGN);

    rules.patch.prefer_shortest = 1;
    rules.veneer.prefer_shortest = 1;
    rules.relocated.prefer_shortest = 1;

    // Allow tier-3 long landing (allow_long_landing = 1) on normal functions
    // longer than the forward boundary-scan window; callers requiring strict
    // byte-level boundary proofs can opt into boundary_policy = 1 via skihook_rules_set().
    rules.patch.boundary_policy = 0;
    rules.veneer.boundary_policy = 1;
    rules.relocated.boundary_policy = 0;
    rules.patch.allow_padding = 1;
    rules.veneer.allow_padding = 1;
    rules.relocated.allow_padding = 1;

    // The last tier of the "short form -> near-page veneer -> long-form direct" three-tier order: when no
    // veneer can be obtained, allow the long form to land directly at the target entry.
    // Enabled by default -- the vast majority of functions are far longer than the long form (x64 14 /
    // arm64 16), so success rate comes first; the veneer / relocated groups have no "land at function
    // entry" semantics and stay disabled.
    rules.patch.allow_long_landing = 1;
    rules.veneer.allow_long_landing = 0;
    rules.relocated.allow_long_landing = 0;

    // All three groups must be filled in: 0 is equivalent to "the architecture default set", but spelling
    // the default value out makes a "group someone forgot to fill" obvious at a glance, beyond the bitmap
    // validation in rules_set.
    rules.patch.scratch_regs = kScratchBits;
    rules.veneer.scratch_regs = kScratchBits;
    rules.relocated.scratch_regs = kScratchBits;

    rules.feature_mask = static_cast<std::uint32_t>(SKIHOOK_DEFAULT_FEATURES);
    rules.veneer_max_distance = static_cast<std::uint32_t>(SKIHOOK_DEFAULT_VENEER_DISTANCE);
    // The default budget is 16MB search window / allocation granularity, not a fixed 256:
    // Windows granularity is 64KB, so 256 covers exactly 16MB; POSIX / Android granularity is 4KB, where
    // 256 covers only 1MB. Measured on a real device (Android 16): a 1MB window finds no hole around
    // libc.so, so every hook returns E_NO_NEAR_MEMORY; qemu masked the problem because its address space
    // is sparse.
    {
        const platform::MemoryBackend& backend = platform::DefaultBackend();
        const std::size_t grain = backend.grain != nullptr ? backend.grain() : 0;
        const std::size_t unit = grain != 0 ? grain : 4096;
        std::size_t attempts = (16u * 1024u * 1024u) / unit;
        if (attempts == 0) {
            attempts = 1;
        }
        if (attempts > 8192) {
            attempts = 8192;
        }
        rules.probe_attempts = static_cast<std::uint32_t>(attempts);
    }
    return rules;
}

int ValidateRules(const Rules& rules) {
    const auto forms_all = static_cast<std::uint32_t>(SKIHOOK_JUMP_FORMS_ALL);
    const skihook_site_rules* sites[3] = {&rules.patch, &rules.veneer, &rules.relocated};

    // Any unknown capability bit is rejected outright: a bit this version does not define can only mean
    // the caller was built against an older header, or simply made a mistake. In both cases silently
    // ignoring it would make the caller believe some capability is in effect, so it must fail here
    // instead of continuing the install with an invalid bit.
    const auto features_all =
        static_cast<std::uint32_t>(SKIHOOK_FEAT_VENEER | SKIHOOK_FEAT_VENEER_FRESH | SKIHOOK_FEAT_PROC_MAPS);
    if ((rules.feature_mask & ~features_all) != 0) {
        return SKIHOOK_E_INVALID_RULES;
    }

    for (const skihook_site_rules* site : sites) {
        // Only 0/1 accepted: tier 3 is an "on / off" switch, not a level.
        if (site->allow_long_landing > 1) {
            return SKIHOOK_E_INVALID_RULES;
        }
        // With FEAT_VENEER off the veneer group takes no part in form selection, so allowed_forms == 0 is
        // allowed; the other two site kinds must have at least one form (otherwise no patch can be
        // installed).
        const bool veneer_disabled = site == &rules.veneer && (rules.feature_mask & SKIHOOK_FEAT_VENEER) == 0;
        if (site->allowed_forms == 0) {
            if (!veneer_disabled) {
                return SKIHOOK_E_INVALID_RULES;  // No viable form at all
            }
            continue;
        }
        if ((site->allowed_forms & ~forms_all) != 0) {
            return SKIHOOK_E_INVALID_RULES;  // Contains bits this architecture does not define
        }
        // The footprint cap only has semantics for "function entry": a veneer and the trampoline tail jump
        // are both fixed-length single jumps, and restricting those is done with allowed_forms, not with a
        // byte count.
        if (site != &rules.patch && site->max_bytes != 0) {
            return SKIHOOK_E_INVALID_RULES;
        }
        // The scratch bitmap may only contain the options that really exist on this architecture: any
        // other bit means either a mistake or a header for another architecture -- both must be rejected,
        // never silently treated as "allowed".
        if ((site->scratch_regs & ~kScratchBits) != 0) {
            return SKIHOOK_E_INVALID_RULES;
        }
#if defined(SKIHOOK_TARGET_ARCH_ARM64) || defined(SKIHOOK_TARGET_ARCH_ARM)
        if (site->max_bytes != 0 && (site->max_bytes % 4u) != 0) {
            return SKIHOOK_E_INVALID_RULES;  // Instruction alignment
        }
        if (site->literal_align != 0 && site->literal_align != 4 && site->literal_align != 8) {
            return SKIHOOK_E_INVALID_RULES;
        }
#else
        if (site->literal_align != 0) {
            return SKIHOOK_E_INVALID_RULES;  // Must be 0 on non-ARM architectures
        }
#endif
    }

    if ((rules.feature_mask & SKIHOOK_FEAT_VENEER) == 0 && rules.veneer.allowed_forms != 0) {
        return SKIHOOK_E_INVALID_RULES;  // Contradictory configuration
    }

    // maps is the only source of near-address information: the module-range bit was removed (never
    // implemented).
    const auto info_sources = static_cast<std::uint32_t>(SKIHOOK_FEAT_PROC_MAPS);
    if (rules.probe_attempts == 0 && (rules.feature_mask & info_sources) == 0) {
        return SKIHOOK_E_INVALID_RULES;  // No memory information can be obtained
    }

    return SKIHOOK_OK;
}

RulesStore& RulesStore::Shared() {
    static RulesStore instance;
    return instance;
}

RulesStore::RulesStore() : current_(DefaultRules()) {}

Rules RulesStore::Snapshot() const {
    return current_;
}

int RulesStore::Set(const Rules& rules) {
    const int status = ValidateRules(rules);
    if (status != SKIHOOK_OK) {
        return status;
    }
    current_ = rules;
    generation_.fetch_add(1, std::memory_order_relaxed);
    return SKIHOOK_OK;
}

void RulesStore::Reset() {
    current_ = DefaultRules();
    generation_.fetch_add(1, std::memory_order_relaxed);
}

}  // namespace skihook
