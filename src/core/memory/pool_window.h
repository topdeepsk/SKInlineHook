// Derivation of the trampoline pool search window: how wide it is, and what probe_attempts means
// this time.
// It is factored out because this is the only fork between the "has maps / no maps" modes: getting
// it wrong once either makes every hook slower (the blind-probe window growing with the branch
// range) or leaves free pages inside the branch range unreachable for nothing.
#ifndef SKIHOOK_CORE_MEMORY_POOL_WINDOW_H
#define SKIHOOK_CORE_MEMORY_POOL_WINDOW_H

#include <cstddef>
#include <limits>

namespace skihook {

// Window upper bound **when there are no maps**. Every grain covered by a blind probe costs one
// reserve_at, so letting the window grow with the branch range (arm64 128MB = 32768 system calls)
// would turn "not found" into "stuck".
// With maps the window is 2 x ArchOps::branch_range and this constant is not used.
constexpr std::size_t kBlindPoolSpan = 16u * 1024u * 1024u;
// Lower bound for the blind-probe count (used when rules.probe_attempts == 0): Windows granularity
// is 64KB, so 256 probes cover exactly the 16MB window above. It is only a lower bound -- POSIX /
// Android granularity is 4KB, where 256 probes cover just 1MB, which is why the DefaultRules default
// is 16MB / grain.
constexpr std::size_t kMinProbeAttempts = 256;

struct PoolWindow {
    std::size_t span = 0;            // Window width (the window is [anchor - span/2, anchor + span -
                                     // span/2))
    std::size_t probe_attempts = 0;  // Blind probe: max reserve_at calls; maps: max holes tried
    bool uses_maps = false;
};

// unit            = max(page_size, grain): candidate addresses must be aligned to the allocation
//                   granularity
// attempts        = rules.probe_attempts (0 means use the lower bound kMinProbeAttempts)
// branch_range    = ArchOps::branch_range (0 means this architecture has no notion of "near")
// maps_available  = the caller **actually** obtained a non-empty mapping table (not merely that
//                   FEAT_PROC_MAPS is set)
inline PoolWindow DerivePoolWindow(std::size_t unit, std::size_t attempts, std::size_t branch_range,
                                   bool maps_available) {
    PoolWindow window;
    window.uses_maps = maps_available;
    window.probe_attempts = attempts != 0 ? attempts : kMinProbeAttempts;

    if (maps_available) {
        // With maps: `branch_range` is a **radius** (arm64 +-128MB, x64 rel32 +-2GB), whereas `span`
        // is the **window width**, and NearAllocator's actual search radius is span/2. The width must
        // therefore be 2 x the radius, otherwise only half the branch range is delivered (arm64 would
        // search +-64MB, x64 only +-1GB) and free pages inside the branch range but outside the half
        // range stay unreachable.
        // probe_attempts now means "how many holes may be tried at most" and **takes no part** in the
        // window derivation -- it cannot narrow the window.
        constexpr std::size_t kMaxSpan = std::numeric_limits<std::size_t>::max();
        if (branch_range == 0) {
            window.span = kBlindPoolSpan;  // The architecture has no notion of "near": fall back to
                                           // the 16MB limit of the no-maps case
        } else if (branch_range > kMaxSpan / 2) {
            // 32-bit (x86): 2 x 0x80000000 does not fit in size_t. Clamped to kMaxSpan, so on 32-bit
            // the full +-2GB cannot be covered (that needs a 4GB integer span, i.e. the whole address
            // space) and the effective radius is only span/2 ~= 2GB - 1, further clipped at both ends
            // of the address space. Check first, multiply second; no relying on arithmetic luck.
            window.span = kMaxSpan;
        } else {
            window.span = 2 * branch_range;
        }
        // The window must hold at least two blocks: NearAllocator requires rounded(size) <= span,
        // otherwise not even one block fits.
        const std::size_t min_span = unit > kMaxSpan / 2 ? kMaxSpan : 2 * unit;
        if (window.span < min_span) {
            window.span = min_span;
        }
        return window;
    }

    if (unit == 0) {
        window.span = 0;  // No granularity available: report 0 honestly and let NearAllocator raise
                          // kInvalid
        return window;
    }
    // No maps: the budget stays as is and the window adapts to it (divide first, multiply later, so
    // attempts x unit cannot overflow).
    const std::size_t max_by_budget =
        window.probe_attempts > kBlindPoolSpan / unit ? kBlindPoolSpan : window.probe_attempts * unit;
    window.span = max_by_budget < kBlindPoolSpan ? max_by_budget : kBlindPoolSpan;
    return window;
}

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_POOL_WINDOW_H
