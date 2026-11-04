// The "routing" of one install: patch footprint N -> patch bytes -> trampoline block -> trampoline
// bytes.
// It only computes and allocates, and never writes the target page; the write and the rollback are
// done by Interceptor in one transaction.
//
// The flow itself is architecture independent; everything that varies with the instruction set is
// collected in routing::SiteOps (src/core/routing/site_ops.h): x64 and arm64 share this one
// implementation instead of each having its own.
// A far target (where the site's short jump cannot reach replace) is resolved in a three-tier order:
// direct short jump -> near-page veneer + short jump -> long-form direct jump (only allowed for the
// patch group, and only for kHook).
#ifndef SKIHOOK_CORE_ROUTING_INLINE_HOOK_ROUTING_H
#define SKIHOOK_CORE_ROUTING_INLINE_HOOK_ROUTING_H

#include <cstdint>

#include <skihook/rules.h>

#include "core/memory/mem_block.h"

namespace skihook {

class CodePool;

namespace routing {

class VeneerCache;

// Upper bound for the patch bytes: a 14-byte form plus the alignment margin of at most one 15-byte
// instruction.
constexpr std::uint32_t kMaxPatchBytes = 32;

// Planning mode: hook requires "the footprint is within the safe length or there is a function
// boundary proof"; the target of an instrument may be an arbitrary instruction boundary, where the
// boundary proof necessarily fails, so instead the **caller guarantees that the covered range has no
// external entry point** (the library cannot verify that). The two modes differ in exactly two
// places: the boundary proof is skipped, and the 8-byte atomic-write widening is skipped (that would
// stretch N from the minimal footprint to 8 and cover more instructions).
enum class PlanMode : std::uint8_t {
    kHook,
    kInstrument,
};

struct SitePlan {
    std::uint32_t patch_size = 0;  // N: bytes written into the target head (>= min_patch_bytes and
                                   // on an instruction boundary)
    std::uint8_t patch[kMaxPatchBytes] = {};
    bool atomic = false;                // true: N == kAtomicWriteBytes, so it must be written with a
                                        // single aligned store
    MemBlock trampoline{};              // Trampoline block taken from CodePool; invalid on failure
    std::uint32_t trampoline_size = 0;  // Actual trampoline byte count (including the landing pad)
    // Trampoline entry (the function pointer handed to the caller). On ARM32 a Thumb trampoline must
    // carry bit0 so a BLX switches into Thumb state, so it does not always equal trampoline.addr (see
    // SiteOps::code_address).
    std::uint64_t trampoline_entry = 0;
    bool used_veneer = false;  // true: the site jumps to a veneer which then jumps to replace (for
                               // diagnostics)
};

// Returns SKIHOOK_OK on success and SKIHOOK_E_* on failure (no allocated block is left behind and the
// target page is not written on failure).
// veneers may be nullptr (meaning near-page relay is not allowed this time): a far target then
// honestly returns E_NO_NEAR_MEMORY.
int Plan(void* target, void* replace, const skihook_rules& rules, CodePool& pool, VeneerCache* veneers, SitePlan* out,
         PlanMode mode = PlanMode::kHook);

}  // namespace routing
}  // namespace skihook

#endif  // SKIHOOK_CORE_ROUTING_INLINE_HOOK_ROUTING_H
