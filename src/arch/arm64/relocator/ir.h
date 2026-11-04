// A64 relocation IR. This layer only describes "what shape each instruction takes inside the trampoline,
// how many bytes it occupies, and which slot is backfilled with which address"; it holds no output bytes,
// so the layout can compute sizes first and emit later.
//
// Differences from x64 (all forced by A64's own constraints, not implementation choices):
//   * instructions are fixed-length 4 bytes, so "instruction boundaries" hold naturally;
//   * an absolute jump can only borrow scratch (x17/x16) or synthesize the address with MOVZ/MOVK; these
//     two paths have different out_size;
//   * an inline literal (`.quad`) must immediately follow BR and must satisfy literal_align, hence the
//     16 / 20 byte variants.
//
// Platform headers / inline assembly / clear_cache must not appear: this guarantees it compiles on any
// host architecture.
#ifndef SKIHOOK_ARCH_ARM64_RELOCATOR_IR_H
#define SKIHOOK_ARCH_ARM64_RELOCATOR_IR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "arch/arch.h"
#include "arch/arm64/decoder/decoder.h"

namespace skihook {

class CodeBuffer;

namespace arm64 {

// A 64-bit absolute address that needs backfilling.
struct FixupSlot {
    std::uint32_t offset;  // byte offset within the output buffer
    std::uint64_t target;  // absolute address this location must equal
};

// The default scratch is x17 (IP1); on conflict switch to x16 (IP0); if both conflict there is no scratch.
constexpr std::uint8_t kScratchX17 = 17;
constexpr std::uint8_t kScratchX16 = 16;

// Landing pad at the trampoline entry: `bti c`. Emitted by the trampoline,
// **not counted in any instruction's out_size**, and not part of the patch footprint N.
constexpr std::uint32_t kLandingPadBytes = 4;
constexpr std::uint32_t kLandingPadWord = 0xD503245F;  // bti c (produced by the assembler, see vector bti_c)

// Encoding bases for B / BL / B.cond.
constexpr std::uint32_t kBranchBase = 0x14000000;
constexpr std::uint32_t kBranchLinkBase = 0x94000000;
constexpr std::uint32_t kBranchCondBase = 0x54000000;

// Encoding bases for BR / BLR.
constexpr std::uint32_t kBrBase = 0xD61F0000;
constexpr std::uint32_t kBlrBase = 0xD63F0000;
// LDR Xt, label: imm19 is scaled by 4.
constexpr std::uint32_t kLdrLiteralXBase = 0x58000000;
constexpr std::uint32_t kNop = 0xD503201F;
constexpr std::uint32_t kMovzXBase = 0xD2800000;
constexpr std::uint32_t kMovkXBase = 0xF2800000;

// Output forms. The byte layout is written in EmitPlan; the lengths are pinned by the constants below.
enum class OutForm : std::uint8_t {
    kCopy,            // copy verbatim (4 bytes)
    kBranchRel,       // B / BL with recomputed imm26 (4 bytes)
    kBranchAbs,       // LDR xS,#8; BR|BLR xS; [NOP]; .quad (16 / 20 bytes)
    kCondRel,         // inverted condition + B (8 bytes)
    kCondAbs,         // inverted condition skipping the absolute jump + LDR form (20 / 24 bytes)
    kAdrMovWide,      // MOVZ/MOVK synthesize Rd (4 ~ 16 bytes; always 16 when fixed_mov_wide)
    kLoadLiteralAbs,  // MOVZ/MOVK synthesize the address + LDR Rt,[xS] (8 ~ 20 bytes)
};

struct RelocInsn {
    DecodedInsn in;
    InsnInfo info;

    std::uint32_t out_offset = 0;
    std::uint32_t out_size = 0;
    OutForm form = OutForm::kCopy;

    std::uint8_t scratch = 0;      // 0 = no scratch used; 16 / 17 = x16 / x17
    std::uint8_t mov_count = 0;    // number of MOVZ/MOVK instructions (1 ~ 4)
    bool literal_pad = false;      // whether the inline absolute jump is the 20-byte variant (one extra NOP)
    bool branch_to_local = false;  // target falls in [T,T+N) and is already mapped to an in-trampoline offset
    std::uint64_t target = 0;      // final target resolved by Pass 2

    bool needs_fixup = false;
    FixupSlot fixup{0, 0};
};

// Rule switches. Defaults correspond to 06-rules' defaults: no forced wide MOV, literal 4-byte aligned.
struct PlanOptions {
    bool fixed_mov_wide = false;
    std::uint32_t literal_align = 4;  // 0 / 4 / 8 (rules.patch.literal_align; 0 means the default 4)
    // Bitmap of scratch registers allowed to be clobbered (rules.*.scratch_regs): 0 = architecture default
    // set (x17 -> x16). Registers outside the bitmap must never be used; if neither is allowed, the
    // absolute jump cannot be encoded and it fails truthfully.
    std::uint32_t scratch_mask = 0;
    // When tramp_pc is unknown (ArchOps::emit_relocated has no trampoline address), only position-
    // independent forms can be produced: all relative branches are promoted to absolute jumps, and
    // intra-region branches are rejected outright.
    bool tramp_known = true;
};

struct RelocPlan {
    std::uint64_t source_pc = 0;   // T
    std::uint64_t resume_pc = 0;   // T+N
    std::uint64_t tramp_pc = 0;    // base of the trampoline instruction area (after the landing pad)
    std::uint32_t code_size = 0;   // instruction area + tail jump-back (inline literals already counted)
    std::uint32_t total_size = 0;  // A64 has no separate address pool, so this equals code_size
    std::uint32_t tail_size = 0;   // size of the tail jump-back in bytes (16 / 20)
    std::uint8_t tail_scratch = 0;
    bool tail_pad = false;
    std::vector<RelocInsn> insns;
    std::vector<FixupSlot> fixups;
};

// The `ADRP; BR` form is valid only for **page-aligned** targets: ADRP takes a 4 KiB page base.
// If the target's low 12 bits are non-zero, jumping there lands at the page start of the target's page --
// a wrong jump, which must be judged unusable.
inline bool AdrpBrFormUsable(std::uint64_t from, std::uint64_t to) {
    if ((to & 0xFFFull) != 0) {
        return false;
    }
    const std::int64_t page_delta = static_cast<std::int64_t>(to >> 12) - static_cast<std::int64_t>(from >> 12);
    return page_delta >= -0x100000 && page_delta <= 0xFFFFF;  // imm21 page distance = +/-4GB
}

// Byte count of the inline absolute jump `LDR xS,#8|12; BR|BLR xS; [NOP]; .quad`:
// the literal lands at site+8 by default; when literal_align = 8 and site+8 is unaligned, one NOP is
// inserted, the literal moves to site+12, and the total becomes 20. The trampoline, the site long form, and
// the veneer all share this one decision, otherwise the same literal would be computed with different
// lengths at different call sites.
inline std::uint32_t AbsJumpSize(std::uint64_t site, std::uint32_t literal_align) {
    const std::uint64_t align = literal_align == 8 ? 8u : 4u;
    return ((site + 8) % align == 0) ? 16u : 20u;
}

// Absolute jump: `LDR xS,#8|12; BR xS; [NOP]; .quad target`, not limited by distance.
// from is only used for the literal alignment decision (see AbsJumpSize), so it must be the real address
// where this sequence will land.
// scratch_mask is the bitmap of registers allowed to be clobbered (0 = architecture default x17, switch to
// x16 on conflict); when no register is available in the bitmap it returns false and emits no bytes.
// The site long form, the in-trampoline absolute jump, and the veneer all go through this one encoding.
bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, std::uint32_t scratch_mask,
                      CodeBuffer* out);

// Pass 2: fix forms, offsets, the tail jump-back, and register fixups. On failure it emits no bytes.
bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               const PlanOptions& options, RelocPlan* out);

// Pass 3: emit bytes per IR and backfill absolute addresses. Output length equals plan.total_size.
bool EmitPlan(const RelocPlan& plan, CodeBuffer* out);

}  // namespace arm64
}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM64_RELOCATOR_IR_H
