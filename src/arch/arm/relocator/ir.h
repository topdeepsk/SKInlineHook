// ARM32 relocation IR: it only describes "what shape each instruction takes in the
// trampoline, how many bytes it occupies, and which slot must be back-filled with what
// address", it never holds the output bytes, so the layout can compute sizes before
// emitting.
//
// Differences from A64 (constraints of ARM32 itself):
//   * instruction length is a mix of 2/4 (T32), so both the footprint N and out_size must
//     advance in halfwords;
//   * the A32 absolute jump is `LDR PC,[PC,#-4] + .word` and uses no register, the T32 one
//     is `LDR.W PC,[PC,#0] + .word` and requires 4-byte alignment (a NOP is prepended
//     when it is not aligned);
//   * a T32 IT block must be expanded as a whole, so the output of one instruction may
//     carry an "inverted condition skip" prefix.
//
// No platform headers / inline assembly / clear_cache allowed: this keeps it compilable
// on any host architecture.
#ifndef SKIHOOK_ARCH_ARM_RELOCATOR_IR_H
#define SKIHOOK_ARCH_ARM_RELOCATOR_IR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "arch/arch.h"
#include "arch/arm/decoder/decoder.h"

namespace skihook {

class CodeBuffer;

namespace arm {

// Slots that need a 32-bit absolute address back-filled (all of them are `.word`).
struct FixupSlot {
    std::uint32_t offset;
    std::uint64_t target;
};

// scratch register: r12 (AAPCS IP) by default, r3 when that is taken.
constexpr std::uint8_t kScratchR12 = 12;
constexpr std::uint8_t kScratchR3 = 3;

// Output form. The byte layout lives in EmitPlan, the length is pinned down by the
// SizeOf family.
enum class OutForm : std::uint8_t {
    kCopy,           // copy as-is
    kBranchRel,      // relative branch re-encoded (A32 B/BL/BLX; T32 B/B.W/B<c>/BL/BLX/CBZ)
    kBranchAbs,      // unconditional absolute jump: A32 8 / T32 8 or 10
    kBranchCondAbs,  // inverted branch + absolute jump: T32 10 / 12 (A32 rides on the LDR)
    kCallAbs,        // absolute call with link: A32 12 (MOVW/MOVT + BLX r12) / T32 10
    kAdrAbs,         // constant address materialization: A32 8 (LDR + .word) / T32 8 (MOVW/MOVT) / CMP 10
    kLiteralRel,     // literal re-encoded (only U and the immediate change, 2/4 bytes)
    kLiteralAbs,     // T32: MOVW/MOVT scratch + the original instruction re-based (12)
    kTbbAbs,         // T32: MOVW/MOVT scratch + TBB/TBH (12)
};

struct RelocInsn {
    DecodedInsn in;
    InsnInfo info;

    std::uint32_t out_offset = 0;
    std::uint32_t out_size = 0;
    std::uint32_t body_size = 0;  // byte count of the base form (no inverted branch)
    OutForm form = OutForm::kCopy;

    std::uint8_t scratch = 0;      // 0 = unused; 12 / 3
    bool branch_to_local = false;  // target in [T,T+N), already mapped to a trampoline offset
    bool target_thumb = false;     // the T32 absolute jump must set bit0 (the state bit of LoadWritePC)
    bool it_prefix = false;        // needs a 16-bit "inverted condition skips the body" branch
    bool it_last = false;          // last of the IT block: falls past the block on false
    std::uint8_t it_cond = 0;      // condition of this instruction inside the IT block
    std::uint64_t target = 0;      // final target resolved in Pass 2

    bool needs_fixup = false;
    FixupSlot fixup{0, 0};
};

// Rule switches. When tramp_pc is unknown (ArchOps::emit_relocated has no trampoline
// address) only position-independent forms can be produced: every relative branch is
// promoted to an absolute jump and intra-region branches are rejected outright.
struct PlanOptions {
    bool tramp_known = true;
    // Bitmap of scratch registers that may be clobbered (rules.*.scratch_regs): 0 = the
    // architecture default set (r12 -> r3).
    // Registers outside the bitmap must never be used; when neither is allowed this
    // honestly fails.
    std::uint32_t scratch_mask = 0;
};

struct RelocPlan {
    std::uint64_t source_pc = 0;  // T
    std::uint64_t resume_pc = 0;  // T+N
    std::uint64_t tramp_pc = 0;   // base address of the trampoline instruction area
    std::uint32_t code_size = 0;  // instruction area + tail jump back
    std::uint32_t total_size = 0;
    std::uint32_t tail_size = 0;
    std::uint8_t tail_scratch = 0;
    std::vector<RelocInsn> insns;
    std::vector<FixupSlot> fixups;
};

// Byte count of a T32 absolute jump (`LDR.W PC,[PC,#0]; .word`) at a site: 8 when 4-byte
// aligned, otherwise 10 because a NOP is prepended.
inline std::uint32_t T32AbsJumpSize(std::uint64_t site) {
    return (site % 4u == 0) ? 8u : 10u;
}

// Upper bound of the output bytes of one instruction (the source of MAX_OUT_PER_INSN).
// An IT block member = 2 + 12.
constexpr std::uint32_t kMaxOutPerInsn = 16;
// Upper bound of the tail jump back: 10 bytes when T32 is unaligned.
constexpr std::uint32_t kTailJumpMax = 10;

// Pass 2: fix the forms, the offsets and the tail jump back, register fixups. On failure
// no byte at all is produced.
bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               const PlanOptions& options, RelocPlan* out);

// Pass 3: emit bytes according to the IR and back-fill the absolute addresses. The output
// length is always equal to plan.total_size.
bool EmitPlan(const RelocPlan& plan, CodeBuffer* out);

// Absolute jump shared by the site long form and the veneer:
// A32 = `LDR PC,[PC,#-4] + .word` (8 bytes),
// T32 = `LDR.W PC,[PC,#0] + .word` (8, or 10 when not 4-byte aligned). from must be the
// landing address of this sequence.
bool EmitAbsoluteJump(Mode mode, std::uint64_t from, std::uint64_t to, CodeBuffer* out);

}  // namespace arm
}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM_RELOCATOR_IR_H
