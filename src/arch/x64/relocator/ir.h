// x64 relocation IR. This layer only describes "what shape each instruction takes inside the
// trampoline, how many bytes it occupies, and what address each slot must be back-patched with";
// it holds no output bytes, so layout can compute sizes first and emit afterwards.
// No platform headers / inline assembly / clear_cache: this keeps it buildable on any host
// architecture.
#ifndef SKIHOOK_ARCH_X64_RELOCATOR_IR_H
#define SKIHOOK_ARCH_X64_RELOCATOR_IR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "arch/arch.h"
#include "arch/x64/decoder/decoder.h"

namespace skihook {

class CodeBuffer;

namespace x64 {

// 64-bit absolute address that needs back-patching.
struct FixupSlot {
    std::uint32_t offset;  // byte offset within the output buffer
    std::uint64_t target;  // the absolute address that location must equal
};

// Output form.
enum class OutForm : std::uint8_t {
    kCopy,          // copy verbatim
    kRipRel32,      // recompute disp32, same length
    kRipR11,        // MOV r11,imm64 + the original instruction rewritten to use [r11]
    kJmpRel32,      // E9 rel32
    kJmpAbs,        // FF 25 00000000 + .quad
    kJccRel32,      // 0F 8x rel32
    kCallRel32,     // E8 rel32
    kCallIndirect,  // FF 15 disp32 -> pointer slot in the pool
    kXbeginRel32,   // C7 F8 rel32 (XBEGIN, displacement recompute only)
    kLoopDec,       // LOOP: dec rcx/ecx + jcc
    kLoopLea,       // LOOPE / LOOPNE: lea (does not change flags) + jcxz skip + jcc
    kLoopTest,      // JRCXZ / JECXZ: test rcx/ecx + jcc
};

constexpr std::uint16_t kNoPoolSlot = 0xFFFF;

struct RelocInsn {
    DecodedInsn in;
    std::uint32_t out_offset = 0;
    std::uint32_t out_size = 0;
    bool needs_fixup = false;
    FixupSlot fixup{0, 0};

    OutForm form = OutForm::kCopy;
    InsnInfo info;  // decode details (prefixes / opcode / displacement offset)
    std::uint16_t pool_slot = kNoPoolSlot;
    std::uint8_t tail_jcc_len = 0;  // byte count of the jcc inside a LOOP expansion (2 / 6)
    bool branch_to_local = false;   // target lies in [T,T+N) and is mapped to a trampoline offset
    std::uint64_t target = 0;       // final target resolved in Pass 2
    bool clobbers_flags = false;    // the expansion sequence writes flags
};

struct RelocPlan {
    std::uint64_t source_pc = 0;   // T
    std::uint64_t resume_pc = 0;   // T+N
    std::uint64_t tramp_pc = 0;    // trampoline base address (Pass 2 needs it to compute range)
    std::uint32_t code_size = 0;   // instruction area + tail jump back, excluding the pool
    std::uint32_t pool_size = 0;   // 8 * slot count
    std::uint32_t total_size = 0;  // code_size + pool_size
    bool tail_absolute = false;    // the jump back uses the 14-byte FF 25 form
    bool clobbers_r11 = false;     // r11 was used for an upgrade
    bool clobbers_flags = false;
    std::vector<RelocInsn> insns;
    std::vector<FixupSlot> fixups;
};

// Which prefixes to keep when a near branch is re-emitted.
// base_size is the byte count of that form after removing prefixes; returns the number of
// prefixes written to out.
// Rule: 67 / 3E are always kept; F0 / F2 / F3 are dropped; 66 and the other segment prefixes
// are only added back when "dropping them would make out_size < in.length".
std::size_t CollectKeptPrefixes(const InsnInfo& info, std::uint32_t base_size, std::uint8_t* out);

// Pass 2: decide the form, compute offsets, lay out the pool and the tail jump back, and
// register fixups.
bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               RelocPlan* out);

// Pass 3: emit bytes from the IR and back-patch absolute addresses. The output length always
// equals plan.total_size.
bool EmitPlan(const RelocPlan& plan, CodeBuffer* out);

}  // namespace x64
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X64_RELOCATOR_IR_H
