// 32-bit x86 relocation IR. This layer only describes "what shape each instruction turns
// into inside the trampoline, how many bytes it occupies, and which slot must be filled
// with which address"; it holds no output bytes, so the layout can compute sizes before
// emission.
//
// The form values follow the x86 form table and the promotion rules below:
//   JMP rel32(5) / PUSH imm32;RET(6, absolute form) / Jcc rel32(6) / CALL rel32(5)
//   LOOP*, JECXZ expand into "count/zero test + jcc".
// Platform headers / inline assembly / clear_cache must not appear here: this guarantees
// that the code compiles on any host architecture.
#ifndef SKIHOOK_ARCH_X86_RELOCATOR_IR_H
#define SKIHOOK_ARCH_X86_RELOCATOR_IR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "arch/arch.h"
#include "arch/x86/decoder/decoder.h"

namespace skihook {

class CodeBuffer;

namespace x86 {

// A 32-bit absolute address that must be backfilled. In 32-bit mode a pointer is 4 bytes,
// unlike the 8-byte slot in x64, so this is a separate structure; that avoids the mismatch
// of "storing a 32-bit address in a 64-bit slot".
struct FixupSlot {
    std::uint32_t offset;  // byte offset inside the output buffer
    std::uint32_t target;  // absolute address that must be present there
};

// Output form.
enum class OutForm : std::uint8_t {
    kCopy,          // copy verbatim
    kJmpRel32,      // E9 rel32
    kJmpPushRet,    // 68 imm32 + C3
    kJccRel32,      // 0F 8x rel32
    kCallRel32,     // E8 rel32 (displacement recomputed when in range)
    kCallIndirect,  // FF 15 disp32 -> pointer slot in the pool
    kXbeginRel32,   // C7 F8 rel32 (XBEGIN, only the displacement is recomputed)
    kLoopDec,       // LOOP: dec ecx/cx + jcc
    kLoopLea,       // LOOPE / LOOPNE: lea (no flag writes) + jcxz + jcc
    kLoopTest,      // JECXZ: test ecx/cx + jcc (writes flags)
};

constexpr std::uint16_t kNoPoolSlot = 0xFFFF;

struct RelocInsn {
    DecodedInsn in;
    std::uint32_t out_offset = 0;
    std::uint32_t out_size = 0;

    OutForm form = OutForm::kCopy;
    InsnInfo info;  // decoding details (prefixes / opcode / displacement offset)
    std::uint16_t pool_slot = kNoPoolSlot;
    bool branch_to_local = false;  // target in [T,T+N), already mapped to trampoline offset
    std::uint64_t target = 0;      // final target resolved by Pass 2
    bool clobbers_flags = false;   // the expanded sequence writes flags
};

struct RelocPlan {
    std::uint64_t source_pc = 0;  // T
    std::uint64_t resume_pc = 0;  // T+N
    std::uint64_t tramp_pc = 0;   // trampoline base (Pass 2 needs it for range and slot addresses)
    std::uint32_t code_size = 0;  // instruction area + tail jump back, pool excluded
    std::uint32_t pool_size = 0;  // 4 * number of slots
    std::uint32_t total_size = 0;
    bool tail_absolute = false;  // the jump back uses the 6-byte PUSH imm32;RET
    bool clobbers_flags = false;
    std::vector<RelocInsn> insns;
    std::vector<FixupSlot> fixups;
};

// Flags liveness check: the `dec` / `test` expansions write ZF/SF/PF/AF/OF (test also
// clears CF/OF), whereas LOOP* / JECXZ themselves do not write flags. So an expansion is
// only allowed when "both successors are inside the range and both are unconditionally
// overwritten before any read of the flags"; everything else is judged "not proven"
// (fail-closed).
//
// Criteria (conservative; any failure yields false):
//   1. successor A (fall-through) is inside the range;
//   2. successor B (branch target) lands on an instruction boundary inside the range;
//   3. walking forward linearly from each successor, the first instruction with a flag
//      effect must belong to the family that "writes all flags"
//      (ADD/OR/AND/SUB/XOR/CMP/TEST/POPF); only flag-neutral instructions
//      (MOV/LEA/PUSH/POP/NOP) may appear in between.
// Reaching the end of the range without a covering write -> not proven.
bool LoopFlagsProven(const InsnInfo* infos, std::size_t count, std::size_t index);

// rel32 range check: in the flat 32-bit address space rel32 **can always be encoded**,
// because the displacement wraps at 2^32 and still points at the same absolute address.
// Only when the caller supplies an address beyond 32 bits (which never happens in a normal
// 32-bit process) does this fall back to a genuine 64-bit distance check.
bool FitsRel32(std::uint64_t next_pc, std::uint64_t target);

// Pass 2: choose forms, assign offsets, reserve the pool and the tail jump back, register
// fixups.
bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               RelocPlan* out);

// Pass 3: emit bytes according to the IR and backfill absolute addresses. The output
// length always equals plan.total_size.
bool EmitPlan(const RelocPlan& plan, CodeBuffer* out);

}  // namespace x86
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_RELOCATOR_IR_H
