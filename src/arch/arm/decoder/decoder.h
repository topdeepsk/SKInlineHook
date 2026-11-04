// ARM32 (A32 + T32) decoding: decides "whether relocation is needed, which fields
// relocation needs, and which family the output belongs to".
//
// Structural differences from arm64 (all of them ARM32 constraints, not implementation
// choices):
//   * two execution states in one architecture: A32 is fixed 4 bytes and reads PC as
//     insn+8; T32 mixes 16/32-bit encodings and reads PC as Align(insn+4,4). The state
//     cannot be guessed from the instruction, it must be supplied by the caller
//     (see arm::Mode);
//   * a T32 IT block means "one instruction" is no longer the smallest relocation unit:
//     the IT and the 1~4 instructions after it must be handled as a whole, so InsnInfo
//     carries it_count / it_cond and the site layer uses them to extend the footprint;
//   * the literal family (LDR/STR/VLDR/VSTR/PLD/LDC and friends) has a dozen different
//     bit layouts across A32/T32, but "recompute the offset" has only one recipe:
//     **change the U bit and the immediate field, keep every other bit untouched**.
//     So this only classifies LitForm (the shape and scaling of the offset field) and
//     never rebuilds the encoding instruction by instruction.
//
// No platform headers / inline assembly / clear_cache: it compiles on any host
// architecture and does not depend on the target platform.
#ifndef SKIHOOK_ARCH_ARM_DECODER_DECODER_H
#define SKIHOOK_ARCH_ARM_DECODER_DECODER_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"

namespace skihook {
namespace arm {

// Execution state. A32 = ARM state, T32 = Thumb state.
enum class Mode : std::uint8_t {
    kA32 = 0,
    kT32 = 1,
};

// Handling family of an instruction during relocation (decides out_size and the output
// form, see relocator/ir.h).
enum class Family : std::uint8_t {
    kNormal = 0,   // copy as-is (includes "PC-writing control transfers", whose kind is kBranch)
    kBranch,       // unconditional relative branch: A32 B / T32 B, B.W
    kBranchLink,   // with link: A32 BL / BLX imm, T32 BL / BLX imm
    kBranchCond,   // conditional relative branch: A32 B<cond>, T32 B<c>/CBZ/CBNZ/B<c>.W
    kLoadLiteral,  // literal memory access (includes store / VFP / prefetch / coprocessor)
    kAdr,          // reads PC as data: A32 MOV/ADD/SUB family, T32 ADR / MOV / ADD / CMP
    kTbb,          // T32 TBB / TBH (jump table)
    kItBlock,      // T32 IT instruction (the following in-block instructions are decoded separately)
};

// Shape of the literal offset field.
enum class LitForm : std::uint8_t {
    kNone = 0,
    kA32Imm12,     // LDR/STR/LDRB/.../PLD: [Rn, #+/-imm12]
    kA32Imm4x2,    // LDRH/LDRSB/LDRSH/LDRD/STRD: imm4H:imm4L (*1)
    kA32Imm8x4,    // VLDR/VSTR/LDC/STC: imm8 * 4
    kT32Imm12,     // T2 family such as LDR.W: hw2[11:0] (*1), U in hw1[7]
    kT32Imm8x4,    // VLDR/VSTR/LDRD/STRD (T32): hw2[7:0] * 4, U in hw1[7]
    kT32Imm8x4T1,  // LDR (literal) T1: hw1[7:0] * 4, no U bit (positive direction only)
};

// Reject reasons (diagnostics only; on the control-flow side it is always false + kind =
// kUnsupported).
// The values are part of the diagnostic output; changing the order would break existing
// logs and external assertions, so only append unless there really is a new reason.
enum class RejectReason : std::uint8_t {
    kNone = 0,
    kTruncated = 1,      // not enough readable bytes
    kNvMisc = 2,         // encoding in NV space other than BLX/PLD/barrier (SETEND/CPS/RFE/SRS ...)
    kCoprocessor = 3,    // coprocessor encoding cannot be confirmed (MCRR/MRRC/undefined combo)
    kItBlock = 4,        // invalid IT block (nested / too long / indirect branch inside it)
    kPcWrite = 5,        // writes PC out as data (STM {...,PC} and similar)
    kUnpredictable = 6,  // unpredictable encoding (PC base with writeback, BX PC, PC as index register ...)
    kUnknownGroup = 7,   // PC-related encoding that belongs to no known group
};

// Decode result: DecodedInsn plus the encoding fields relocation needs.
struct InsnInfo {
    DecodedInsn insn{};
    RejectReason reject = RejectReason::kNone;
    Mode mode = Mode::kA32;
    Family family = Family::kNormal;
    LitForm lit_form = LitForm::kNone;

    std::uint32_t hw1 = 0;  // A32: the whole instruction; T32: the first halfword (low 16 bits)
    std::uint32_t hw2 = 0;  // second halfword of a 32-bit T32 instruction

    std::uint8_t cond = 0xE;  // A32 cond / condition of the first instruction in a T32 IT block
    std::uint8_t rd = 0;
    std::uint8_t rn = 0;
    std::uint8_t rm = 0;
    std::uint8_t rt = 0;                     // data register of the literal family (1111 for prefetch)
    std::uint8_t it_count = 0;               // instruction count in the IT block (1~4, kItBlock only)
    std::uint8_t it_cond[4] = {0, 0, 0, 0};  // condition of each in-block instruction (kItBlock only)

    bool link = false;          // with link (BL / BLX)
    bool is_store = false;      // literal write
    bool prefetch = false;      // PLD/PLI/PLDW/PRFM: only the address is of any use
    bool writes_pc = false;     // destination register is PC (literal load / ADR etc.)
    bool cond_always = false;   // A32 cond = 1110 (AL): there is no condition to invert
    bool thumb_target = false;  // branch target lies in Thumb state (T32 B/BL; false for BLX imm)
};

// Max bytes of one instruction (A32 4 / T32 4).
constexpr std::uint32_t kMaxInsnSize = 4;

// On success insn.length in {2, 4}; on failure kind = kUnsupported and length = 0.
bool Decode(Mode mode, std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out);
bool Decode(Mode mode, std::uint64_t pc, const std::uint8_t* code, InsnInfo* out);

// T32: given the first halfword, returns the byte size of this instruction (2 or 4).
std::uint32_t T32InsnSize(std::uint16_t hw1);

// Whether this instruction opens an indivisible execution block (only a T32 IT returns
// > 0).
// Returns the whole block size in bytes (including the IT itself); other instructions
// return 0. When available is too small it is truncated to the decoded length.
std::uint32_t GroupSpan(Mode mode, const std::uint8_t* code, std::size_t available, const InsnInfo& info);

// The site layer and any external caller can only work through the "no mode parameter"
// interfaces (the ArchOps / SiteOps signatures are frozen), so the execution state the
// current site belongs to is registered explicitly here: normalize_target sets it,
// decode / emit_patch read it.
// Only used on the install path (single thread, same call stack), never passed across
// threads.
void SetArmSiteMode(Mode mode);
Mode GetArmSiteMode();

}  // namespace arm
}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM_DECODER_DECODER_H
