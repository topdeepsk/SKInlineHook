// AArch64 (A64) decoding: fixed-length 4 bytes; it only decides "whether relocation is needed and which
// fields relocation needs".
//
// Coverage: B / BL, B.cond (including cond = 1110 / 1111), CBZ / CBNZ, TBZ / TBNZ,
// ADR, ADRP, and every opc x V combination of LDR literal (including LDRSW / PRFM / S/D/Q).
// Explicitly rejected: LDRAA / LDRAB, BC.cond, LDR literal with opc = 11 & V = 1,
// and the unallocated and SVE top-level groups.
//
// No platform headers / inline assembly / clear_cache: compiles on any host architecture, independent of
// the target platform.
#ifndef SKIHOOK_ARCH_ARM64_DECODER_DECODER_H
#define SKIHOOK_ARCH_ARM64_DECODER_DECODER_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/arm64/decoder/decode_table.h"

namespace skihook {
namespace arm64 {

// A64 instruction length is always 4.
constexpr std::uint32_t kInsnSize = 4;

// Reject reasons are used for diagnostics only; on the control-flow path it is always "return false +
// kind = kUnsupported".
// The values are part of the diagnostic output; reordering them would break existing logs and external
// assertions, so only append unless there is a genuinely new reason.
enum class RejectReason : std::uint8_t {
    kNone = 0,
    kTruncated = 1,       // fewer than 4 readable bytes
    kUnallocated = 2,     // unallocated encoding (LDR literal with opc = 11 & V = 1)
    kLdraa = 3,           // LDRAA / LDRAB (v8.3 PAuth literal)
    kBcCond = 4,          // BC.cond (v8.8 FEAT_HBC)
    kTargetOverflow = 5,  // absolute target of ADR / ADRP goes past 64 bits
    kUnknownGroup = 6,    // unallocated top-level group / SVE
};

// Decode result: DecodedInsn plus the encoding fields needed for relocation.
// All fields are "already-decoded raw encoding values"; Pass 2 only reads them.
struct InsnInfo {
    DecodedInsn insn{};
    RejectReason reject = RejectReason::kNone;
    std::uint32_t raw_word = 0;  // the 32-bit encoding already assembled in little-endian (relocation
                                 // rewrites the bit fields in place)

    // rd / rt both come from bits[4:0]: A64 merged A32's Rd / Rt into the same position; they are named
    // by semantics here, so that reading the code does not mistake ADR's destination register for LDR
    // literal's data register.
    std::uint8_t rd = 0;    // Rd (ADR / ADRP)
    std::uint8_t rt = 0;    // Rt (LDR literal's data register; prfop for PRFM; tested reg for CBZ / TBZ)
    std::uint8_t cond = 0;  // B.cond condition code
    std::uint8_t opc = 0;   // LDR literal opc[31:30]
    std::uint8_t bit = 0;   // TBZ / TBNZ test bit
    bool v = false;         // LDR literal V[26] (1 = SIMD/FP register)
    bool link = false;      // BL
    bool op = false;        // CBNZ / TBNZ (1 = test non-zero / test bit not 0)
    bool is_adrp = false;
    bool cond_always = false;  // cond = 1110 / 1111: no invertible condition
};

// available is the number of bytes the caller guarantees to be readable; on success insn.length == 4,
// on failure kind = kUnsupported and insn.length = 0.
bool Decode(std::uint64_t pc, const std::uint8_t* code, InsnInfo* out);
bool Decode(std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out);

}  // namespace arm64
}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM64_DECODER_DECODER_H
