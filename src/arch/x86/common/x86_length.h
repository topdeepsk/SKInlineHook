// The x86 family's **length decoding engine**: one complete pass of "prefixes ->
// opcode -> ModRM/SIB -> displacement -> immediate -> length and bounds validation",
// with both modes sharing this single implementation.
//
// The mode differences are concentrated in four places; everything else is
// byte-for-byte identical:
//   1. prefix loop: 64-bit recognises REX (0x40-0x4F); 32-bit treats 0x40-0x4F as
//      INC/DEC opcodes;
//   2. addressing width: in 64-bit mode mod=00/rm=101 is RIP-relative; the same
//      encoding in 32-bit mode is an **absolute disp32**, and adding 67 in 32-bit
//      falls back to 16-bit addressing (no SIB, mod=00/rm=110 consumes disp16);
//   3. immediate width: 64-bit looks at REX.W; 32-bit does not;
//   4. near branch displacement: `66 E9/E8/0F 8x` in 32-bit mode is **rel16**.
//
// Platform headers / inline assembly must not appear here: this guarantees that the
// code compiles on any host architecture.
#ifndef SKIHOOK_ARCH_X86_COMMON_X86_LENGTH_H
#define SKIHOOK_ARCH_X86_COMMON_X86_LENGTH_H

#include <cstddef>
#include <cstdint>

#include "arch/x86/common/decode_table.h"

namespace skihook {
namespace x86core {

// Hard upper limit on x86 instruction length.
constexpr std::uint32_t kMaxInsnLen = 15;

enum class Mode : std::uint8_t { k32 = 0, k64 = 1 };

// Rejection reason: used for diagnostics only.
enum class Reject : std::uint8_t {
    kNone = 0,
    kTruncated,        // buffer too small / the length would run past 15 bytes
    kTooLong,          // prefixes + operands exceed 15 bytes
    kInvalidEncoding,  // illegal or unassigned encoding in this mode
    kVex,              // C4 / C5
    kEvex,             // 62
    kXop,              // 8F followed by a ModRM with reg != /0 (AMD XOP)
    k3DNow,            // 0F 0F
    kFarBranch,        // 9A / EA / FF /3 / FF /5
    kRel16,            // 66 + near branch in 32-bit mode: rel16 is not relocated here
};

// Decoding result: everything is either "an index into the raw bytes" or "a field that
// has already been decoded"; Pass 2 only reads, never writes.
struct Fields {
    Reject reject = Reject::kNone;
    std::uint32_t length = 0;  // 0 on failure

    // Prefix area: raw[0, prefix_len) are prefixes, the opcode starts at opcode_off.
    std::uint8_t prefix_len = 0;
    std::uint8_t legacy_len = 0;  // number of legacy prefixes after removing REX
    bool p66 = false;
    bool p67 = false;
    bool p3e = false;
    bool p_f0 = false;
    bool p_f2 = false;
    bool p_f3 = false;
    bool has_rex = false;
    std::uint8_t rex = 0;
    std::uint8_t rex_off = 0xFF;  // 0xFF when there is no REX

    // Opcode area.
    OpMap map = OpMap::kOneByte;
    std::uint8_t opcode = 0;
    std::uint8_t opcode_len = 0;
    std::uint8_t opcode_off = 0;

    // ModRM / SIB / displacement / immediate.
    bool has_modrm = false;
    std::uint8_t modrm = 0;
    std::uint8_t mod = 0;
    std::uint8_t reg = 0;
    std::uint8_t rm = 0;
    bool has_sib = false;
    std::uint8_t sib = 0;
    std::uint8_t disp_len = 0;
    std::uint8_t disp_off = 0;
    std::uint32_t disp = 0;  // raw little-endian bit pattern (truncated to disp_len)
    std::uint8_t imm_len = 0;
    std::uint8_t imm_off = 0;
    std::uint8_t rel_len = 0;
    std::uint8_t rel_off = 0;
    std::uint32_t rel = 0;

    bool rip_relative = false;  // mod=00, rm=101, no 67
};

// available is "the number of bytes the caller guarantees to be readable".
// On success out->length is in [1, 15]; on failure out->reject != kNone and
// out->length == 0.
bool DecodeLength(Mode mode, const std::uint8_t* code, std::size_t available, Fields* out);

}  // namespace x86core
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_COMMON_X86_LENGTH_H
