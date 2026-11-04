// 32-bit x86 instruction length decoding + InsnKind classification (pure data
// transformation; platform headers / inline assembly must not appear here).
//
// The length is answered by the shared engine in arch/x86/common (the same
// implementation as x86-64, only the width parameters differ); this file only adds the
// 32-bit-specific semantics:
//   - no RIP-relative: mod=00/rm=101 is an **absolute disp32**, copy as is;
//   - rel16 near branches (66 E9/E8/0F 8x) and far jump / far call
//     (9A/EA/FF /3/FF /5) are rejected;
//   - call $+5 (E8 00 00 00 00) is marked separately, its displacement must stay 0;
//   - LOOP / LOOPE / LOOPNE / JECXZ map to kLoop, see the relocator for expansion rules.
#ifndef SKIHOOK_ARCH_X86_DECODER_DECODER_H
#define SKIHOOK_ARCH_X86_DECODER_DECODER_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/x86/common/decode_table.h"
#include "arch/x86/common/x86_length.h"

namespace skihook {
namespace x86 {

// Hard upper limit on x86 instruction length.
constexpr std::uint32_t kMaxInsnLen = x86core::kMaxInsnLen;

// The encoding maps and rejection reasons come from the shared engine, so the two sets
// of enums cannot drift apart.
using OpMap = x86core::OpMap;
using ImmKind = x86core::ImmKind;
using OpSpec = x86core::OpSpec;
using RejectReason = x86core::Reject;

// Decoding result: DecodedInsn plus the encoding details the relocation needs.
struct InsnInfo : x86core::Fields {
    DecodedInsn insn{};
    bool is_call_next = false;  // call $+5
};

bool Decode(std::uint64_t pc, const std::uint8_t* code, InsnInfo* out);
bool Decode(std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out);

}  // namespace x86
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_DECODER_DECODER_H
