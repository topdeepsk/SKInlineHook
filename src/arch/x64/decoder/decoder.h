// x86-64 instruction length decoding + InsnKind classification (pure data transformation; no
// platform headers or inline assembly allowed).
//
// What the length "consumes" is answered by the shared engine in arch/x86/common (x86 and x64
// differ only in width parameters, see the x86_length.h file header); this file only adds the
// 64-bit-specific semantics: RIP-relative, relative-target resolution, call $+5.
// VEX / EVEX / 3DNow / XOP are rejected as whole families by the shared engine.
#ifndef SKIHOOK_ARCH_X64_DECODER_DECODER_H
#define SKIHOOK_ARCH_X64_DECODER_DECODER_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/x86/common/decode_table.h"
#include "arch/x86/common/x86_length.h"

namespace skihook {
namespace x64 {

// Hard upper bound on x86 instruction length.
constexpr std::uint32_t kMaxInsnLen = x86core::kMaxInsnLen;

// Both the encoding map and the reject reasons come from the shared engine, so the two sets
// of enums cannot drift apart.
using OpMap = x86core::OpMap;
using ImmKind = x86core::ImmKind;
using OpSpec = x86core::OpSpec;
using RejectReason = x86core::Reject;

// Decode result: DecodedInsn + the encoding details the relocator needs.
// All detail fields are "indices into the raw bytes / fields already decoded"; Pass 2 only
// reads them and never writes.
struct InsnInfo : x86core::Fields {
    DecodedInsn insn{};
    bool is_call_next = false;  // call $+5
    bool is_self_lea = false;   // lea reg,[rip+0]
};

// Both entry points share the same set of boundary checks: available is "the number of bytes
// the caller guarantees to be readable".
// On success info->insn.length is in [1, 15]; on failure kind = kUnsupported and length = 0.
bool Decode(std::uint64_t pc, const std::uint8_t* code, InsnInfo* out);
bool Decode(std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out);

}  // namespace x64
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X64_DECODER_DECODER_H
