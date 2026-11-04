// 32-bit x86 architecture layer entry point: decoding / patch forms / trampoline bytes are
// all funnelled through here.
// No platform headers or inline assembly: it compiles on any host architecture.
#ifndef SKIHOOK_ARCH_X86_X86_ARCH_H
#define SKIHOOK_ARCH_X86_X86_ARCH_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/x86/decoder/decoder.h"
#include "arch/x86/relocator/ir.h"

namespace skihook {

class CodeBuffer;

namespace x86 {

// Landing pad for the trampoline entry: the 32-bit CET IBT landing point must be endbr32.
// When it is impossible to know whether the target enables CET, assume "enabled"
// (fail-closed); when it is disabled the instruction is just a NOP.
constexpr std::uint32_t kLandingPadBytes = 4;
extern const std::uint8_t kEndbr32[kLandingPadBytes];

// Patch form: within reach use the 5-byte E9 rel32; in the flat 32-bit space that is always
// reachable, so the 6-byte PUSH imm32;RET is only a fallback for "the caller supplied an
// address beyond 32 bits".
bool EmitPatch(std::uint64_t from, std::uint64_t to, CodeBuffer* out);

// Absolute jump: `PUSH imm32; RET`, 6 bytes, reachable across the whole 32-bit space and
// clobbering no register.
// The site long form and the veneer share this single encoding; literal_align is an arm64
// concept and is ignored here.
bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, CodeBuffer* out);

// Trampoline = landing pad + instruction area + tail jump back.
// block_addr is the first address of the trampoline block (endbr32 sits right on it), and
// the instruction area starts at block_addr + kLandingPadBytes.
bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      CodeBuffer* out, RelocPlan* plan_out = nullptr);

// Closure bridge. Provided by instrument_bridge.cpp, it only takes part in the build when
// SKIHOOK_ENABLE_INSTRUMENT=ON. When it is off this function is not defined, and the
// emit_closure_bridge slot of ArchOps is filled in by x86_arch.cpp with a function that
// always returns false.
bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out);

}  // namespace x86

// Provided by x86_arch.cpp; arch_registry.cpp returns it when SKIHOOK_TARGET_ARCH_X86 is set.
const ArchOps* GetX86ArchOps();

}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_X86_ARCH_H
