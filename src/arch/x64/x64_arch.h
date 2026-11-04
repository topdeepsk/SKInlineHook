// x64 architecture layer entry: decoding / patch forms / trampoline bytes are all consolidated
// here.
// No platform headers or inline assembly: builds on any host architecture and does not depend on
// the target platform.
#ifndef SKIHOOK_ARCH_X64_X64_ARCH_H
#define SKIHOOK_ARCH_X64_X64_ARCH_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/x64/decoder/decoder.h"
#include "arch/x64/relocator/ir.h"

namespace skihook {

class CodeBuffer;

namespace x64 {

// Landing pad at the trampoline entry: when the target enables CET/IBT, the trampoline is
// called indirectly as a function pointer, so the landing site must be an endbr64.
constexpr std::uint32_t kLandingPadBytes = 4;
extern const std::uint8_t kEndbr64[kLandingPadBytes];

// Patch form: use the 5-byte E9 rel32 when reachable, the 14-byte FF 25 + .quad when not.
// Note that the 14-byte form is an **indirect** branch, so its landing site must carry its own
// endbr64; its footprint is also wider, and the caller (routing) is responsible for confirming
// the corresponding boundary proof.
bool EmitPatch(std::uint64_t from, std::uint64_t to, CodeBuffer* out);

// Absolute jump: `FF 25 00000000; .quad target`, 14 bytes, position independent, does not
// clobber registers.
// The site's long form and the veneer share this encoding; literal_align is an arm64 concept and
// is ignored here.
bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, CodeBuffer* out);

// Trampoline = landing pad + instruction area + tail jump back.
// The entry always emits the 4-byte endbr64 first: when it cannot be determined whether the
// target has IBT enabled, treat it as "enabled" (fail-closed), and for a process without IBT an
// endbr64 is just a NOP with no side effect.
// block_addr is the first address of the trampoline block (endbr64 lands right on it); the
// instruction area starts at block_addr + kLandingPadBytes, and range recomputation uses this
// address.
bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      CodeBuffer* out, RelocPlan* plan_out = nullptr);

// closure bridge. Provided by instrument_bridge.cpp,
// and only compiled in when SKIHOOK_ENABLE_INSTRUMENT=ON. When it is off this function is not
// defined, and x64_arch.cpp fills the ArchOps emit_closure_bridge slot with a function that
// always returns false.
bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out);

}  // namespace x64

// Provided by x64_arch.cpp; arch_registry.cpp returns it when SKIHOOK_TARGET_ARCH_X64.
const ArchOps* GetX64ArchOps();

}  // namespace skihook

#endif  // SKIHOOK_ARCH_X64_X64_ARCH_H
