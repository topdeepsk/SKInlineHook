// arm64 architecture-layer entry: decoding / patch forms / trampoline bytes converge here.
// No platform headers or inline assembly: builds on any host arch, independent of the target.
#ifndef SKIHOOK_ARCH_ARM64_ARM64_ARCH_H
#define SKIHOOK_ARCH_ARM64_ARM64_ARCH_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/arm64/decoder/decoder.h"
#include "arch/arm64/relocator/ir.h"

namespace skihook {

class CodeBuffer;

namespace arm64 {

// Landing pad at the trampoline entry: `bti c` = 0xD503245F.
// Emitted by the trampoline as the first 4 bytes, **not counted in any instruction's out_size**,
// nor part of footprint N.
extern const std::uint8_t kArm64BtiC[kLandingPadBytes];

// Patch forms: a 4-byte B within range; beyond +/-128MB fall back to the 16-byte
// `LDR x17,#8; BR x17; .quad` form (chosen via literal_align = 4). The latter clobbers x17 and has a wider
// footprint, and strict devices require the literal to be 8-byte aligned -- none of these three can be
// judged from the information in emit_patch's contract; the caller (routing) proves range, x17 liveness,
// and alignment.
bool EmitPatch(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out);

// Trampoline = `bti c` + instruction area + tail jump back. block_addr is the start of the trampoline block
// (bti c lands on it); the instruction area starts at block_addr + kLandingPadBytes, and range recomputation
// uses that address.
bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      const PlanOptions& options, CodeBuffer* out, RelocPlan* plan_out = nullptr);

// closure bridge. Provided by instrument_bridge.cpp,
// compiled only when SKIHOOK_ENABLE_INSTRUMENT=ON. When off, this function is undefined and the
// ArchOps emit_closure_bridge slot is filled by arm64_arch.cpp with a function that always returns false.
bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out);

}  // namespace arm64

// Provided by arm64_arch.cpp; arch_registry.cpp returns it when SKIHOOK_TARGET_ARCH_ARM64 is set.
const ArchOps* GetArm64ArchOps();

}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM64_ARM64_ARCH_H
