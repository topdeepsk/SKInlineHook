// Entry point of the arm (A32 + T32) architecture layer: decoding / patch forms /
// trampoline bytes are all funnelled through here.
// No platform headers and no inline assembly: it compiles on any host architecture and
// does not depend on the target platform.
#ifndef SKIHOOK_ARCH_ARM_ARM_ARCH_H
#define SKIHOOK_ARCH_ARM_ARM_ARCH_H

#include <cstddef>
#include <cstdint>

#include "arch/arch.h"
#include "arch/arm/decoder/decoder.h"
#include "arch/arm/relocator/ir.h"

namespace skihook {

class CodeBuffer;

namespace arm {

// Within A32 range use a 4-byte B, otherwise `LDR PC,[PC,#-4]; .word` (8 bytes);
// within T32 range use a 4-byte B.W, otherwise `LDR.W PC,[PC,#0]; .word` (8, or 10 when
// not 4-byte aligned).
// bit0 of to is the state bit: A32 `LDR PC` does not switch state and T32 `LDR.W PC`
// cannot switch to ARM state, so a cross-state target always returns false.
bool EmitPatch(Mode mode, std::uint64_t from, std::uint64_t to, CodeBuffer* out);

// Trampoline = instruction area + tail jump back. ARM32 has no landing pad (there is no
// entry requirement such as BTI).
bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      const PlanOptions& options, CodeBuffer* out, RelocPlan* plan_out = nullptr);

// Target address normalization: bit0 of a Thumb function pointer is the state bit, so
// writing the patch must use the real address.
std::uint64_t NormalizeTarget(std::uint64_t address);

// closure bridge. Provided by instrument_bridge.cpp and only compiled when
// SKIHOOK_ENABLE_INSTRUMENT=ON. When it is off this function is not defined and
// arm_arch.cpp fills the emit_closure_bridge slot of ArchOps with a function that always
// returns false.
// A Thumb site first enters a 12-byte `ldr.w r12,[pc,#4]; bx r12; .word` to switch to
// ARM state, so the body only needs a single A32 encoding.
bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out);

}  // namespace arm

// Provided by arm_arch.cpp; arch_registry.cpp returns it for SKIHOOK_TARGET_ARCH_ARM.
const ArchOps* GetArmArchOps();

}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM_ARM_ARCH_H
