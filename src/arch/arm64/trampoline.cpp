// Trampoline emission: landing pad + bytes from the three-pass layout + tail jump-back.
// Only the bytes "inside the trampoline" are produced here; placing them into an executable block is the
// job of core/routing.
#include "arch/arm64/arm64_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm64 {

// bti c = 0xD503245F (little-endian). Callers use the trampoline pointer as a function pointer for indirect
// calls; when the target has BTI enabled the landing point must be a landing pad, and when it is disabled
// this is just a NOP with no side effects.
const std::uint8_t kArm64BtiC[kLandingPadBytes] = {0x5F, 0x24, 0x03, 0xD5};

bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      const PlanOptions& options, CodeBuffer* out, RelocPlan* plan_out) {
    if (infos == nullptr || count == 0 || out == nullptr) {
        return false;
    }
    const std::uint64_t tramp_pc = block_addr + kLandingPadBytes;
    RelocPlan plan;
    if (!BuildPlan(infos, count, tramp_pc, resume_pc, options, &plan)) {
        return false;
    }

    // Assemble into a temporary buffer first, then append: on failure the caller's out is left untouched.
    CodeBuffer staged(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!staged.Append(kArm64BtiC, kLandingPadBytes) || !EmitPlan(plan, &staged)) {
        return false;
    }
    if (!out->Append(staged.data(), staged.size())) {
        return false;
    }
    if (plan_out != nullptr) {
        *plan_out = plan;
    }
    return true;
}

// ArchOps::emit_relocated's contract carries no "trampoline final address", yet A64 relative-branch
// recomputation must know it.
// The trade-off matches x64: lay out with tramp_pc = 0 and require every form to be position-independent, so
// all relative branches are promoted to `LDR xS,#8; BR xS; .quad`; MOVZ/MOVK and LDR literal are already
// absolute forms.
// The cost is that it is longer and contains indirect branches (under BTI the landing point must carry its
// own landing pad), so **the install path does not use it**: routing uses EmitTrampolineAt and passes
// the real block address. In-region branches cannot be expressed this way and are rejected outright.
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out) {
    if (insns == nullptr || count == 0 || out == nullptr) {
        return false;
    }

    std::vector<InsnInfo> infos(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (insns[i].length != kInsnSize) {
            return false;
        }
        if (!Decode(insns[i].pc, insns[i].raw, &infos[i])) {
            return false;
        }
    }

    PlanOptions options;
    options.tramp_known = false;
    RelocPlan plan;
    if (!BuildPlan(infos.data(), infos.size(), 0, resume_pc, options, &plan)) {
        return false;
    }

    CodeBuffer body(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!body.Append(kArm64BtiC, kLandingPadBytes) || !EmitPlan(plan, &body)) {
        return false;
    }
    return out->Append(body.data(), body.size());
}

}  // namespace arm64
}  // namespace skihook
