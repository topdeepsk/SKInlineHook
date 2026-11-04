// Trampoline emission: the bytes of the three-pass layout + the tail jump back. ARM32 has
// no landing pad.
#include "arch/arm/arm_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm {

bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      const PlanOptions& options, CodeBuffer* out, RelocPlan* plan_out) {
    if (infos == nullptr || count == 0 || out == nullptr) {
        return false;
    }
    RelocPlan plan;
    if (!BuildPlan(infos, count, block_addr, resume_pc, options, &plan)) {
        return false;
    }

    // Assemble into a temporary buffer first and append afterwards: on failure the caller
    // sees out exactly as it was.
    CodeBuffer staged(static_cast<std::size_t>(plan.total_size));
    if (!EmitPlan(plan, &staged)) {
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

// The contract of ArchOps::emit_relocated has no "final address of the trampoline", yet
// re-computing a relative branch requires it.
// The trade-off matches arm64: lay out with tramp_pc = 0 and require every form to be
// position independent, so all relative branches are promoted to absolute jumps (A32
// `LDR PC + .word` and T32 `LDR.W PC + .word` are both self-contained).
// The price is a larger result, so **the install path does not use it**: routing goes
// through EmitTrampolineAt and passes the real block address.
// An in-region branch cannot be expressed this way and is rejected outright.
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out) {
    if (insns == nullptr || count == 0 || out == nullptr) {
        return false;
    }
    const Mode mode = GetArmSiteMode();

    std::vector<InsnInfo> infos(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (!Decode(mode, insns[i].pc, insns[i].raw, insns[i].length == 0 ? kMaxInsnSize : insns[i].length,
                    &infos[i])) {
            return false;
        }
    }

    PlanOptions options;
    options.tramp_known = false;
    RelocPlan plan;
    if (!BuildPlan(infos.data(), infos.size(), 0, resume_pc, options, &plan)) {
        return false;
    }

    CodeBuffer body(static_cast<std::size_t>(plan.total_size));
    if (!EmitPlan(plan, &body)) {
        return false;
    }
    return out->Append(body.data(), body.size());
}

}  // namespace arm
}  // namespace skihook
