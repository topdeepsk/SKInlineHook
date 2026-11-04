// Trampoline emission: landing pad + bytes from the three-pass layout + tail jump back.
// This only produces the bytes "inside the trampoline"; placing them into an executable
// block is the job of core/routing.
#include "arch/x86/x86_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x86 {
namespace {

// Forms that the position-independent version must reject: their displacements are all
// based on "the final trampoline address", which is unknown here.
bool NeedsTrampolineAddress(OutForm form) {
    switch (form) {
        case OutForm::kCopy:
        case OutForm::kJmpPushRet:
            return false;  // absolute form: the bytes do not depend on where the trampoline lands
        case OutForm::kCallIndirect:
            // The slot holds an absolute target, but the disp32 of FF 15 is the **slot
            // address** and depends on the trampoline base; with a base of 0 the slot address
            // is simply an offset from code_size, which is still a definite value, so this
            // does not count as "needs the base".
            return false;
        case OutForm::kJmpRel32:
        case OutForm::kJccRel32:
        case OutForm::kCallRel32:
        case OutForm::kXbeginRel32:
        case OutForm::kLoopDec:
        case OutForm::kLoopLea:
        case OutForm::kLoopTest:
            return true;
    }
    return true;
}

}  // namespace

// IBT landing point for 32-bit CET.
const std::uint8_t kEndbr32[kLandingPadBytes] = {0xF3, 0x0F, 0x1E, 0xFB};

bool EmitTrampolineAt(const InsnInfo* infos, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                      CodeBuffer* out, RelocPlan* plan_out) {
    if (infos == nullptr || count == 0 || out == nullptr) {
        return false;
    }
    const std::uint64_t tramp_pc = block_addr + kLandingPadBytes;
    RelocPlan plan;
    if (!BuildPlan(infos, count, tramp_pc, resume_pc, &plan)) {
        return false;
    }

    // Assemble into a staging buffer first, then append: on failure the caller sees out
    // unchanged.
    CodeBuffer staged(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!staged.Append(kEndbr32, kLandingPadBytes) || !EmitPlan(plan, &staged)) {
        return false;
    }
    if (!out->Append(staged.data(), staged.size())) {
        return false;
    }
    if (plan_out != nullptr) {
        *plan_out = std::move(plan);
    }
    return true;
}

// The ArchOps::emit_relocated contract carries no "final address of the trampoline", yet
// x86 rel32 recomputation needs it. The trade-off matches x64: lay out with tramp_pc = 0, so
// every range check fails and each relative branch is promoted to an absolute form
// (PUSH;RET / pointer slot); the output then does not depend on where the trampoline lands.
// Jcc / XBEGIN / LOOP expansions have no absolute form, so those are rejected. The install
// path does not use this function: routing goes through EmitTrampolineAt and passes the real
// block address.
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out) {
    if (insns == nullptr || count == 0 || out == nullptr) {
        return false;
    }

    std::vector<InsnInfo> infos(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (insns[i].length == 0 || insns[i].length > kMaxInsnLen) {
            return false;
        }
        if (!Decode(insns[i].pc, insns[i].raw, insns[i].length, &infos[i])) {
            return false;
        }
    }

    RelocPlan plan;
    if (!BuildPlan(infos.data(), infos.size(), 0, resume_pc, &plan)) {
        return false;
    }
    for (const RelocInsn& ri : plan.insns) {
        if (ri.branch_to_local || NeedsTrampolineAddress(ri.form)) {
            return false;
        }
    }
    if (!plan.tail_absolute) {
        return false;  // base 0 still yields a relative jump back: layout assumption fails
    }

    CodeBuffer body(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!body.Append(kEndbr32, kLandingPadBytes) || !EmitPlan(plan, &body)) {
        return false;
    }
    return out->Append(body.data(), body.size());
}

}  // namespace x86
}  // namespace skihook
