// Trampoline generation: landing pad + the bytes from the three-pass layout + tail jump back.
// Only the bytes "inside the trampoline" are produced here; placing them on an executable block
// is the responsibility of core/routing.
#include "arch/x64/x64_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x64 {
namespace {

// Forms that the position-independent variant must reject: their displacements are all based on
// the "final trampoline address", which is not known here.
bool NeedsTrampolineAddress(OutForm form) {
    switch (form) {
        case OutForm::kCopy:
        case OutForm::kJmpAbs:
        case OutForm::kCallIndirect:
        case OutForm::kRipR11:
            return false;
        case OutForm::kRipRel32:
        case OutForm::kJmpRel32:
        case OutForm::kCallRel32:
        case OutForm::kJccRel32:
        case OutForm::kXbeginRel32:
        case OutForm::kLoopDec:
        case OutForm::kLoopLea:
        case OutForm::kLoopTest:
            return true;
    }
    return true;
}

}  // namespace

const std::uint8_t kEndbr64[kLandingPadBytes] = {0xF3, 0x0F, 0x1E, 0xFA};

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

    // Assemble into a temporary buffer first and append afterwards: on failure the out seen by
    // the caller stays unchanged.
    CodeBuffer staged(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!staged.Append(kEndbr64, kLandingPadBytes) || !EmitPlan(plan, &staged)) {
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

// The ArchOps::emit_relocated contract has no "final trampoline address", yet x64's rel32 /
// RIP-relative recomputation must know it. The trade-off here: lay out with tramp_pc = 0, so
// every range check fails and each instruction is upgraded to an absolute form
// (FF 25 + .quad / MOV r11,imm64 / pointer slot), making the output independent of where the
// trampoline lands.
// The cost is that it is longer and contains indirect branches (under IBT the landing site must
// carry its own landing pad), so **the install path does not use it**: routing goes through
// EmitTrampolineAt and passes the real block address. Any "in-region branch" cannot be expressed
// this way and is rejected outright.
// (The landing pad appended at the end shifts every byte by 4, but the relative quantities shift
// along with them, so the absolute forms are unaffected.)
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
        return false;  // base 0 still yields a relative jump back: the layout assumption failed
    }

    CodeBuffer body(static_cast<std::size_t>(plan.total_size) + kLandingPadBytes);
    if (!body.Append(kEndbr64, kLandingPadBytes) || !EmitPlan(plan, &body)) {
        return false;
    }
    return out->Append(body.data(), body.size());
}

}  // namespace x64
}  // namespace skihook
