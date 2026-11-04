// Pass 2 (layout): choose the output form for each instruction, accumulate offsets, pick scratch, and fix
// the tail jump-back.
//
// Only one quantity feeds back into size: a branch promoted from "relative" to "absolute" (4 -> 16/20
// bytes). Promotion only ever grows, so a monotonic-promotion fixed-point loop converges, with the upper
// bound given by the instruction count.
//
// Scratch selection is placed after the offsets have stabilized: which of x16/x17 is read/written within
// the range depends only on the original instruction semantics and execution order, not on output length,
// so it cannot make the loop above run another round.
#include "arch/arm64/relocator/ir.h"

namespace skihook {
namespace arm64 {
namespace {

constexpr std::int64_t kImm26Max = 0x7FFFFFC;   // +128MB - 4
constexpr std::int64_t kImm26Min = -0x8000000;  // -128MB

bool FitsImm26(std::uint64_t at, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - at);
    return delta >= kImm26Min && delta <= kImm26Max;
}

// Number of MOVZ/MOVK instructions: the first non-zero 16-bit chunk determines the width (MOVZ clears the
// high bits). With fixed_mov_wide it is always 4, which makes layout budgeting easier.
std::uint32_t MovWideCount(std::uint64_t value, bool fixed) {
    if (fixed) {
        return 4;
    }
    for (std::uint32_t chunk = 3; chunk >= 1; --chunk) {
        if (((value >> (16 * chunk)) & 0xFFFFu) != 0) {
            return chunk + 1;
        }
    }
    return 1;
}

bool WritesReg(const InsnInfo& info, std::uint8_t reg) {
    return Touches(GetRegAccess(info.raw_word).writes, reg);
}

bool ReadsReg(const InsnInfo& info, std::uint8_t reg) {
    return Touches(GetRegAccess(info.raw_word).reads, reg);
}

// Whether clobbering reg at clobber_pos is safe.
//   * read after the clobber with no redefinition inside the range first -> the read sees the clobbered
//     value, unsafe;
//   * written before the clobber with no later redefinition -> a value that "should have flowed out of the
//     range" is destroyed, unsafe;
//   * otherwise (nobody touches it inside the range, or there is a correct write again after the clobber)
//     safe.
bool ScratchUsable(const RelocPlan& plan, std::uint8_t reg, std::uint32_t clobber_pos) {
    bool redefined = false;
    bool wrote_before = false;
    for (const RelocInsn& ri : plan.insns) {
        if (ri.out_offset < clobber_pos) {
            wrote_before = wrote_before || WritesReg(ri.info, reg);
            continue;
        }
        if (!redefined && ReadsReg(ri.info, reg)) {
            return false;
        }
        if (WritesReg(ri.info, reg)) {
            redefined = true;
        }
    }
    return redefined || !wrote_before;
}

// Rule-side permission: a bitmap of 0 means the architecture default set, otherwise the bit must be set.
// This and ScratchUsable are two independent conditions -- the former is "the caller forbids touching it",
// the latter is "this code forbids touching it"; if either is unsatisfied the register must be switched, and
// if none can be switched it fails truthfully and must not switch to a register outside the bitmap.
bool ScratchAllowed(const PlanOptions& options, std::uint8_t reg) {
    return options.scratch_mask == 0 || (options.scratch_mask & (1u << reg)) != 0;
}

bool NeedsScratch(OutForm form) {
    return form == OutForm::kBranchAbs || form == OutForm::kCondAbs || form == OutForm::kLoadLiteralAbs;
}

}  // namespace

namespace {

// There are many failure paths; clearing out by hand on each of them would inevitably miss one. Wrap it: on
// failure, clear plan as a whole.
// This is not pedantry -- EmitPlan only looks at the contents of plan, and a half-built plan would quietly
// emit bytes.
bool BuildPlanImpl(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
                   const PlanOptions& options, RelocPlan* out) {
    if (infos == nullptr || out == nullptr || count == 0) {
        return false;
    }
    if (resume_pc <= infos[0].insn.pc) {
        return false;
    }

    RelocPlan plan;
    plan.source_pc = infos[0].insn.pc;
    plan.resume_pc = resume_pc;
    plan.tramp_pc = tramp_pc;
    // The inline absolute jump's 16 / 20 byte decision lives only in AbsJumpSize (ir.h); the site
    // long form and the veneer share it.
    const std::uint32_t align = options.literal_align;

    // ---- The Pass 1 result must be a contiguous, complete, already-decoded instruction sequence ----
    std::uint64_t cursor = plan.source_pc;
    plan.insns.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const InsnInfo& info = infos[i];
        if (info.insn.kind == InsnKind::kUnsupported || info.insn.length != kInsnSize) {
            return false;
        }
        if (info.insn.pc != cursor) {
            return false;
        }
        cursor += info.insn.length;
        RelocInsn ri;
        ri.in = info.insn;
        ri.info = info;
        plan.insns.push_back(ri);
    }
    if (cursor != resume_pc) {
        return false;  // N must equal exactly the length of the covered range
    }

    // ---- In-region targets: judged with the original addresses, independent of layout ----
    for (RelocInsn& ri : plan.insns) {
        const InsnKind kind = ri.in.kind;
        if (kind == InsnKind::kNormal || kind == InsnKind::kPcRelativeAddr || kind == InsnKind::kLoadLiteral) {
            continue;
        }
        const std::uint64_t target = ri.in.abs_target;
        if (target >= plan.source_pc && target < resume_pc) {
            bool at_boundary = false;
            for (const RelocInsn& candidate : plan.insns) {
                if (candidate.in.pc == target) {
                    at_boundary = true;
                    break;
                }
            }
            if (!at_boundary) {
                return false;  // inside the range but not at an instruction boundary: cannot be mapped
            }
            ri.branch_to_local = true;
        }
    }
    if (!options.tramp_known) {
        for (const RelocInsn& ri : plan.insns) {
            if (ri.branch_to_local) {
                return false;  // no trampoline address: in-region relative branches cannot be encoded
            }
        }
    }

    // ---- Initial forms ----
    for (RelocInsn& ri : plan.insns) {
        switch (ri.in.kind) {
            case InsnKind::kNormal:
                ri.form = OutForm::kCopy;
                ri.out_size = kInsnSize;
                break;
            case InsnKind::kBranch:
            case InsnKind::kBranchLink:
                ri.form = options.tramp_known ? OutForm::kBranchRel : OutForm::kBranchAbs;
                ri.out_size = kInsnSize;
                break;
            case InsnKind::kBranchCond:
            case InsnKind::kCompareBranch:
            case InsnKind::kTestBranch:
                ri.form = options.tramp_known ? OutForm::kCondRel : OutForm::kCondAbs;
                ri.out_size = 2 * kInsnSize;
                break;
            case InsnKind::kPcRelativeAddr:
                ri.form = OutForm::kAdrMovWide;
                ri.mov_count = static_cast<std::uint8_t>(MovWideCount(ri.in.abs_target, options.fixed_mov_wide));
                ri.out_size = kInsnSize * ri.mov_count;
                break;
            case InsnKind::kLoadLiteral:
                ri.form = OutForm::kLoadLiteralAbs;
                ri.mov_count = static_cast<std::uint8_t>(MovWideCount(ri.in.abs_target, options.fixed_mov_wide));
                ri.out_size = kInsnSize * ri.mov_count + kInsnSize;
                break;
            case InsnKind::kUnsupported:
            default:
                return false;
        }
    }

    // ---- Fixed-point loop: changes only along "relative -> absolute", so it must converge ----
    bool converged = false;
    for (std::size_t round = 0; round <= count * 3 + 4; ++round) {
        std::uint32_t offset = 0;
        for (RelocInsn& ri : plan.insns) {
            ri.out_offset = offset;
            offset += ri.out_size;
        }

        bool changed = false;
        for (RelocInsn& ri : plan.insns) {
            const std::uint64_t addr = tramp_pc + ri.out_offset;
            switch (ri.form) {
                case OutForm::kBranchRel: {
                    const bool reachable =
                        options.tramp_known && (ri.branch_to_local || FitsImm26(addr, ri.in.abs_target));
                    if (!reachable) {
                        ri.form = OutForm::kBranchAbs;
                        ri.out_size = AbsJumpSize(addr, align);
                        ri.literal_pad = ri.out_size == 20;
                        changed = true;
                    }
                    break;
                }
                case OutForm::kBranchAbs: {
                    const std::uint32_t want = AbsJumpSize(addr, align);
                    if (want != ri.out_size) {
                        ri.out_size = want;
                        ri.literal_pad = want == 20;
                        changed = true;
                    }
                    break;
                }
                case OutForm::kCondRel: {
                    // The unconditional B right after the inverted conditional branch sits at addr + 4.
                    const bool reachable =
                        options.tramp_known && (ri.branch_to_local || FitsImm26(addr + kInsnSize, ri.in.abs_target));
                    if (!reachable) {
                        ri.form = OutForm::kCondAbs;
                        ri.out_size = kInsnSize + AbsJumpSize(addr + kInsnSize, align);
                        ri.literal_pad = AbsJumpSize(addr + kInsnSize, align) == 20;
                        changed = true;
                    }
                    break;
                }
                case OutForm::kCondAbs: {
                    const std::uint32_t want = kInsnSize + AbsJumpSize(addr + kInsnSize, align);
                    if (want != ri.out_size) {
                        ri.out_size = want;
                        ri.literal_pad = AbsJumpSize(addr + kInsnSize, align) == 20;
                        changed = true;
                    }
                    break;
                }
                default:
                    break;
            }
        }
        if (!changed) {
            converged = true;
            break;
        }
    }
    if (!converged) {
        return false;
    }

    // ---- Target resolution (in-region targets are mapped to in-trampoline offsets) ----
    for (RelocInsn& ri : plan.insns) {
        if (!ri.branch_to_local) {
            ri.target = ri.in.abs_target;
            continue;
        }
        bool mapped = false;
        for (const RelocInsn& candidate : plan.insns) {
            if (candidate.in.pc == ri.in.abs_target) {
                ri.target = tramp_pc + candidate.out_offset;
                mapped = true;
                break;
            }
        }
        if (!mapped) {
            return false;
        }
    }

    std::uint32_t code_cursor = 0;
    for (RelocInsn& ri : plan.insns) {
        ri.out_offset = code_cursor;
        code_cursor += ri.out_size;
        if (ri.out_size < ri.in.length) {
            return false;  // only growth is allowed
        }
    }

    // ---- scratch: default x17, switch to x16 on conflict, reject when both conflict ----
    for (RelocInsn& ri : plan.insns) {
        if (!NeedsScratch(ri.form)) {
            continue;
        }
        if (ScratchAllowed(options, kScratchX17) && ScratchUsable(plan, kScratchX17, ri.out_offset)) {
            ri.scratch = kScratchX17;
        } else if (ScratchAllowed(options, kScratchX16) && ScratchUsable(plan, kScratchX16, ri.out_offset)) {
            ri.scratch = kScratchX16;
        } else {
            return false;  // absolute memory-access form with no usable scratch
        }
    }

    // ---- Tail jump back to T+N: always LDR xS,#8; BR xS; [NOP]; .quad ----
    const std::uint64_t tail_addr = tramp_pc + code_cursor;
    plan.tail_size = AbsJumpSize(tail_addr, align);
    plan.tail_pad = plan.tail_size == 20;
    if (ScratchAllowed(options, kScratchX17) && ScratchUsable(plan, kScratchX17, code_cursor)) {
        plan.tail_scratch = kScratchX17;
    } else if (ScratchAllowed(options, kScratchX16) && ScratchUsable(plan, kScratchX16, code_cursor)) {
        plan.tail_scratch = kScratchX16;
    } else {
        return false;  // the tail jump-back can only use scratch: if none is allowed it cannot be encoded
    }

    plan.code_size = code_cursor + plan.tail_size;
    plan.total_size = plan.code_size;

    // ---- fixup: inline .quad and the tail jump-back ----
    for (RelocInsn& ri : plan.insns) {
        switch (ri.form) {
            case OutForm::kBranchAbs:
                ri.needs_fixup = true;
                ri.fixup.offset = ri.out_offset + 8u + (ri.literal_pad ? 4u : 0u);
                ri.fixup.target = ri.target;
                plan.fixups.push_back(ri.fixup);
                break;
            case OutForm::kCondAbs:
                ri.needs_fixup = true;
                ri.fixup.offset = ri.out_offset + kInsnSize + 8u + (ri.literal_pad ? 4u : 0u);
                ri.fixup.target = ri.target;
                plan.fixups.push_back(ri.fixup);
                break;
            default:
                break;
        }
    }
    {
        FixupSlot tail{};
        tail.offset = plan.code_size - 8u;
        tail.target = resume_pc;
        plan.fixups.push_back(tail);
    }

    *out = plan;
    return true;
}

}  // namespace

bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               const PlanOptions& options, RelocPlan* out) {
    if (out == nullptr) {
        return false;
    }
    *out = RelocPlan{};
    if (!BuildPlanImpl(infos, count, tramp_pc, resume_pc, options, out)) {
        *out = RelocPlan{};  // failure leaves no half-built plan
        return false;
    }
    return true;
}

}  // namespace arm64
}  // namespace skihook
