// Pass 2 (layout): pick the output form of each instruction, accumulate offsets, and place the
// pointer slots and the tail jump back.
// Only one distance-related quantity feeds back into the size (whether rel32 reaches), so the
// fixed-point loop converges through monotonic upgrades: a form only ever grows, and the bound
// on the loop count is given by the instruction count.
#include "arch/x64/relocator/ir.h"

namespace skihook {
namespace x64 {
namespace {

// The +/-2GB check uses unsigned wraparound arithmetic to avoid int64 overflow.
constexpr std::uint64_t kRel32PosMax = 0x7FFFFFFFull;
constexpr std::uint64_t kRel32NegMin = 0xFFFFFFFF80000000ull;

bool FitsRel32(std::uint64_t next_pc, std::uint64_t target) {
    const std::uint64_t delta = target - next_pc;
    return delta <= kRel32PosMax || delta >= kRel32NegMin;
}

std::uint32_t Kept(const InsnInfo& info, std::uint32_t base_size) {
    return static_cast<std::uint32_t>(CollectKeptPrefixes(info, base_size, nullptr));
}

bool IsXbegin(const InsnInfo& info) {
    return info.insn.kind == InsnKind::kLoop && info.map == OpMap::kOneByte && info.opcode == 0xC7;
}

// The three lengths of a LOOP expansion: counter instruction / jcxz / jcc (the jcc always uses
// rel32, see the note at the end of layout.cpp).
std::uint32_t DecSize(bool p67) {
    return p67 ? 2u : 3u;
}
std::uint32_t TestSize(bool p67) {
    return p67 ? 2u : 3u;
}
std::uint32_t LeaSize(bool p67) {
    return p67 ? 3u : 4u;
}
std::uint32_t JcxzSize(bool p67) {
    return p67 ? 3u : 2u;
}

constexpr std::uint32_t kLoopJccRel32 = 6;

bool InitForm(RelocInsn& ri) {
    const InsnInfo& info = ri.info;
    ri.form = OutForm::kCopy;
    ri.out_size = info.insn.length;
    ri.tail_jcc_len = 0;
    ri.clobbers_flags = false;

    switch (info.insn.kind) {
        case InsnKind::kNormal:
            ri.form = OutForm::kCopy;
            break;
        case InsnKind::kRipRelativeMem:
            // lea reg,[rip+0] is the idiom for "take the current position"; keep disp32 = 0.
            ri.form = info.is_self_lea ? OutForm::kCopy : OutForm::kRipRel32;
            break;
        case InsnKind::kBranch:
            ri.form = OutForm::kJmpRel32;
            ri.out_size = Kept(info, 5) + 5;
            break;
        case InsnKind::kBranchLink:
            ri.form = OutForm::kCallRel32;
            ri.out_size = Kept(info, 5) + 5;
            break;
        case InsnKind::kBranchCond:
            ri.form = OutForm::kJccRel32;
            ri.out_size = Kept(info, 6) + 6;
            break;
        case InsnKind::kLoop:
            if (IsXbegin(info)) {
                ri.form = OutForm::kXbeginRel32;
                ri.out_size = Kept(info, 6) + 6;
                break;
            }
            switch (info.opcode) {
                case 0xE2:  // LOOP
                    ri.form = OutForm::kLoopDec;
                    ri.tail_jcc_len = kLoopJccRel32;
                    ri.out_size = DecSize(info.p67) + kLoopJccRel32;
                    ri.clobbers_flags = true;
                    break;
                case 0xE3:  // JRCXZ / JECXZ
                    ri.form = OutForm::kLoopTest;
                    ri.tail_jcc_len = kLoopJccRel32;
                    ri.out_size = TestSize(info.p67) + kLoopJccRel32;
                    ri.clobbers_flags = true;
                    break;
                case 0xE0:  // LOOPNE
                case 0xE1:  // LOOPE
                    // Use lea for the counter (does not write flags), then use jcxz to keep the
                    // original ZF for the condition.
                    ri.form = OutForm::kLoopLea;
                    ri.tail_jcc_len = kLoopJccRel32;
                    ri.out_size = LeaSize(info.p67) + JcxzSize(info.p67) + kLoopJccRel32;
                    break;
                default:
                    return false;
            }
            break;
        default:
            return false;  // kUnsupported / kCompareBranch / kTestBranch / kLoadLiteral / kPcRelativeAddr
    }

    if (ri.out_size > 22u) {
        return false;  // x64 upper bound
    }
    if (ri.out_size < info.insn.length) {
        return false;  // only expansion is allowed
    }
    return true;
}

}  // namespace

bool BuildPlan(const InsnInfo* infos, std::size_t count, std::uint64_t tramp_pc, std::uint64_t resume_pc,
               RelocPlan* out) {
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

    // ---- The Pass 1 result must be a contiguous, complete, already decoded instruction run ----
    std::uint64_t cursor = plan.source_pc;
    plan.insns.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const InsnInfo& info = infos[i];
        if (info.insn.kind == InsnKind::kUnsupported || info.insn.length == 0 || info.insn.length > kMaxInsnLen) {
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
        return false;  // N must equal exactly the length of the overwritten region
    }

    // ---- Initial forms ----
    for (RelocInsn& ri : plan.insns) {
        if (!InitForm(ri)) {
            return false;
        }
        if (ri.clobbers_flags) {
            plan.clobbers_flags = true;
        }
    }

    // ---- In-region targets: decided from the original addresses, independent of the layout ----
    const std::uint64_t region_end = resume_pc;
    for (RelocInsn& ri : plan.insns) {
        if (ri.info.rel_len == 0 && !ri.info.rip_relative) {
            continue;
        }
        const std::uint64_t target = ri.in.abs_target;
        if (target >= plan.source_pc && target < region_end) {
            bool mapped = false;
            for (const RelocInsn& candidate : plan.insns) {
                if (candidate.in.pc == target) {
                    mapped = true;
                    break;
                }
            }
            if (!mapped) {
                return false;  // falls mid-region but not on an instruction boundary: no mapping
            }
            ri.branch_to_local = true;
        }
    }

    // ---- Fixed-point loop: forms that fall short of range are only upgraded, never reshaped,
    // so convergence is guaranteed ----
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
            const std::uint64_t next = addr + ri.out_size;
            switch (ri.form) {
                case OutForm::kJmpRel32:
                    if (!ri.branch_to_local && !FitsRel32(next, ri.in.abs_target)) {
                        ri.form = OutForm::kJmpAbs;
                        ri.out_size = Kept(ri.info, 14) + 14;
                        changed = true;
                    }
                    break;
                case OutForm::kCallRel32:
                    if (!ri.branch_to_local && !FitsRel32(next, ri.in.abs_target)) {
                        ri.form = OutForm::kCallIndirect;
                        ri.out_size = Kept(ri.info, 6) + 6;
                        changed = true;
                    }
                    break;
                case OutForm::kRipRel32:
                    if (!FitsRel32(next, ri.in.abs_target)) {
                        const std::uint32_t head = 10;  // MOV r11, imm64
                        const std::uint32_t rewritten = ri.in.length - ri.info.disp_len + (ri.info.has_rex ? 0u : 1u);
                        ri.form = OutForm::kRipR11;
                        ri.out_size = head + rewritten;
                        plan.clobbers_r11 = true;
                        changed = true;
                    }
                    break;
                case OutForm::kJccRel32:
                case OutForm::kXbeginRel32:
                    // Jcc / XBEGIN have no longer form, so we fail when the target is out of reach.
                    if (!ri.branch_to_local && !FitsRel32(next, ri.in.abs_target)) {
                        return false;
                    }
                    break;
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

    // ---- Final offsets ----
    std::uint32_t code_cursor = 0;
    for (RelocInsn& ri : plan.insns) {
        ri.out_offset = code_cursor;
        code_cursor += ri.out_size;
        if (ri.out_size < ri.in.length) {
            return false;
        }
    }

    // ---- Tail jump back to T+N: prefer the 5-byte rel32, use 14-byte FF 25 + .quad if out of
    // range ----
    const std::uint64_t tail_addr = tramp_pc + code_cursor;
    plan.tail_absolute = !FitsRel32(tail_addr + 5, resume_pc);
    const std::uint32_t tail_size = plan.tail_absolute ? 14u : 5u;
    plan.code_size = code_cursor + tail_size;

    // ---- Target resolution (local targets are mapped to trampoline offsets) ----
    for (RelocInsn& ri : plan.insns) {
        if (ri.info.rel_len == 0 && !ri.info.rip_relative) {
            continue;
        }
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

    // ---- Pointer slots and fixups ----
    std::uint32_t slot_count = 0;
    for (RelocInsn& ri : plan.insns) {
        if (ri.form == OutForm::kCallIndirect) {
            if (slot_count >= kNoPoolSlot) {
                return false;
            }
            ri.pool_slot = static_cast<std::uint16_t>(slot_count);
            ++slot_count;
        }
    }
    plan.pool_size = 8u * slot_count;
    plan.total_size = plan.code_size + plan.pool_size;

    for (RelocInsn& ri : plan.insns) {
        switch (ri.form) {
            case OutForm::kJmpAbs:
                // The immediately following .quad is safe for jmp.
                ri.needs_fixup = true;
                ri.fixup.offset = ri.out_offset + Kept(ri.info, 14) + 6;
                ri.fixup.target = ri.target;
                plan.fixups.push_back(ri.fixup);
                break;
            case OutForm::kRipR11:
                ri.needs_fixup = true;
                ri.fixup.offset = ri.out_offset + 2;
                ri.fixup.target = ri.target;
                plan.fixups.push_back(ri.fixup);
                break;
            case OutForm::kCallIndirect:
                // The slot sits at the tail of the trampoline: the return address lands on the
                // next instruction.
                ri.needs_fixup = true;
                ri.fixup.offset = plan.code_size + 8u * ri.pool_slot;
                ri.fixup.target = ri.target;
                plan.fixups.push_back(ri.fixup);
                break;
            default:
                break;
        }
    }
    if (plan.tail_absolute) {
        FixupSlot tail{};
        tail.offset = plan.code_size - 8u;
        tail.target = resume_pc;
        plan.fixups.push_back(tail);
    }

    *out = plan;
    return true;
}

}  // namespace x64
}  // namespace skihook
