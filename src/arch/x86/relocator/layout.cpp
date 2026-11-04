// Pass 2 (layout): pick the output form for each instruction, accumulate offsets, place
// the pointer slots and the tail jump back.
//
// The biggest difference from x64: **in the flat 32-bit address space rel32 can always be
// encoded**, so there is no "promote when out of range" fixed-point loop -- only when
// rel32 is really out of range (the caller supplied an address beyond 32 bits, which never
// happens in a normal 32-bit process) does this fall back to the absolute form. This still
// uses the same monotonic promotion scheme, guaranteeing that out_size only grows and the
// loop necessarily converges.
#include "arch/x86/relocator/ir.h"

#include "arch/x86/common/prefix.h"

namespace skihook {
namespace x86 {
namespace {

// The "end" of the 32-bit address space: an instruction may end exactly here (the
// displacement still wraps at 2^32).
constexpr std::uint64_t kAddr32End = 0x100000000ull;

std::uint32_t Kept(const InsnInfo& info, std::uint32_t base_size) {
    return static_cast<std::uint32_t>(
        x86core::CollectKeptPrefixes(info.insn.raw, info.legacy_len, info.insn.length, base_size, nullptr));
}

bool IsXbegin(const InsnInfo& info) {
    return info.insn.kind == InsnKind::kLoop && info.map == OpMap::kOneByte && info.opcode == 0xC7;
}

// Length of the expanded sequence (the jcc is always budgeted as rel32, see the note at the
// end of the file).
constexpr std::uint32_t kLoopJccRel32 = 6;

std::uint32_t DecSize(bool p67) {
    return (p67 ? 2u : 1u) + kLoopJccRel32;  // dec cx = 66 49 / dec ecx = 49
}
std::uint32_t TestSize(bool p67) {
    return (p67 ? 3u : 2u) + kLoopJccRel32;  // test cx,cx = 66 85 C9 / test ecx,ecx = 85 C9
}
std::uint32_t LeaSize(bool p67) {
    // lea cx,[ecx-1] = 66 8D 49 FF (4) / lea ecx,[ecx-1] = 8D 49 FF (3)
    // plus jcxz: 67 E3 rel8 (3) or E3 rel8 (2).
    return (p67 ? 4u : 3u) + (p67 ? 3u : 2u) + kLoopJccRel32;
}

// ---- small classification used by the flags check (conservative: only a few "writes all
// flags" and "flag-neutral" encodings are recognised) ----

bool WritesAllFlags(const InsnInfo& info) {
    if (info.map != OpMap::kOneByte) {
        return false;
    }
    switch (info.opcode) {
        // Both directions (r/m,r and r,r/m) of ADD/OR/AND/SUB/XOR/CMP. ADC/SBB read CF
        // and are not in this list.
        case 0x01:
        case 0x03:
        case 0x09:
        case 0x0B:
        case 0x21:
        case 0x23:
        case 0x29:
        case 0x2B:
        case 0x31:
        case 0x33:
        case 0x39:
        case 0x3B:
            return true;
        case 0x85:  // TEST r/m, r
        case 0xA8:  // TEST AL, imm8
        case 0xA9:  // TEST eAX, imm32
        case 0x9D:  // POPF: the whole EFLAGS is overwritten from the stack
            return true;
        case 0x80:
        case 0x81:
        case 0x83:  // group1: /2=ADC and /3=SBB read CF, the rest write all flags
            return info.reg != 2 && info.reg != 3;
        case 0xF6:
        case 0xF7:  // group3: only /0 and /1 (TEST) write all flags
            return info.reg < 2;
        default:
            return false;
    }
}

// Flag-neutral: neither reads nor writes flags. Deliberately only the most conservative
// handful -- the shorter the list, the stricter the check.
bool IsFlagNeutral(const InsnInfo& info) {
    if (info.map != OpMap::kOneByte) {
        return false;
    }
    switch (info.opcode) {
        case 0x90:  // NOP / XCHG eAX,eAX (one-byte form)
            return true;
        case 0x88:
        case 0x89:
        case 0x8A:
        case 0x8B:  // MOV
        case 0x8D:  // LEA
        case 0xB0:
        case 0xB1:
        case 0xB2:
        case 0xB3:
        case 0xB4:
        case 0xB5:
        case 0xB6:
        case 0xB7:
        case 0xB8:
        case 0xB9:
        case 0xBA:
        case 0xBB:
        case 0xBC:
        case 0xBD:
        case 0xBE:
        case 0xBF:  // MOV r, imm
        case 0xC6:
        case 0xC7:  // MOV r/m, imm (except C7 F8, which is XBEGIN rather than MOV)
            return info.opcode != 0xC7 || info.modrm != 0xF8;
        case 0x50:
        case 0x51:
        case 0x52:
        case 0x53:
        case 0x54:
        case 0x55:
        case 0x56:
        case 0x57:
        case 0x58:
        case 0x59:
        case 0x5A:
        case 0x5B:
        case 0x5C:
        case 0x5D:
        case 0x5E:
        case 0x5F:  // PUSH/POP r32
        case 0x68:
        case 0x6A:  // PUSH imm
            return true;
        default:
            return false;
    }
}

bool InitForm(RelocInsn& ri) {
    const InsnInfo& info = ri.info;
    ri.form = OutForm::kCopy;
    ri.out_size = info.insn.length;
    ri.clobbers_flags = false;

    switch (info.insn.kind) {
        case InsnKind::kNormal:
            ri.form = OutForm::kCopy;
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
                    ri.out_size = DecSize(info.p67);
                    ri.clobbers_flags = true;
                    break;
                case 0xE3:  // JECXZ
                    ri.form = OutForm::kLoopTest;
                    ri.out_size = TestSize(info.p67);
                    ri.clobbers_flags = true;
                    break;
                case 0xE0:  // LOOPNE
                case 0xE1:  // LOOPE
                    // The counter uses lea (no flag writes), then jcxz keeps the original ZF
                    // as the condition.
                    ri.form = OutForm::kLoopLea;
                    ri.out_size = LeaSize(info.p67);
                    break;
                default:
                    return false;
            }
            break;
        default:
            return false;  // kUnsupported / kRipRelativeMem / kCompareBranch / ...
    }

    if (ri.out_size < info.insn.length) {
        return false;  // only growth is allowed
    }
    return true;
}

}  // namespace

bool FitsRel32(std::uint64_t next_pc, std::uint64_t target) {
    // Flat 32-bit space: when both addresses are within 4GB, the E9 displacement wrapped at
    // 2^32 necessarily lands on the same absolute address.
    // If either address exceeds 4GB it simply cannot be encoded (impossible in a real 32-bit
    // process).
    return target < kAddr32End && next_pc <= kAddr32End;
}

bool LoopFlagsProven(const InsnInfo* infos, std::size_t count, std::size_t index) {
    if (infos == nullptr || index >= count) {
        return false;
    }
    const auto path_dead = [infos, count](std::size_t begin) {
        for (std::size_t i = begin; i < count; ++i) {
            if (WritesAllFlags(infos[i])) {
                return true;
            }
            if (!IsFlagNeutral(infos[i])) {
                return false;
            }
        }
        return false;  // reached the end of the range without a covering write: whether flags
                       // are read after T+N is not visible
    };

    // 1. the fall-through successor must be inside the range and must not read flags before
    //    a "writes all flags" instruction.
    if (index + 1 >= count || !path_dead(index + 1)) {
        return false;
    }
    // 2. the branch target must also lie on an instruction boundary inside the range and
    //    satisfy the same condition.
    const std::uint64_t target = infos[index].insn.abs_target;
    for (std::size_t i = 0; i < count; ++i) {
        if (infos[i].insn.pc == target) {
            return path_dead(i);
        }
    }
    return false;
}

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

    // ---- The Pass 1 result must be a contiguous, complete, fully decoded instruction
    //      sequence ----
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
        return false;  // N must be exactly the length of the covered region
    }

    // ---- initial forms + flags liveness check ----
    for (std::size_t i = 0; i < plan.insns.size(); ++i) {
        RelocInsn& ri = plan.insns[i];
        if (!InitForm(ri)) {
            return false;
        }
        if (ri.clobbers_flags) {
            if (!LoopFlagsProven(infos, count, i)) {
                return false;  // cannot prove the flags are dead: reject, do not guess
            }
            plan.clobbers_flags = true;
        }
    }

    // ---- call $+5 (E8 00 00 00 00): the immediately following pop must be moved along ----
    for (std::size_t i = 0; i < plan.insns.size(); ++i) {
        if (plan.insns[i].info.is_call_next && i + 1 >= plan.insns.size()) {
            return false;
        }
    }

    // ---- targets inside the region: judged by the original addresses, independent of layout ----
    const std::uint64_t region_end = resume_pc;
    for (RelocInsn& ri : plan.insns) {
        if (ri.info.rel_len == 0) {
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
                return false;  // inside the region but not on an instruction boundary: cannot map
            }
            ri.branch_to_local = true;
        }
    }

    // ---- fixed-point loop: out-of-range forms are only promoted, never reshaped, so it
    //      necessarily converges ----
    bool converged = false;
    for (std::size_t round = 0; round <= count * 2 + 4; ++round) {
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
                        ri.form = OutForm::kJmpPushRet;
                        ri.out_size = 6;
                        changed = true;
                    }
                    break;
                case OutForm::kCallRel32:
                    if (!ri.branch_to_local && !FitsRel32(next, ri.in.abs_target)) {
                        // PUSH;RET would destroy the return-address semantics of CALL, so the
                        // pointer slot is the only option here.
                        ri.form = OutForm::kCallIndirect;
                        ri.out_size = Kept(ri.info, 6) + 6;
                        changed = true;
                    }
                    break;
                case OutForm::kJccRel32:
                case OutForm::kXbeginRel32:
                    // Jcc / XBEGIN have no longer form: if the target is out of reach the
                    // build fails (no hard-coded patch).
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

    // ---- final offsets ----
    std::uint32_t code_cursor = 0;
    for (RelocInsn& ri : plan.insns) {
        ri.out_offset = code_cursor;
        code_cursor += ri.out_size;
        if (ri.out_size < ri.in.length) {
            return false;
        }
    }

    // ---- tail jump back to T+N: E9 rel32 preferred, 6-byte PUSH imm32;RET if out of range ----
    const std::uint64_t tail_addr = tramp_pc + code_cursor;
    plan.tail_absolute = !FitsRel32(tail_addr + 5, resume_pc);
    const std::uint32_t tail_size = plan.tail_absolute ? 6u : 5u;
    plan.code_size = code_cursor + tail_size;

    // ---- target resolution (local targets map to offsets inside the trampoline) ----
    for (RelocInsn& ri : plan.insns) {
        if (ri.info.rel_len == 0) {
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

    // ---- pointer slots and fixups (32-bit slot width = 4 bytes) ----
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
    plan.pool_size = 4u * slot_count;
    plan.total_size = plan.code_size + plan.pool_size;

    for (RelocInsn& ri : plan.insns) {
        if (ri.form == OutForm::kCallIndirect) {
            // Slots live at the tail of the trampoline: a return address would land on the
            // tail jump-back instruction.
            FixupSlot slot{};
            slot.offset = plan.code_size + 4u * ri.pool_slot;
            slot.target = static_cast<std::uint32_t>(ri.target);
            plan.fixups.push_back(slot);
        }
    }
    if (plan.tail_absolute) {
        // 68 imm32 C3 occupies [code_size-6, code_size), the immediate starts at code_size-5.
        FixupSlot tail{};
        tail.offset = plan.code_size - 5u;
        tail.target = static_cast<std::uint32_t>(resume_pc);
        plan.fixups.push_back(tail);
    }

    *out = std::move(plan);
    return true;
}

}  // namespace x86
}  // namespace skihook
