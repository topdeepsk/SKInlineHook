// Pass 2 (layout): pick the output form for each instruction, accumulate offsets, choose
// scratch, and settle the tail jump back.
//
// Only one thing feeds back into sizes: a relative branch that "cannot reach" is promoted
// to an absolute form (which grows), plus the 4-byte alignment fix of the T32 absolute
// jump. Promotion only ever grows, so a monotonic-promotion fixpoint loop converges; the
// upper bound comes from the instruction count.
//
// IT block: every member is expanded as "inverted condition skips the body + the
// unconditional body", and the IT itself degenerates into a NOP.
// The expansion only happens inside the trampoline and does not affect N - N is fixed by
// the IT block boundary (the site layer already folded the whole block into the footprint).
#include "arch/arm/relocator/ir.h"

#include <cstring>

namespace skihook {
namespace arm {
namespace {

constexpr std::uint32_t kAllRegs = 0x7FFFu;  // r0..r14 (r15 is PC, not a scratch candidate)

std::uint32_t Bit(std::uint32_t reg) {
    return reg < 15 ? (1u << reg) : 0u;
}

struct RegAccess {
    std::uint32_t reads = 0;
    std::uint32_t writes = 0;
};

// Register access analysis: it only serves the scratch liveness decision.
// An unrecognized encoding returns "both read and write" (fail-closed); it is better to
// switch to another scratch or reject than to guess.
RegAccess AccessOfA32(std::uint32_t w) {
    const std::uint32_t rd = (w >> 12) & 0xFu;
    const std::uint32_t rn = (w >> 16) & 0xFu;
    const std::uint32_t rm = w & 0xFu;
    const bool load = ((w >> 20) & 1u) != 0;
    RegAccess a;
    switch ((w >> 25) & 0x7u) {
        case 0x5u:  // B / BL
            if (((w >> 24) & 1u) != 0) {
                a.writes |= Bit(14);
            }
            return a;
        case 0x4u: {  // LDM / STM
            a.reads |= Bit(rn);
            const std::uint32_t list = w & 0xFFFFu;
            for (std::uint32_t i = 0; i < 15; ++i) {
                if ((list & (1u << i)) != 0) {
                    (load ? a.writes : a.reads) |= Bit(i);
                }
            }
            return a;
        }
        case 0x6u:  // LDC / STC
            a.reads |= Bit(rn);
            return a;
        case 0x2u:  // LDR / STR (immediate)
        case 0x3u:  // LDR / STR (register)
            a.reads |= Bit(rn);
            if (((w >> 25) & 1u) != 0) {
                a.reads |= Bit(rm);
            }
            (load ? a.writes : a.reads) |= Bit(rd);
            return a;
        case 0x1u:  // data-processing immediate
            a.reads |= Bit(rn);
            a.writes |= Bit(rd);
            return a;
        case 0x7u:
            return RegAccess{kAllRegs, kAllRegs};
        default: {  // bits[27:25] = 000
            if (((w >> 23) & 0x1Fu) == 0x02u) {
                const std::uint32_t op = (w >> 4) & 0xFu;
                if (op == 0x1u || op == 0x3u) {  // BX / BLX
                    a.reads |= Bit(rm);
                    a.writes |= Bit(14);
                    return a;
                }
                return RegAccess{kAllRegs, kAllRegs};
            }
            if (((w >> 4) & 1u) != 0) {  // register shift / halfword access
                if (((w >> 7) & 1u) != 0) {
                    a.reads |= Bit(rn);
                    (load ? a.writes : a.reads) |= Bit(rd);
                    return a;
                }
                a.reads |= Bit(rn) | Bit(rm) | Bit((w >> 8) & 0xFu);
                a.writes |= Bit(rd);
                return a;
            }
            a.reads |= Bit(rn) | Bit(rm);
            a.writes |= Bit((w >> 16) & 0xFu);
            return a;
        }
    }
}

RegAccess AccessOfT32(std::uint32_t hw1, std::uint32_t hw2, std::uint32_t length) {
    RegAccess a;
    if (length == 4) {
        if ((hw1 & 0xF800u) == 0xF000u && (hw2 & 0x8000u) != 0) {  // B / BL / BLX / B<c>
            if ((hw2 & 0xD000u) == 0xD000u || (hw2 & 0xD000u) == 0xC000u) {
                a.writes |= Bit(14);  // BL / BLX write LR
            }
            return a;
        }
        if ((hw1 & 0xF800u) == 0xE800u && (hw1 & 0xFE00u) == 0xE800u) {  // LDM / STM
            const std::uint32_t rn = hw1 & 0xFu;
            const bool load = ((hw1 >> 4) & 1u) != 0;
            a.reads |= Bit(rn);
            for (std::uint32_t i = 0; i < 15; ++i) {
                if ((hw2 & (1u << i)) != 0) {
                    (load ? a.writes : a.reads) |= Bit(i);
                }
            }
            return a;
        }
        if ((hw1 & 0xFE00u) == 0xF800u || (hw1 & 0xFE00u) == 0xE800u) {  // single-reg / doubleword
            const std::uint32_t rn = hw1 & 0xFu;
            const std::uint32_t rt = hw2 >> 12;
            const bool load = ((hw1 >> 4) & 1u) != 0;
            a.reads |= Bit(rn);
            (load ? a.writes : a.reads) |= Bit(rt);
            if ((hw1 & 0xFE00u) == 0xF800u && ((hw1 >> 7) & 1u) == 0) {
                a.reads |= Bit(hw2 & 0xFu);  // register offset form
            }
            return a;
        }
        if ((hw1 & 0xFE00u) == 0xEA00u) {  // data processing (shifted register)
            a.reads |= Bit(hw1 & 0xFu) | Bit(hw2 & 0xFu);
            a.writes |= Bit((hw2 >> 8) & 0xFu);
            return a;
        }
        return RegAccess{kAllRegs, kAllRegs};
    }
    // 16-bit
    if ((hw1 & 0xF800u) == 0x4800u) {  // LDR (literal)
        a.writes |= Bit((hw1 >> 8) & 0x7u);
        return a;
    }
    if ((hw1 & 0xF800u) == 0xE000u || (hw1 & 0xF000u) == 0xD000u) {
        return a;  // B / B<c>
    }
    if ((hw1 & 0xF500u) == 0xB100u) {  // CBZ / CBNZ
        a.reads |= Bit(hw1 & 0x7u);
        return a;
    }
    if ((hw1 & 0xFF00u) == 0xBF00u) {
        return a;
    }
    const std::uint32_t rdn = (hw1 & 0x7u) | (((hw1 >> 7) & 1u) << 3);
    const std::uint32_t rm = (hw1 >> 3) & 0xFu;
    switch (hw1 >> 12) {
        case 0x4u:  // high-register operations
            a.reads |= Bit(rm);
            a.writes |= Bit(rdn);
            return a;
        case 0x5u: {  // LDR / STR (register)
            const std::uint32_t rn = (hw1 >> 3) & 0x7u;
            const std::uint32_t rt = hw1 & 0x7u;
            a.reads |= Bit(rn) | Bit((hw1 >> 6) & 0x7u);
            if (((hw1 >> 11) & 1u) != 0) {
                a.writes |= Bit(rt);
            } else {
                a.reads |= Bit(rt);
            }
            return a;
        }
        case 0x6u:  // LDR / STR (immediate)
        case 0x7u:
        case 0x8u: {
            const std::uint32_t rn = (hw1 >> 3) & 0x7u;
            const std::uint32_t rt = hw1 & 0x7u;
            a.reads |= Bit(rn);
            if ((hw1 & 0xF800u) == 0x6000u || (hw1 & 0xF800u) == 0x7000u || (hw1 & 0xF800u) == 0x8000u) {
                if ((hw1 & 0xF800u) == 0x8000u) {
                    a.writes |= Bit(rt);
                } else {
                    a.reads |= Bit(rt);
                }
            }
            return a;
        }
        case 0x9u:  // SP-relative
            if ((hw1 & 0x0800u) != 0) {
                a.writes |= Bit((hw1 >> 8) & 0x7u);
            } else {
                a.reads |= Bit((hw1 >> 8) & 0x7u);
            }
            return a;
        case 0xBu:  // PUSH / POP
            if ((hw1 & 0x0F00u) == 0x0C00u) {
                for (std::uint32_t i = 0; i < 8; ++i) {
                    if ((hw1 & (1u << i)) != 0) {
                        a.writes |= Bit(i);
                    }
                }
                if ((hw1 & 0x0100u) != 0) {
                    a.writes |= Bit(15);
                }
                return a;
            }
            for (std::uint32_t i = 0; i < 8; ++i) {
                if ((hw1 & (1u << i)) != 0) {
                    a.reads |= Bit(i);
                }
            }
            return a;
        case 0xCu:  // LDM / STM
            a.reads |= Bit((hw1 >> 8) & 0x7u);
            for (std::uint32_t i = 0; i < 8; ++i) {
                if ((hw1 & (1u << i)) != 0) {
                    if ((hw1 & 0x0800u) != 0) {
                        a.writes |= Bit(i);
                    } else {
                        a.reads |= Bit(i);
                    }
                }
            }
            return a;
        default:
            return RegAccess{kAllRegs, kAllRegs};
    }
}

RegAccess AccessOf(const InsnInfo& info) {
    if (info.mode == Mode::kA32) {
        return AccessOfA32(info.hw1);
    }
    return AccessOfT32(info.hw1, info.hw2, info.insn.length);
}

// ---- range checks ----

bool FitsA32Branch(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 8u));
    return delta >= -0x02000000LL && delta <= 0x01FFFFFCLL;
}

bool FitsA32BranchLinkExchange(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 8u));
    return (delta % 2 == 0) && delta >= -0x02000000LL && delta <= 0x01FFFFFELL;
}

bool FitsT32Branch16(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 2 == 0) && delta >= -2048 && delta <= 2046;
}

bool FitsT32Cond16(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 2 == 0) && delta >= -256 && delta <= 254;
}

bool FitsT32Cbz(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 2 == 0) && delta >= 0 && delta <= 126;
}

bool FitsT32Branch32(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 2 == 0) && delta >= -0x01000000LL && delta <= 0x00FFFFFELL;
}

bool FitsT32Cond32(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 2 == 0) && delta >= -0x00100000LL && delta <= 0x000FFFFELL;
}

bool FitsT32BranchLinkExchange(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    return (delta % 4 == 0) && delta >= -0x01000000LL && delta <= 0x00FFFFFCLL;
}

// Whether the literal can still stay PC-relative at the "new position".
bool LiteralInRange(const RelocInsn& ri, std::uint64_t addr) {
    const std::uint64_t base = (ri.info.mode == Mode::kA32) ? addr + 8u : ((addr + 4u) & ~3ull);
    const std::int64_t delta = static_cast<std::int64_t>(ri.info.insn.abs_target) - static_cast<std::int64_t>(base);
    const std::int64_t magnitude = delta < 0 ? -delta : delta;
    switch (ri.info.lit_form) {
        case LitForm::kA32Imm12:
        case LitForm::kT32Imm12:
            return magnitude <= 4095;
        case LitForm::kA32Imm4x2:
            return magnitude <= 255;
        case LitForm::kA32Imm8x4:
        case LitForm::kT32Imm8x4:
            return (magnitude % 4 == 0) && magnitude <= 1020;
        case LitForm::kT32Imm8x4T1:
            return delta >= 0 && (magnitude % 4 == 0) && magnitude <= 1020;
        case LitForm::kNone:
        default:
            return false;
    }
}

bool IsIndirectJump(const InsnInfo& info) {
    return info.family == Family::kTbb || (info.family == Family::kNormal && info.writes_pc);
}

// Output bytes of one instruction = base form + (inverted branch) + (the inverted
// condition prefix inside the IT block).
std::uint32_t OutSizeOf(const RelocInsn& ri) {
    std::uint32_t size = ri.body_size;
    if (ri.form == OutForm::kBranchCondAbs) {
        size += 2;
    }
    if (ri.it_prefix && !ri.it_last) {
        size += 2;
    }
    return size;
}

bool NeedsScratch(OutForm form, const InsnInfo& info) {
    switch (form) {
        case OutForm::kCallAbs:
            return true;
        case OutForm::kLiteralAbs:
        case OutForm::kTbbAbs:
            return true;
        case OutForm::kAdrAbs:
            return info.rd == 15;
        default:
            return false;
    }
}

}  // namespace

namespace {

// There are many failure paths, and clearing out by hand on each of them is bound to miss
// some; wrap it up: clear the whole plan on failure.
// This is not pedantry - `EmitPlan` only looks at the contents of plan, and a half-built
// plan would quietly emit bytes.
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
    const Mode mode = infos[0].mode;

    // ---- the Pass 1 result must be a contiguous, complete, already decoded instruction
    // sequence ----
    std::uint64_t cursor = plan.source_pc;
    plan.insns.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const InsnInfo& info = infos[i];
        if (info.insn.kind == InsnKind::kUnsupported || info.insn.length == 0 || info.mode != mode) {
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
        return false;  // N must be exactly the length of the covered range
    }

    // ---- IT block: expand as a whole, no indirect branch allowed inside ----
    for (std::size_t i = 0; i < plan.insns.size(); ++i) {
        const InsnInfo& info = plan.insns[i].info;
        if (info.family != Family::kItBlock) {
            continue;
        }
        const std::size_t members = info.it_count;
        if (members == 0 || i + members >= plan.insns.size()) {
            return false;  // IT block not fully in the footprint: the site layer should have folded it
        }
        for (std::size_t k = 0; k < members; ++k) {
            const InsnInfo& member = plan.insns[i + 1 + k].info;
            if (member.family == Family::kItBlock || IsIndirectJump(member)) {
                return false;  // : an indirect branch inside the block / a nested IT is always rejected
            }
            plan.insns[i + 1 + k].it_prefix = true;
            plan.insns[i + 1 + k].it_cond = info.it_cond[k];
            plan.insns[i + 1 + k].it_last = (k + 1 == members);
        }
        i += members;
    }

    // ---- targets inside the region: judged by the original address, independent of the
    // layout ----
    for (RelocInsn& ri : plan.insns) {
        const Family family = ri.info.family;
        if (family != Family::kBranch && family != Family::kBranchLink && family != Family::kBranchCond) {
            continue;
        }
        const std::uint64_t target = ri.info.insn.abs_target;
        if (target < plan.source_pc || target >= resume_pc) {
            continue;
        }
        bool at_boundary = false;
        for (const RelocInsn& candidate : plan.insns) {
            if (candidate.in.pc == target) {
                at_boundary = true;
                break;
            }
        }
        if (!at_boundary) {
            return false;
        }
        ri.branch_to_local = true;
    }
    if (!options.tramp_known) {
        for (const RelocInsn& ri : plan.insns) {
            if (ri.branch_to_local) {
                return false;
            }
        }
    }

    // ---- initial forms (take the shortest form in each family) ----
    for (RelocInsn& ri : plan.insns) {
        const InsnInfo& info = ri.info;
        switch (info.family) {
            case Family::kNormal:
                ri.form = OutForm::kCopy;
                ri.body_size = info.insn.length;
                break;
            case Family::kItBlock:
                ri.form = OutForm::kCopy;  // degenerates into a NOP, see EmitBody
                ri.body_size = info.insn.length;
                break;
            case Family::kBranch:
                ri.form = OutForm::kBranchRel;
                ri.body_size = info.insn.length;
                break;
            case Family::kBranchLink:
                ri.form = OutForm::kBranchRel;
                ri.body_size = info.insn.length;
                break;
            case Family::kBranchCond:
                ri.form = OutForm::kBranchRel;
                ri.body_size = info.insn.length;
                break;
            case Family::kLoadLiteral:
                ri.form = OutForm::kLiteralRel;
                ri.body_size = info.insn.length;
                break;
            case Family::kAdr:
                ri.form = OutForm::kAdrAbs;
                ri.body_size = (mode == Mode::kA32) ? 8u : (info.rd == 15 ? 10u : 8u);
                break;
            case Family::kTbb:
                ri.form = OutForm::kTbbAbs;
                ri.body_size = 12;
                break;
            default:
                return false;
        }
    }

    // The A32 literal family has no 8-byte "re-base" way out (see the implementation notes
    // in docs), so anything out of range can only be rejected;
    // T32 has the 12-byte MOVW/MOVT form, so start with the literal re-encoding and
    // promote only when it does not reach.
    for (RelocInsn& ri : plan.insns) {
        if (ri.info.family == Family::kLoadLiteral && mode == Mode::kA32) {
            if (!LiteralInRange(ri, tramp_pc)) {
                return false;
            }
        }
    }

    // ---- fixpoint loop: forms only promote monotonically, so it always converges ----
    const std::size_t max_rounds = count * 6 + 8;
    bool converged = false;
    for (std::size_t round = 0; round < max_rounds; ++round) {
        std::uint32_t offset = 0;
        for (RelocInsn& ri : plan.insns) {
            ri.out_offset = offset;
            ri.out_size = OutSizeOf(ri);
            offset += ri.out_size;
        }

        bool changed = false;
        for (RelocInsn& ri : plan.insns) {
            const std::uint64_t addr = tramp_pc + ri.out_offset + ((ri.it_prefix && !ri.it_last) ? 2u : 0u);
            const std::uint64_t target = ri.branch_to_local ? 0u : ri.info.insn.abs_target;
            const bool reachable_hint = ri.branch_to_local || options.tramp_known;

            switch (ri.form) {
                case OutForm::kBranchRel: {
                    // In-region targets are already mapped into the trampoline; an
                    // out-of-region target can only be re-computed as a relative branch
                    // when the trampoline address is known.
                    const bool reachable = reachable_hint && (ri.branch_to_local || options.tramp_known);
                    bool fits = false;
                    if (!reachable) {
                        fits = false;
                    } else if (mode == Mode::kA32) {
                        fits = ri.info.cond == 0xFu ? FitsA32BranchLinkExchange(addr, target)
                                                    : FitsA32Branch(addr, target);
                    } else if (ri.info.family == Family::kBranchCond) {
                        if (ri.body_size == 2) {
                            // CBZ / CBNZ only have a forward 7-bit offset; the other
                            // conditional branches are +/-256.
                            const bool is_cbz = (ri.info.hw1 & 0xF500u) == 0xB100u;
                            fits = is_cbz ? FitsT32Cbz(addr, target) : FitsT32Cond16(addr, target);
                        } else {
                            fits = FitsT32Cond32(addr, target);
                        }
                    } else if (ri.info.family == Family::kBranchLink) {
                        fits = ri.info.thumb_target ? FitsT32Branch32(addr, target)
                                                    : FitsT32BranchLinkExchange(addr, target);
                    } else if (ri.body_size == 2) {
                        fits = FitsT32Branch16(addr, target);
                    } else {
                        fits = FitsT32Branch32(addr, target);
                    }
                    if (!fits) {
                        if (mode == Mode::kA32) {
                            ri.form = ri.info.family == Family::kBranchLink ? OutForm::kCallAbs : OutForm::kBranchAbs;
                            ri.body_size = ri.form == OutForm::kCallAbs ? 12u : 8u;
                        } else if (ri.info.family == Family::kBranchCond) {
                            ri.form = OutForm::kBranchCondAbs;
                            ri.body_size = T32AbsJumpSize(addr + 2u);
                        } else if (ri.info.family == Family::kBranchLink) {
                            ri.form = OutForm::kCallAbs;
                            ri.body_size = 10;
                        } else if (ri.body_size == 2) {
                            ri.form = OutForm::kBranchRel;  // B -> B.W
                            ri.body_size = 4;
                        } else {
                            ri.form = OutForm::kBranchAbs;
                            ri.body_size = T32AbsJumpSize(addr);
                        }
                        changed = true;
                    }
                    break;
                }
                case OutForm::kBranchAbs: {
                    if (mode == Mode::kT32) {
                        const std::uint32_t want = T32AbsJumpSize(addr);
                        if (want != ri.body_size) {
                            ri.body_size = want;
                            changed = true;
                        }
                    }
                    ri.target_thumb = mode == Mode::kT32 && ri.info.thumb_target;
                    break;
                }
                case OutForm::kBranchCondAbs: {
                    const std::uint32_t want = T32AbsJumpSize(addr + 2u);
                    if (want != ri.body_size) {
                        ri.body_size = want;
                        changed = true;
                    }
                    ri.target_thumb = true;
                    break;
                }
                case OutForm::kLiteralRel:
                    if (!LiteralInRange(ri, addr)) {
                        if (mode == Mode::kA32) {
                            return false;
                        }
                        ri.form = OutForm::kLiteralAbs;
                        ri.body_size = 12;
                        changed = true;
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

    // ---- target resolution (in-region targets are mapped to a trampoline offset) ----
    for (RelocInsn& ri : plan.insns) {
        if (!ri.branch_to_local) {
            ri.target = ri.info.insn.abs_target;
            ri.target_thumb = ri.info.thumb_target;
            continue;
        }
        bool mapped = false;
        for (const RelocInsn& candidate : plan.insns) {
            if (candidate.in.pc != ri.info.insn.abs_target) {
                continue;
            }
            // An in-region branch must land on the start of the member body (skipping the
            // inverted branch produced by the expansion).
            const std::uint32_t prefix = (candidate.it_prefix && !candidate.it_last) ? 2u : 0u;
            ri.target = tramp_pc + candidate.out_offset + prefix;
            mapped = true;
            break;
        }
        if (!mapped) {
            return false;
        }
        ri.target_thumb = ri.info.thumb_target;
    }

    std::uint32_t code_cursor = 0;
    for (RelocInsn& ri : plan.insns) {
        ri.out_offset = code_cursor;
        ri.out_size = OutSizeOf(ri);
        code_cursor += ri.out_size;
        if (ri.out_size < ri.in.length) {
            return false;  // : growth only is allowed
        }
    }

    // ---- scratch: r12 by default, r3 when that conflicts, reject when both conflict ----
    for (RelocInsn& ri : plan.insns) {
        if (!NeedsScratch(ri.form, ri.info)) {
            continue;
        }
        const std::uint32_t pos = ri.out_offset;
        bool chosen = false;
        for (std::uint8_t candidate : {kScratchR12, kScratchR3}) {
            // Rule-side permission: bitmap 0 = the architecture default set, otherwise the
            // bit number must be set.
            if (options.scratch_mask != 0 && (options.scratch_mask & (1u << candidate)) == 0) {
                continue;
            }
            bool redefined = false;
            bool wrote_before = false;
            bool usable = true;
            for (const RelocInsn& other : plan.insns) {
                const RegAccess access = AccessOf(other.info);
                if (other.out_offset < pos) {
                    wrote_before = wrote_before || ((access.writes >> candidate) & 1u) != 0;
                    continue;
                }
                if (!redefined && ((access.reads >> candidate) & 1u) != 0) {
                    usable = false;
                    break;
                }
                if (((access.writes >> candidate) & 1u) != 0) {
                    redefined = true;
                }
            }
            if (usable && (redefined || !wrote_before)) {
                ri.scratch = candidate;
                chosen = true;
                break;
            }
        }
        if (!chosen) {
            return false;
        }
    }

    // ---- tail jump back to T+N ----
    if (mode == Mode::kA32) {
        plan.tail_size = 8;
        plan.tail_scratch = 0;
    } else {
        plan.tail_size = T32AbsJumpSize(tramp_pc + code_cursor);
        plan.tail_scratch = 0;
    }

    plan.code_size = code_cursor + plan.tail_size;
    plan.total_size = plan.code_size;

    // ---- fixup: inline .word and the tail jump back ----
    for (RelocInsn& ri : plan.insns) {
        const bool has_word =
            (mode == Mode::kA32 && (ri.form == OutForm::kBranchAbs || ri.form == OutForm::kAdrAbs)) ||
            (mode == Mode::kT32 && (ri.form == OutForm::kBranchAbs || ri.form == OutForm::kBranchCondAbs));
        if (!has_word) {
            continue;
        }
        ri.needs_fixup = true;
        ri.fixup.offset = ri.out_offset + ri.out_size - 4u;
        // The T32 absolute jump writes the Thumb state bit (bit0) into the literal, so the
        // back-filled value must match the emitted one.
        const bool thumb_word =
            mode == Mode::kT32 && (ri.form == OutForm::kBranchAbs || ri.form == OutForm::kBranchCondAbs);
        ri.fixup.target = (thumb_word && ri.target_thumb) ? (ri.target | 1u) : ri.target;
        plan.fixups.push_back(ri.fixup);
    }
    {
        FixupSlot tail{};
        tail.offset = plan.code_size - 4u;
        tail.target = mode == Mode::kA32 ? resume_pc : (resume_pc | 1u);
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
        *out = RelocPlan{};  // failure must not leave a half-built plan
        return false;
    }
    return true;
}

}  // namespace arm
}  // namespace skihook
