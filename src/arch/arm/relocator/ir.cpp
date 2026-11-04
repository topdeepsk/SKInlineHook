// Pass 3 (emit + back-fill): turn the IR into bytes.
#include "arch/arm/relocator/ir.h"

#include <cstring>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm {
namespace {

constexpr std::uint16_t kNopT32 = 0xBF00u;

void Put16(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
}

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

// ---------------- A32 ----------------

std::uint32_t A32Branch(std::uint32_t word, std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 8u));
    return (word & 0xFF000000u) | static_cast<std::uint32_t>((delta >> 2) & 0x00FFFFFFu);
}

// BLX (immediate): the H bit is bit1 of the offset, imm24 is offset[25:2].
std::uint32_t A32BranchLinkExchange(std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 8u));
    const std::uint32_t imm24 = static_cast<std::uint32_t>((delta >> 2) & 0x00FFFFFFu);
    const std::uint32_t h = static_cast<std::uint32_t>((delta >> 1) & 1u);
    return 0xFA000000u | (h << 24) | imm24;
}

void A32MovWide(std::uint8_t* dst, std::uint32_t cond, std::uint8_t rd, std::uint32_t value) {
    const std::uint32_t prefix = cond << 28;
    const std::uint32_t rd_field = static_cast<std::uint32_t>(rd) << 12;
    const std::uint32_t low = value & 0xFFFFu;
    const std::uint32_t high = (value >> 16) & 0xFFFFu;
    Put32(dst, prefix | 0x03000000u | (((low >> 12) & 0xFu) << 16) | rd_field | (low & 0xFFFu));
    Put32(dst + 4, prefix | 0x03400000u | (((high >> 12) & 0xFu) << 16) | rd_field | (high & 0xFFFu));
}

// `LDR<c> Rt, [PC, #-4]` + `.word`: PC reads as insn+8, so this picks up the word right
// after it.
void A32LoadPcRelative(std::uint8_t* dst, std::uint32_t cond, std::uint8_t rt, std::uint32_t value) {
    Put32(dst, (cond << 28) | 0x051F0004u | (static_cast<std::uint32_t>(rt) << 12));
    Put32(dst + 4, value);
}

// ---------------- T32 ----------------

void T32MovWide(std::uint8_t* dst, std::uint8_t rd, std::uint32_t value) {
    const std::uint32_t low = value & 0xFFFFu;
    const std::uint32_t high = (value >> 16) & 0xFFFFu;
    const std::uint32_t rd_field = static_cast<std::uint32_t>(rd) << 8;
    Put16(dst, 0xF240u | (((low >> 11) & 1u) << 10) | ((low >> 12) & 0xFu));
    Put16(dst + 2, (((low >> 8) & 0x7u) << 12) | rd_field | (low & 0xFFu));
    Put16(dst + 4, 0xF2C0u | (((high >> 11) & 1u) << 10) | ((high >> 12) & 0xFu));
    Put16(dst + 6, (((high >> 8) & 0x7u) << 12) | rd_field | (high & 0xFFu));
}

// B.W (T4) / BL / BLX imm: 25-bit offset.
void T32BranchWide(std::uint8_t* dst, std::uint32_t hw2_base, std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    const std::uint32_t imm = static_cast<std::uint32_t>(delta) & 0x01FFFFFFu;
    const std::uint32_t s = (imm >> 24) & 1u;
    // I1 = NOT(J1 EOR S), I2 = NOT(J2 EOR S): when S = 1 the J bits must flip as well.
    const std::uint32_t j1 = (((imm >> 23) & 1u) ^ s) ^ 1u;
    const std::uint32_t j2 = (((imm >> 22) & 1u) ^ s) ^ 1u;
    Put16(dst, 0xF000u | (s << 10) | ((imm >> 12) & 0x3FFu));
    Put16(dst + 2, hw2_base | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FFu));
}

// B<c>.W (T3): 21-bit offset (S:J2:J1:imm6:imm11:0), the condition is in bits[9:6] of
// hw1.
void T32BranchCondWide(std::uint8_t* dst, std::uint32_t cond, std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    const std::uint32_t imm = static_cast<std::uint32_t>(delta) & 0x001FFFFFu;
    const std::uint32_t s = (imm >> 20) & 1u;
    const std::uint32_t j2 = (imm >> 19) & 1u;
    const std::uint32_t j1 = (imm >> 18) & 1u;
    Put16(dst, 0xF000u | (s << 10) | (cond << 6) | ((imm >> 12) & 0x3Fu));
    Put16(dst + 2, 0x8000u | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FFu));
}

// CBZ / CBNZ: the condition is not a condition code but bit11 of hw1 (0 = branch on zero,
// 1 = branch on non-zero).
void T32CompareBranch(std::uint8_t* dst, std::uint32_t hw1, bool invert, std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    std::uint32_t op = (hw1 >> 11) & 1u;
    if (invert) {
        op ^= 1u;
    }
    const std::int64_t magnitude = delta < 0 ? -delta : delta;
    const std::uint32_t imm = static_cast<std::uint32_t>((magnitude >> 1) & 0x3Fu);
    Put16(dst, 0xB100u | (op << 11) | (((imm >> 5) & 1u) << 9) | ((imm & 0x1Fu) << 3) | (hw1 & 0x7u));
}

void T32BranchCond(std::uint8_t* dst, std::uint32_t cond, std::uint64_t addr, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (addr + 4u));
    Put16(dst, 0xD000u | (cond << 8) | (static_cast<std::uint32_t>(delta >> 1) & 0xFFu));
}

void T32AbsJump(std::uint8_t* dst, std::uint64_t addr, std::uint64_t target) {
    std::uint32_t offset = 0;
    if (addr % 4u != 0) {
        Put16(dst, kNopT32);  // LDR.W cannot use #2, so shift the instruction to 4-byte alignment
        offset = 2;
    }
    Put16(dst + offset, 0xF8DFu);
    Put16(dst + offset + 2, 0xF000u);
    Put32(dst + offset + 4, static_cast<std::uint32_t>(target));
}

// Literal re-encoding: only the U bit and the immediate field change, every other bit is
// kept as it was.
void RelocateLiteral(const RelocInsn& ri, std::uint64_t addr, std::uint8_t* dst) {
    const std::int64_t base = (ri.info.mode == Mode::kA32) ? static_cast<std::int64_t>(addr + 8u)
                                                           : static_cast<std::int64_t>((addr + 4u) & ~3ull);
    const std::int64_t delta = static_cast<std::int64_t>(ri.target) - base;
    const std::uint32_t magnitude = static_cast<std::uint32_t>(delta < 0 ? -delta : delta);
    const std::uint32_t u = delta < 0 ? 0u : 1u;
    std::uint32_t w1 = ri.info.hw1;
    std::uint32_t w2 = ri.info.hw2;
    switch (ri.info.lit_form) {
        case LitForm::kA32Imm12:
            w1 = ((w1 & ~0x00800000u) | (u << 23)) & ~0x00000FFFu;
            Put32(dst, w1 | magnitude);
            break;
        case LitForm::kA32Imm4x2:
            w1 = ((w1 & ~0x00800000u) | (u << 23)) & ~0x00000F0Fu;
            Put32(dst, w1 | ((magnitude & 0xF0u) << 4) | (magnitude & 0x0Fu));
            break;
        case LitForm::kA32Imm8x4:
            w1 = ((w1 & ~0x00800000u) | (u << 23)) & ~0x000000FFu;
            Put32(dst, w1 | ((magnitude / 4u) & 0xFFu));
            break;
        case LitForm::kT32Imm12:
            w1 = ((w1 & ~0x00000080u) | (u << 7));
            w2 = (w2 & ~0x00000FFFu) | magnitude;
            Put16(dst, w1);
            Put16(dst + 2, w2);
            break;
        case LitForm::kT32Imm8x4:
            w1 = ((w1 & ~0x00000080u) | (u << 7));
            w2 = (w2 & ~0x000000FFu) | ((magnitude / 4u) & 0xFFu);
            Put16(dst, w1);
            Put16(dst + 2, w2);
            break;
        case LitForm::kT32Imm8x4T1:
            Put16(dst, (w1 & ~0x000000FFu) | ((magnitude / 4u) & 0xFFu));
            break;
        case LitForm::kNone:
        default:
            break;
    }
}

// The T32 "re-based" literal: MOVW/MOVT into scratch + the original instruction with
// scratch as base and offset 0.
void EmitLiteralViaScratch(const RelocInsn& ri, std::uint8_t* dst) {
    T32MovWide(dst, ri.scratch, static_cast<std::uint32_t>(ri.target));
    std::uint8_t* body = dst + 8;
    if (ri.info.lit_form == LitForm::kT32Imm8x4T1) {
        // The 16-bit LDR (literal) has no base register field, so rewrite it into the
        // equivalent 32-bit `LDR.W Rt,[rS]`.
        Put16(body, 0xF8D0u | ri.scratch);
        Put16(body + 2, static_cast<std::uint32_t>(ri.info.rt) << 12);
        return;
    }
    std::uint32_t w1 = ((ri.info.hw1 & ~0x0000000Fu) | ri.scratch) | 0x80u;
    const std::uint32_t keep = (ri.info.lit_form == LitForm::kT32Imm12) ? 0xF000u : 0xFF00u;
    Put16(body, w1);
    Put16(body + 2, ri.info.hw2 & keep);
}

void EmitBody(const RelocInsn& ri, std::uint64_t addr, std::uint8_t* dst) {
    if (ri.info.mode == Mode::kA32) {
        switch (ri.form) {
            case OutForm::kCopy:
                if (ri.info.family == Family::kItBlock) {
                    Put16(dst, kNopT32);  // IT expanded as a whole; only a side-effect-free NOP stays
                    return;
                }
                std::memcpy(dst, ri.in.raw, ri.in.length);
                return;
            case OutForm::kBranchRel:
                if (ri.info.cond == 0xFu) {
                    Put32(dst, A32BranchLinkExchange(addr, ri.target | (ri.target_thumb ? 1u : 0u)));
                } else {
                    Put32(dst, A32Branch(ri.info.hw1, addr, ri.target));
                }
                return;
            case OutForm::kBranchAbs:
                Put32(dst, (static_cast<std::uint32_t>(ri.info.cond) << 28) | 0x051FF004u);
                Put32(dst + 4, static_cast<std::uint32_t>(ri.target));
                return;
            case OutForm::kCallAbs:
                A32MovWide(dst, ri.info.cond, 12, static_cast<std::uint32_t>(ri.target | (ri.target_thumb ? 1u : 0u)));
                Put32(dst + 8, (static_cast<std::uint32_t>(ri.info.cond) << 28) | 0x012FFF30u | 12u);
                return;
            case OutForm::kAdrAbs:
                A32LoadPcRelative(dst, ri.info.cond, ri.info.rd, static_cast<std::uint32_t>(ri.target));
                return;
            case OutForm::kLiteralRel:
                RelocateLiteral(ri, addr, dst);
                return;
            default:
                return;
        }
    }

    switch (ri.form) {
        case OutForm::kCopy:
            if (ri.info.family == Family::kItBlock) {
                Put16(dst, kNopT32);
                return;
            }
            std::memcpy(dst, ri.in.raw, ri.in.length);
            return;
        case OutForm::kBranchRel:
            if (ri.info.family == Family::kBranchLink) {
                T32BranchWide(dst, ri.info.thumb_target ? 0xD000u : 0xC000u, addr,
                              ri.target | (ri.target_thumb ? 1u : 0u));
            } else if (ri.info.family == Family::kBranchCond) {
                if (ri.body_size == 2 && (ri.info.hw1 & 0xF500u) == 0xB100u) {
                    T32CompareBranch(dst, ri.info.hw1, false, addr, ri.target);
                } else if (ri.body_size == 2) {
                    T32BranchCond(dst, ri.info.cond, addr, ri.target);
                } else {
                    T32BranchCondWide(dst, ri.info.cond, addr, ri.target);
                }
            } else if (ri.body_size == 2) {
                const std::int64_t delta = static_cast<std::int64_t>(ri.target - (addr + 4u));
                Put16(dst, 0xE000u | (static_cast<std::uint32_t>(delta >> 1) & 0x7FFu));
            } else {
                T32BranchWide(dst, 0x9000u, addr, ri.target);
            }
            return;
        case OutForm::kBranchAbs:
            T32AbsJump(dst, addr, ri.target | (ri.target_thumb ? 1u : 0u));
            return;
        case OutForm::kBranchCondAbs:
            // The inverted conditional branch skips the whole body, then the absolute jump
            // lands.
            if ((ri.info.hw1 & 0xF500u) == 0xB100u) {
                T32CompareBranch(dst, ri.info.hw1, true, addr, addr + 2u + ri.body_size);
            } else {
                T32BranchCond(dst, static_cast<std::uint32_t>(ri.info.cond) ^ 1u, addr, addr + 2u + ri.body_size);
            }
            T32AbsJump(dst + 2, addr + 2u, ri.target | (ri.target_thumb ? 1u : 0u));
            return;
        case OutForm::kCallAbs:
            T32MovWide(dst, 12, static_cast<std::uint32_t>(ri.target | (ri.target_thumb ? 1u : 0u)));
            Put16(dst + 8, 0x4780u | (12u << 3));
            return;
        case OutForm::kAdrAbs:
            if (ri.info.rd == 15) {  // CMP Rn, PC: scratch + a 16-bit compare
                T32MovWide(dst, ri.scratch, static_cast<std::uint32_t>(ri.target));
                Put16(dst + 8, 0x4500u | (static_cast<std::uint32_t>(ri.scratch) << 3) | ri.info.rt);
            } else {
                T32MovWide(dst, ri.info.rd, static_cast<std::uint32_t>(ri.target));
            }
            return;
        case OutForm::kLiteralRel:
            RelocateLiteral(ri, addr, dst);
            return;
        case OutForm::kLiteralAbs:
            EmitLiteralViaScratch(ri, dst);
            return;
        case OutForm::kTbbAbs:
            T32MovWide(dst, ri.scratch, static_cast<std::uint32_t>(ri.target));
            Put16(dst + 8, (ri.info.hw1 & 0xFFF0u) | ri.scratch);
            Put16(dst + 10, 0xF000u | (((ri.info.hw2 >> 4) & 1u) << 4) | (ri.info.hw2 & 0xFu));
            return;
        default:
            return;
    }
}

}  // namespace

bool EmitAbsoluteJump(Mode mode, std::uint64_t from, std::uint64_t to, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    if (mode == Mode::kA32) {
        std::uint8_t bytes[8] = {};
        Put32(bytes, 0xE51FF004u);
        Put32(bytes + 4, static_cast<std::uint32_t>(to));
        return out->Append(bytes, 8);
    }
    std::uint8_t bytes[10] = {};
    T32AbsJump(bytes, from, to);
    return out->Append(bytes, T32AbsJumpSize(from));
}

bool EmitPlan(const RelocPlan& plan, CodeBuffer* out) {
    if (out == nullptr || plan.total_size == 0 || plan.insns.empty()) {
        return false;
    }
    const Mode mode = plan.insns[0].info.mode;
    std::vector<std::uint8_t> bytes(plan.total_size, 0u);

    for (const RelocInsn& ri : plan.insns) {
        std::uint8_t* dst = bytes.data() + ri.out_offset;
        std::uint64_t addr = plan.tramp_pc + ri.out_offset;
        if (ri.it_prefix && !ri.it_last) {
            // IT block member expansion: skip the body when the condition fails; the last
            // member of the block needs no prefix.
            T32BranchCond(dst, static_cast<std::uint32_t>(ri.it_cond) ^ 1u, addr, addr + 2u + ri.body_size);
            dst += 2;
            addr += 2;
        }
        EmitBody(ri, addr, dst);
    }

    // Tail jump back to T+N.
    std::uint8_t* tail = bytes.data() + plan.code_size - plan.tail_size;
    if (mode == Mode::kA32) {
        Put32(tail, 0xE51FF004u);
        Put32(tail + 4, static_cast<std::uint32_t>(plan.resume_pc));
    } else {
        T32AbsJump(tail, plan.tramp_pc + plan.code_size - plan.tail_size, plan.resume_pc | 1u);
    }

    // Self-check: every fixup slot must hold exactly the expected address.
    for (const FixupSlot& slot : plan.fixups) {
        if (static_cast<std::size_t>(slot.offset) + 4 > bytes.size()) {
            return false;
        }
        std::uint32_t actual = 0;
        std::memcpy(&actual, bytes.data() + slot.offset, 4);
        if (actual != static_cast<std::uint32_t>(slot.target)) {
            return false;
        }
    }
    return out->Append(bytes.data(), bytes.size());
}

}  // namespace arm
}  // namespace skihook
