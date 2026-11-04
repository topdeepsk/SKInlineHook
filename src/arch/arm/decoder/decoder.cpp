// ARM32 decoding implementation.
//
// The order is fixed: read the halfword to decide the length -> branch into the A32 or
// T32 classifier according to the execution state -> extract the fields -> compute the
// absolute target -> assign the family.
// Every PC-relative target takes its base from the instruction itself: A32 = insn+8,
// T32 = Align(insn+4, 4).
#include "arch/arm/decoder/decoder.h"

#include <cstring>

namespace skihook {
namespace arm {
namespace {

thread_local Mode g_site_mode = Mode::kA32;

std::uint16_t ReadHw(const std::uint8_t* p) {
    return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8));
}

std::uint32_t ReadWord(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

// Take the low `bits` bits and sign-extend them as two's complement.
std::int64_t SignExtend(std::uint32_t value, std::uint32_t bits) {
    const std::uint32_t sign = 1u << (bits - 1);
    const std::uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    const std::uint32_t truncated = value & mask;
    const std::int32_t signed_value = static_cast<std::int32_t>(truncated ^ sign) - static_cast<std::int32_t>(sign);
    return static_cast<std::int64_t>(signed_value);
}

bool AddNoWrap(std::uint64_t base, std::int64_t delta, std::uint64_t* out) {
    if (delta >= 0) {
        const std::uint64_t positive = static_cast<std::uint64_t>(delta);
        if (base > UINT64_MAX - positive) {
            return false;
        }
        *out = base + positive;
        return true;
    }
    const std::uint64_t magnitude = static_cast<std::uint64_t>(-(delta + 1)) + 1u;
    if (base < magnitude) {
        return false;
    }
    *out = base - magnitude;
    return true;
}

// PC value base for T32: Align(insn + 4, 4) (used whenever PC is read as data:
// LDR literal / ADR / TBB).
std::uint64_t T32PcValue(std::uint64_t pc) {
    return (pc + 4u) & ~static_cast<std::uint64_t>(3u);
}

// The offset base of a T32 branch is PC = insn + 4.
// The branch instruction itself may sit at an address that is 2 mod 4, in which case the
// two differ by 2 bytes.
std::uint64_t T32BranchBase(std::uint64_t pc) {
    return pc + 4u;
}

// PC value base for A32: insn + 8.
std::uint64_t A32PcValue(std::uint64_t pc) {
    return pc + 8u;
}

// Evaluate the A32 shifter.
std::uint32_t ShiftValue(std::uint32_t value, std::uint32_t type, std::uint32_t amount) {
    switch (type) {
        case 0:  // LSL
            return amount == 0 ? value : static_cast<std::uint32_t>(value << amount);
        case 1:  // LSR
            return amount == 0 ? 0u : static_cast<std::uint32_t>(value >> amount);
        case 2:  // ASR (amount = 0 means ASR #32, the result is the sign bit smeared out)
            if (amount == 0) {
                return (value & 0x80000000u) != 0 ? 0xFFFFFFFFu : 0u;
            }
            return static_cast<std::uint32_t>(static_cast<std::int32_t>(value) >> amount);
        default:  // ROR
            return amount == 0 ? value : static_cast<std::uint32_t>((value >> amount) | (value << (32u - amount)));
    }
}

// ---------------------------------------------------------------------------
// A32
// ---------------------------------------------------------------------------

// The "reads PC" form of a data-processing immediate (bit25 = 1): only ADD / SUB that
// fold to a constant are supported.
bool A32DataImmediate(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    const std::uint32_t opcode = (w >> 21) & 0xFu;
    const std::uint32_t rn = (w >> 16) & 0xFu;
    const std::uint32_t rd = (w >> 12) & 0xFu;
    const std::uint32_t imm8 = w & 0xFFu;
    const std::uint32_t rot = ((w >> 8) & 0xFu) * 2u;
    const std::uint32_t imm = (rot == 0) ? imm8 : static_cast<std::uint32_t>((imm8 >> rot) | (imm8 << (32u - rot)));
    const bool writes_pc = rd == 15;

    if (rn != 15) {
        // Does not read PC: writing PC here is a control transfer (MOV PC,#imm and the
        // like), so copy as-is.
        if (writes_pc) {
            out->insn.kind = InsnKind::kBranch;
            out->writes_pc = true;
        }
        return true;
    }
    if (writes_pc) {
        return false;  // reads and writes PC at the same time
    }
    // Only the immediate forms of ADD / SUB are supported (A32 ADR is just an ADD/SUB
    // pseudo-instruction).
    // Other PC-reading operations (CMP r0, PC etc.) would have to materialize pc8 into a
    // scratch register first and then compute, which exceeds the 8 bytes of this family,
    // so they are rejected.
    if (opcode != 0x4u && opcode != 0x2u) {
        return false;
    }
    const std::int64_t delta = (opcode == 0x4u) ? static_cast<std::int64_t>(imm) : -static_cast<std::int64_t>(imm);
    std::uint64_t value = 0;
    if (!AddNoWrap(pc8, delta, &value)) {
        return false;
    }
    out->family = Family::kAdr;
    out->insn.kind = InsnKind::kPcRelativeAddr;
    out->insn.abs_target = value;
    out->rd = static_cast<std::uint8_t>(rd);
    return true;
}

// Data-processing register (bit25 = 0, bit4 = 0): only MOV Rd, PC (optionally with an
// immediate shift) folding to a constant is supported.
bool A32DataRegister(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    const std::uint32_t opcode = (w >> 21) & 0xFu;
    const std::uint32_t rn = (w >> 16) & 0xFu;
    const std::uint32_t rd = (w >> 12) & 0xFu;
    const std::uint32_t rm = w & 0xFu;
    const bool writes_pc = rd == 15;

    if (rn != 15 && rm != 15) {
        if (writes_pc) {
            out->insn.kind = InsnKind::kBranch;  // MOV PC, Rm / ADD PC, ...: control transfer, copy as-is
            out->writes_pc = true;
        }
        return true;
    }
    // The Rn field of MRS / MSR is a reserved bit or a mask (always 1111 in the encoding),
    // not a "read PC".
    if (rn == 15 && (opcode == 0x0u || opcode == 0x1u) && ((w >> 4) & 1u) == 0) {
        return true;
    }
    if (writes_pc) {
        return false;  // reads and writes PC at the same time
    }
    if (rn == 15 || opcode != 0xDu || ((w >> 4) & 1u) != 0) {
        return false;  // ADD Rd, PC, Rm (value depends on a runtime register) / register-shifted form
    }
    const std::uint32_t type = (w >> 5) & 0x3u;
    const std::uint32_t amount = (w >> 7) & 0x1Fu;
    if (type == 3u && amount == 0) {
        return false;  // RRX depends on the C flag
    }
    out->family = Family::kAdr;
    out->insn.kind = InsnKind::kPcRelativeAddr;
    out->insn.abs_target = ShiftValue(static_cast<std::uint32_t>(pc8), type, amount);
    out->rd = static_cast<std::uint8_t>(rd);
    return true;
}

// NV space (cond = 1111): only BLX imm, PLD/PLDW/PLI and the barriers are accepted,
// everything else is rejected.
bool A32NvSpace(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    if ((w & 0xFE000000u) == 0xFA000000u) {  // BLX (immediate)
        const std::uint32_t h = (w >> 24) & 1u;
        const std::uint32_t imm = (h << 24) | (w & 0x00FFFFFFu);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc8, SignExtend(imm, 25) * 4, &target)) {
            return false;
        }
        out->family = Family::kBranchLink;
        out->insn.kind = InsnKind::kBranchLink;
        out->insn.abs_target = target;
        out->link = true;
        out->thumb_target = true;  // the BLX imm target is always in Thumb state
        return true;
    }
    // PLD / PLDW / PLI: bits[27:24] in {0100, 0101}, bits[21:20] = 01, Rt = 1111.
    const std::uint32_t op = (w >> 24) & 0xFu;
    if ((op == 0x4u || op == 0x5u) && ((w >> 20) & 0x3u) == 0x1u && ((w >> 12) & 0xFu) == 0xFu) {
        const std::uint32_t rn = (w >> 16) & 0xFu;
        if (rn != 15) {
            return true;  // not PC-relative: copy as-is
        }
        const std::int64_t offset = static_cast<std::int64_t>(w & 0xFFFu);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc8, ((w >> 23) & 1u) != 0 ? offset : -offset, &target)) {
            return false;
        }
        out->family = Family::kLoadLiteral;
        out->lit_form = LitForm::kA32Imm12;
        out->insn.kind = InsnKind::kLoadLiteral;
        out->insn.abs_target = target;
        out->rt = 15;
        out->prefetch = true;
        return true;
    }
    // DSB / DMB / ISB / CLREX (0xF57FF0xx): no PC dependency.
    if ((w & 0xFFFFFF00u) == 0xF57FF000u) {
        return true;
    }
    out->reject = RejectReason::kNvMisc;  // SETEND / CPS / RFE / SRS / undefined
    return false;
}

bool A32BlockTransfer(std::uint32_t w, InsnInfo* out) {
    const std::uint32_t rn = (w >> 16) & 0xFu;
    const std::uint32_t list = w & 0xFFFFu;
    const bool load = ((w >> 20) & 1u) != 0;
    if (rn == 15) {
        return false;
    }
    if ((list & 0x8000u) != 0) {
        if (!load) {
            out->reject = RejectReason::kPcWrite;  // STM {..., PC}: what gets written out is the PC value
            return false;
        }
        out->writes_pc = true;
        out->insn.kind = ((w >> 28) & 0xFu) == 0xEu ? InsnKind::kBranch : InsnKind::kBranchCond;
    }
    return true;
}

// LDC / STC (bits[27:25] = 110, bit4 = 0), including the VFP VLDR / VSTR.
bool A32CoprocessorTransfer(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    if ((w & 0x10u) != 0) {
        return false;  // MCRR / MRRC: the encoding cannot be confirmed
    }
    const std::uint32_t rn = (w >> 16) & 0xFu;
    if (rn != 15) {
        return true;
    }
    if (((w >> 24) & 1u) == 0 || ((w >> 21) & 1u) != 0) {
        return false;  // P = 0 / W = 1: unpredictable
    }
    const std::int64_t offset = static_cast<std::int64_t>((w & 0xFFu) * 4u);
    std::uint64_t target = 0;
    if (!AddNoWrap(pc8, ((w >> 23) & 1u) != 0 ? offset : -offset, &target)) {
        return false;
    }
    out->family = Family::kLoadLiteral;
    out->lit_form = LitForm::kA32Imm8x4;
    out->insn.kind = InsnKind::kLoadLiteral;
    out->insn.abs_target = target;
    out->is_store = ((w >> 20) & 1u) == 0;
    return true;
}

bool A32SingleTransfer(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    const std::uint32_t rn = (w >> 16) & 0xFu;
    if (rn != 15) {
        return true;
    }
    if (((w >> 24) & 1u) == 0 || ((w >> 21) & 1u) != 0) {
        return false;  // LDR Rd,[PC],#imm and similar: unpredictable
    }
    const std::int64_t offset = static_cast<std::int64_t>(w & 0xFFFu);
    std::uint64_t target = 0;
    if (!AddNoWrap(pc8, ((w >> 23) & 1u) != 0 ? offset : -offset, &target)) {
        return false;
    }
    out->family = Family::kLoadLiteral;
    out->lit_form = LitForm::kA32Imm12;
    out->insn.kind = InsnKind::kLoadLiteral;
    out->insn.abs_target = target;
    out->is_store = ((w >> 20) & 1u) == 0;
    out->rt = static_cast<std::uint8_t>((w >> 12) & 0xFu);
    if (!out->is_store && out->rt == 15) {
        out->writes_pc = true;
        out->insn.kind = ((w >> 28) & 0xFu) == 0xEu ? InsnKind::kBranch : InsnKind::kBranchCond;
    }
    return true;
}

// Halfword / signed / doubleword memory access (bits[27:25] = 000, bit4 = 1,
// bit7 = 1).
bool A32ExtraTransfer(std::uint64_t pc8, std::uint32_t w, InsnInfo* out) {
    const std::uint32_t rn = (w >> 16) & 0xFu;
    const std::uint32_t rm = w & 0xFu;
    if (((w >> 22) & 1u) == 0) {  // register offset form
        if (rn == 15 || rm == 15) {
            return false;  // [PC, +/-Rm] / [Rn, +/-PC]: rejected outright
        }
        return true;
    }
    if (rn != 15) {
        return true;
    }
    if (((w >> 24) & 1u) == 0 || ((w >> 21) & 1u) != 0) {
        return false;
    }
    const std::uint32_t offset = ((w >> 4) & 0xF0u) | (w & 0xFu);
    const std::int64_t delta =
        ((w >> 23) & 1u) != 0 ? static_cast<std::int64_t>(offset) : -static_cast<std::int64_t>(offset);
    std::uint64_t target = 0;
    if (!AddNoWrap(pc8, delta, &target)) {
        return false;
    }
    out->family = Family::kLoadLiteral;
    out->lit_form = LitForm::kA32Imm4x2;
    out->insn.kind = InsnKind::kLoadLiteral;
    out->insn.abs_target = target;
    out->is_store = ((w >> 20) & 1u) == 0;
    out->rt = static_cast<std::uint8_t>((w >> 12) & 0xFu);
    return true;
}

bool DecodeA32(std::uint64_t pc, std::uint32_t w, InsnInfo* out) {
    const std::uint64_t pc8 = A32PcValue(pc);
    const std::uint32_t cond = (w >> 28) & 0xFu;

    out->hw1 = w;
    if (cond == 0xFu) {
        return A32NvSpace(pc8, w, out);
    }
    out->cond = static_cast<std::uint8_t>(cond);
    out->cond_always = cond == 0xEu;

    switch ((w >> 25) & 0x7u) {
        case 0x5u: {  // B / BL
            const bool link = ((w >> 24) & 1u) != 0;
            std::uint64_t target = 0;
            if (!AddNoWrap(pc8, SignExtend(w & 0x00FFFFFFu, 24) * 4, &target)) {
                return false;
            }
            out->link = link;
            out->family = link ? Family::kBranchLink : Family::kBranch;
            out->insn.kind = link ? InsnKind::kBranchLink : (cond == 0xEu ? InsnKind::kBranch : InsnKind::kBranchCond);
            out->insn.abs_target = target;
            out->thumb_target = (target & 1u) != 0;
            return true;
        }
        case 0x4u:  // LDM / STM
            return A32BlockTransfer(w, out);
        case 0x6u:  // coprocessor load/store (including the VFP literal forms)
            return A32CoprocessorTransfer(pc8, w, out);
        case 0x7u:  // coprocessor data operation / SVC / MCR / MRC
            if ((w & 0x0F000000u) == 0x0F000000u) {
                out->insn.kind = InsnKind::kBranch;  // SVC: the valid sequence ends here
                return true;
            }
            // Within bits[27:24] = 1110, bit4 = 1 is MCR / MRC (bits[15:12] = Rt) and
            // bit4 = 0 is CDP (bits[15:12] is the coprocessor number) - bit4 is NOT a
            // "MCRR/MRRC" flag, those two live in bits[27:25] = 110 (see case 0x6 above).
            // Neither family has a PC-relative field, so both are position independent and
            // can be copied as-is: bionic's `mrc p15,0,r0,c13,c0,3` (reads TPIDRURO for
            // TLS) belongs to this family, and rejecting the whole family would make
            // hooking any Thumb function fail on a real device.
            // Only MCR / MRC with Rt == PC must be rejected (they read/write PC as data);
            // for CDP the 1111 is a reserved coprocessor number, so it is fail-closed too.
            if (((w >> 12) & 0xFu) != 0xFu) {
                return true;
            }
            out->reject = RejectReason::kCoprocessor;
            return false;
        case 0x1u:  // data-processing immediate / MOVW / MOVT / MSR
            if ((w & 0x0FF00000u) == 0x03000000u || (w & 0x0FF00000u) == 0x03400000u) {
                return true;  // MOVW / MOVT: only writes Rd
            }
            if ((w & 0x0FF00000u) == 0x03200000u) {
                return true;  // MSR (immediate)
            }
            return A32DataImmediate(pc8, w, out);
        case 0x2u:  // LDR / STR (immediate offset)
            return A32SingleTransfer(pc8, w, out);
        case 0x3u: {  // single-register memory access (register offset) / media instructions
            if (((w >> 4) & 1u) == 0) {
                if (((w >> 16) & 0xFu) == 0xFu || (w & 0xFu) == 0xFu) {
                    return false;  // indexed addressing with Rm == PC
                }
                return true;
            }
            if ((w & 0x90u) == 0x90u) {
                return A32ExtraTransfer(pc8, w, out);
            }
            if (((w >> 12) & 0xFu) == 0xFu || ((w >> 16) & 0xFu) == 0xFu || (w & 0xFu) == 0xFu) {
                return false;  // a media instruction operand is PC: unpredictable
            }
            return true;
        }
        default: {  // bits[27:25] = 000
            // Control transfers and system instructions lay their fields out differently
            // from data-processing ones, so recognize them first by their whole-word form.
            // Note that grouping by bits[27:23] does not work here: CMP / MOV / BIC and
            // LDRH all fall into this group.
            const std::uint32_t key = w & 0x0FFFFFF0u;
            const std::uint32_t rm = w & 0xFu;
            if (key == 0x012FFF10u || key == 0x012FFF20u || key == 0x012FFF30u) {  // BX / BXJ / BLX
                if (rm == 15) {
                    return false;  // BX PC / BLX PC
                }
                out->writes_pc = true;
                if (key == 0x012FFF30u) {
                    out->link = true;  // BLX Rm also writes LR, but is still a terminator
                }
                out->insn.kind = cond == 0xEu ? InsnKind::kBranch : InsnKind::kBranchCond;
                return true;
            }
            if ((w & 0x0FF000F0u) == 0x01200070u) {  // BKPT
                out->insn.kind = InsnKind::kBranch;
                return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x016F0F10u) {  // CLZ: the Rn field is reserved, PC is not read
                return true;
            }
            if (((w >> 4) & 1u) != 0) {
                if (((w >> 7) & 1u) != 0) {
                    return A32ExtraTransfer(pc8, w, out);
                }
                if (((w >> 12) & 0xFu) == 0xFu || ((w >> 16) & 0xFu) == 0xFu || ((w >> 8) & 0xFu) == 0xFu ||
                    rm == 0xFu) {
                    return false;  // PC appears in a register-shifted form: reject
                }
                return true;
            }
            if ((w & 0x90u) == 0x90u) {  // multiply / synchronization
                if (((w >> 16) & 0xFu) == 0xFu || ((w >> 12) & 0xFu) == 0xFu || ((w >> 8) & 0xFu) == 0xFu ||
                    rm == 0xFu) {
                    return false;
                }
                return true;
            }
            return A32DataRegister(pc8, w, out);
        }
    }
}

// ---------------------------------------------------------------------------
// T32
// ---------------------------------------------------------------------------

// Literal base of a single-register load/store (T2 family): the value of hw1 after
// removing the U bit and Rn.
struct T32LitKind {
    std::uint32_t base;
    bool store;
    bool wide;  // imm12 (*1) or imm8 (*4)
};

bool DecodeT32Literal(std::uint64_t pc4, std::uint32_t hw1, std::uint32_t hw2, InsnInfo* out) {
    // Note: when Rn == 1111 this whole family uses imm12 (not imm8*4) - in the literal
    // pool forms of ldrb.w / ldrh.w / ldrsb.w / ldrsh.w, the low 12 bits of hw2 are the
    // byte offset.
    // imm8*4 only appears in LDRD/STRD and in the VFP literal forms.
    static const T32LitKind kTable[] = {
        {0xF85Fu, false, true},  // LDR.W (Rt == 1111 is PLD... actually LDR.W PC, see below)
        {0xF81Fu, false, true},  // LDRB.W (Rt == 1111 is PLD)
        {0xF83Fu, false, true},  // LDRH.W
        {0xF91Fu, false, true},  // LDRSB.W (Rt == 1111 is PLI)
        {0xF93Fu, false, true},  // LDRSH.W
        {0xF84Fu, true, true},   // STR.W (undefined in ARMv7)
        {0xF80Fu, true, true},   // STRB.W
        {0xF82Fu, true, true},   // STRH.W
    };
    const std::uint32_t key = hw1 & 0xFF7Fu;  // strip the U bit (bit7)
    for (const T32LitKind& entry : kTable) {
        if (key != entry.base) {
            continue;
        }
        if (entry.store) {
            return false;  // STR (literal) is undefined in ARMv7 (not accepted by tools), fail-closed
        }
        const std::int64_t offset =
            entry.wide ? static_cast<std::int64_t>(hw2 & 0xFFFu) : static_cast<std::int64_t>((hw2 & 0xFFu) * 4u);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc4, ((hw1 >> 7) & 1u) != 0 ? offset : -offset, &target)) {
            return false;
        }
        out->family = Family::kLoadLiteral;
        out->lit_form = entry.wide ? LitForm::kT32Imm12 : LitForm::kT32Imm8x4;
        out->insn.kind = InsnKind::kLoadLiteral;
        out->insn.abs_target = target;
        out->rt = static_cast<std::uint8_t>(hw2 >> 12);
        out->prefetch = out->rt == 15 && entry.base != 0xF85Fu;
        out->writes_pc = out->rt == 15 && entry.base == 0xF85Fu;
        if (out->writes_pc) {
            out->insn.kind = InsnKind::kBranch;
        }
        return true;
    }
    return false;  // LDRSW (literal) / unallocated combination
}

bool DecodeT32Wide(std::uint64_t pc, std::uint32_t hw1, std::uint32_t hw2, InsnInfo* out) {
    const std::uint64_t pc4 = T32PcValue(pc);

    const std::uint64_t pcb = T32BranchBase(pc);

    // ---- branches and miscellaneous control (bit15 of hw2 = 1) ----
    if ((hw1 & 0xF800u) == 0xF000u && (hw2 & 0x8000u) != 0) {
        const std::uint32_t s = (hw1 >> 10) & 1u;
        const std::uint32_t j1 = (hw2 >> 13) & 1u;
        const std::uint32_t j2 = (hw2 >> 11) & 1u;
        const std::uint32_t i1 = (j1 ^ s) ^ 1u;
        const std::uint32_t i2 = (j2 ^ s) ^ 1u;
        const std::uint32_t imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FFu) << 12) | ((hw2 & 0x7FFu) << 1);
        std::uint64_t target = 0;
        if (!AddNoWrap(pcb, SignExtend(imm, 25), &target)) {
            return false;
        }
        out->insn.abs_target = target;

        if ((hw2 & 0xD000u) == 0xD000u) {  // BL
            out->family = Family::kBranchLink;
            out->insn.kind = InsnKind::kBranchLink;
            out->link = true;
            out->thumb_target = true;
            return true;
        }
        if ((hw2 & 0xD000u) == 0xC000u) {  // BLX imm
            out->family = Family::kBranchLink;
            out->insn.kind = InsnKind::kBranchLink;
            out->link = true;
            out->thumb_target = false;
            return true;
        }
        if ((hw2 & 0xD000u) == 0x8000u) {  // B<c>.W (T3): 21-bit offset S:J2:J1:imm6:imm11:0
            const std::uint32_t cond = (hw1 >> 6) & 0xFu;
            if (cond >= 0xEu) {
                return false;
            }
            const std::uint32_t imm21 = (s << 20) | (((hw2 >> 11) & 1u) << 19) | (((hw2 >> 13) & 1u) << 18) |
                                        ((hw1 & 0x3Fu) << 12) | ((hw2 & 0x7FFu) << 1);
            out->insn.abs_target = 0;
            if (!AddNoWrap(pcb, SignExtend(imm21, 21), &out->insn.abs_target)) {
                return false;
            }
            out->cond = static_cast<std::uint8_t>(cond);
            out->family = Family::kBranchCond;
            out->insn.kind = InsnKind::kBranchCond;
            out->thumb_target = true;
            return true;
        }
        out->family = Family::kBranch;  // B.W (T4)
        out->insn.kind = InsnKind::kBranch;
        out->thumb_target = true;
        return true;
    }

    // ---- data-processing immediate: MOVW / MOVT / ADDW / SUBW (Rn == 15 means ADR) ----
    if ((hw1 & 0xFB00u) == 0xF200u && (hw2 & 0x8000u) == 0) {
        const std::uint32_t rn = hw1 & 0xFu;
        const std::uint32_t op = (hw1 >> 4) & 0xFu;  // 0000 = ADDW, 0100 = MOVW, 1010 = SUBW, 1100 = MOVT
        if (op == 0x4u || op == 0xCu) {
            return true;  // MOVW / MOVT: immediate, PC is not read
        }
        if (rn != 15) {
            return true;
        }
        const std::uint32_t i = (hw1 >> 10) & 1u;
        const std::uint32_t imm3 = (hw2 >> 12) & 0x7u;
        const std::uint32_t imm12 = (i << 11) | (imm3 << 8) | (hw2 & 0xFFu);
        const std::int64_t delta = (op == 0xAu) ? -static_cast<std::int64_t>(imm12) : static_cast<std::int64_t>(imm12);
        std::uint64_t value = 0;
        if (!AddNoWrap(pc4, delta, &value)) {
            return false;
        }
        out->family = Family::kAdr;
        out->insn.kind = InsnKind::kPcRelativeAddr;
        out->insn.abs_target = value;
        out->rd = static_cast<std::uint8_t>((hw2 >> 8) & 0xFu);
        return true;
    }

    // ---- TBB / TBH (base is PC) ----
    if ((hw1 & 0xFFF0u) == 0xE8D0u || (hw1 & 0xFFF0u) == 0xE8F0u) {
        if ((hw1 & 0xFu) != 0xFu) {
            return true;  // base is not PC: table lives elsewhere, semantics are position independent
        }
        out->family = Family::kTbb;
        out->insn.kind = InsnKind::kBranch;
        out->writes_pc = true;
        return true;
    }

    // ---- LDRD / STRD (literal) ----
    if ((hw1 & 0xFE40u) == 0xE840u && (hw1 & 0xFu) == 0xFu) {
        const std::int64_t offset = static_cast<std::int64_t>((hw2 & 0xFFu) * 4u);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc4, ((hw1 >> 7) & 1u) != 0 ? offset : -offset, &target)) {
            return false;
        }
        out->family = Family::kLoadLiteral;
        out->lit_form = LitForm::kT32Imm8x4;
        out->insn.kind = InsnKind::kLoadLiteral;
        out->insn.abs_target = target;
        out->is_store = ((hw1 >> 4) & 1u) == 0;
        out->rt = static_cast<std::uint8_t>(hw2 >> 12);
        return true;
    }

    // ---- single-register load/store (T2 family) ----
    if ((hw1 & 0xFE00u) == 0xF800u) {
        if ((hw1 & 0xFu) == 0xFu) {
            return DecodeT32Literal(pc4, hw1, hw2, out);
        }
        return true;
    }

    // ---- coprocessor load/store (including the VFP literal forms) ----
    if ((hw1 & 0xFE00u) == 0xEC00u) {
        const std::uint32_t rn = hw1 & 0xFu;
        if (rn != 15) {
            return true;
        }
        if (((hw1 >> 8) & 1u) == 0 || ((hw1 >> 5) & 1u) != 0) {
            return false;  // P = 0 / W = 1: unpredictable
        }
        const std::int64_t offset = static_cast<std::int64_t>((hw2 & 0xFFu) * 4u);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc4, ((hw1 >> 7) & 1u) != 0 ? offset : -offset, &target)) {
            return false;
        }
        out->family = Family::kLoadLiteral;
        out->lit_form = LitForm::kT32Imm8x4;
        out->insn.kind = InsnKind::kLoadLiteral;
        out->insn.abs_target = target;
        out->is_store = ((hw1 >> 4) & 1u) == 0;
        out->rt = static_cast<std::uint8_t>(hw2 >> 12);
        return true;
    }

    // ---- coprocessor data operation / register transfer (0xEE..: CDP / MCR / MRC) ----
    // The criteria are exactly the same as in A32 case 0x7: bit4 = 1 is MCR / MRC
    // (Rt = hw2[15:12]), bit4 = 0 is CDP. Neither contains a PC-relative field, so both
    // can be copied as-is; only MCR / MRC with Rt == PC is rejected.
    if ((hw1 & 0xFF00u) == 0xEE00u) {
        if ((hw1 & 0x10u) == 0u) {
            return true;  // CDP: every operand is a coprocessor register
        }
        if ((hw2 >> 12) == 0xFu) {
            out->reject = RejectReason::kCoprocessor;
            return false;  // MCR / MRC with Rt == PC
        }
        return true;
    }

    // ---- data processing (shifted register): Rd == PC is a control transfer ----
    if ((hw1 & 0xFE00u) == 0xEA00u) {
        const std::uint32_t op = (hw1 >> 5) & 0xFu;
        const std::uint32_t rn = hw1 & 0xFu;
        const std::uint32_t rd = (hw2 >> 8) & 0xFu;
        const std::uint32_t rm = hw2 & 0xFu;
        if (rd == 15) {
            out->insn.kind = InsnKind::kBranch;
            out->writes_pc = true;
            return true;
        }
        const bool rn_used = (op != 0x2u && op != 0x3u);  // Rn of MOV / MVN is not a source register
        if ((rn_used && rn == 15) || rm == 15) {
            return false;  // reads PC but the value depends on a runtime register; cannot fold statically
        }
        return true;
    }
    return true;
}

bool DecodeT32Narrow(std::uint64_t pc, std::uint32_t hw1, InsnInfo* out) {
    const std::uint64_t pc4 = T32PcValue(pc);

    if ((hw1 & 0xF800u) == 0x4800u) {  // LDR (literal) T1
        const std::int64_t offset = static_cast<std::int64_t>((hw1 & 0xFFu) * 4u);
        std::uint64_t target = 0;
        if (!AddNoWrap(pc4, offset, &target)) {
            return false;
        }
        out->family = Family::kLoadLiteral;
        out->lit_form = LitForm::kT32Imm8x4T1;
        out->insn.kind = InsnKind::kLoadLiteral;
        out->insn.abs_target = target;
        out->rt = static_cast<std::uint8_t>((hw1 >> 8) & 0x7u);
        return true;
    }
    if ((hw1 & 0xF800u) == 0xA000u) {  // ADR T1: ADD Rd, PC, #imm8*4
        const std::uint32_t rd = (hw1 >> 8) & 0x7u;
        if (rd == 15) {
            return false;  // add pc, pc, #imm
        }
        std::uint64_t value = 0;
        if (!AddNoWrap(pc4, static_cast<std::int64_t>((hw1 & 0xFFu) * 4u), &value)) {
            return false;
        }
        out->family = Family::kAdr;
        out->insn.kind = InsnKind::kPcRelativeAddr;
        out->insn.abs_target = value;
        out->rd = static_cast<std::uint8_t>(rd);
        return true;
    }
    if ((hw1 & 0xF800u) == 0xE000u) {  // B (T2)
        std::uint64_t target = 0;
        if (!AddNoWrap(T32BranchBase(pc), SignExtend(hw1 & 0x7FFu, 11) * 2, &target)) {
            return false;
        }
        out->family = Family::kBranch;
        out->insn.kind = InsnKind::kBranch;
        out->insn.abs_target = target;
        out->thumb_target = true;
        return true;
    }
    if ((hw1 & 0xF000u) == 0xD000u) {  // B<c> (T1) / UDF / SVC
        const std::uint32_t cond = (hw1 >> 8) & 0xFu;
        if (cond >= 0xEu) {
            out->insn.kind = InsnKind::kBranch;  // UDF (0xDE) / SVC (0xDF)
            return true;
        }
        std::uint64_t target = 0;
        if (!AddNoWrap(T32BranchBase(pc), SignExtend(hw1 & 0xFFu, 8) * 2, &target)) {
            return false;
        }
        out->cond = static_cast<std::uint8_t>(cond);
        out->family = Family::kBranchCond;
        out->insn.kind = InsnKind::kBranchCond;
        out->insn.abs_target = target;
        out->thumb_target = true;
        return true;
    }
    if ((hw1 & 0xFF00u) == 0xBF00u) {
        if ((hw1 & 0x000Fu) == 0x0000u) {
            return true;  // NOP / YIELD / WFE / WFI / SEV: 0xBF00 | (hint << 4)
        }
        const std::uint32_t firstcond = (hw1 >> 4) & 0xFu;
        const std::uint32_t mask = hw1 & 0xFu;
        if (firstcond >= 0xEu || mask == 0) {
            return false;
        }
        // Count = 4 - number of trailing zeros; condition = firstcond[3:1] : the
        // corresponding bit of mask (ARM ARM A7.3.5).
        std::uint32_t trailing = 0;
        while (((mask >> trailing) & 1u) == 0) {
            ++trailing;
        }
        const std::uint32_t count = 4u - trailing;
        for (std::uint32_t i = 0; i < count; ++i) {
            out->it_cond[i] =
                static_cast<std::uint8_t>(i == 0 ? firstcond : ((firstcond & 0xEu) | ((mask >> (4u - i)) & 1u)));
        }
        out->family = Family::kItBlock;
        out->insn.kind = InsnKind::kNormal;
        out->cond = static_cast<std::uint8_t>(firstcond);
        out->it_count = static_cast<std::uint8_t>(count);
        return true;
    }
    if ((hw1 & 0xF500u) == 0xB100u) {  // CBZ / CBNZ (T1)
        const std::uint32_t i = (hw1 >> 9) & 1u;
        const std::uint32_t imm5 = (hw1 >> 3) & 0x1Fu;
        std::uint64_t target = 0;
        if (!AddNoWrap(T32BranchBase(pc), static_cast<std::int64_t>((i << 6) | (imm5 << 1)), &target)) {
            return false;
        }
        out->family = Family::kBranchCond;
        out->insn.kind = InsnKind::kBranchCond;
        out->insn.abs_target = target;
        out->thumb_target = true;
        out->rt = static_cast<std::uint8_t>(hw1 & 0x7u);
        return true;
    }

    const std::uint32_t rdn = (hw1 & 0x7u) | (((hw1 >> 7) & 1u) << 3);
    const std::uint32_t rm = (hw1 >> 3) & 0xFu;

    if ((hw1 & 0xFC00u) == 0x4400u) {  // high-register operations / ADD / CMP / MOV / BX
        switch ((hw1 >> 8) & 0x3u) {
            case 0x0u:  // ADD (reg) T2
                if (rdn == 15) {
                    out->insn.kind = InsnKind::kBranch;
                    out->writes_pc = true;
                    return true;
                }
                if (rm == 15) {
                    out->family = Family::kAdr;
                    out->insn.kind = InsnKind::kPcRelativeAddr;
                    out->insn.abs_target = pc4;
                    out->rd = static_cast<std::uint8_t>(rdn);
                }
                return true;
            case 0x1u:  // CMP (reg) T2
                if (rm == 15) {
                    out->family = Family::kAdr;
                    out->insn.kind = InsnKind::kPcRelativeAddr;
                    out->insn.abs_target = pc4;
                    out->rd = 15;  // no destination register: EmitPlan takes it over with scratch
                    out->rt = static_cast<std::uint8_t>(rdn);
                }
                return true;
            case 0x2u:  // MOV (reg) T1
                if (rdn == 15) {
                    out->insn.kind = InsnKind::kBranch;
                    out->writes_pc = true;
                    return true;
                }
                if (rm == 15) {
                    out->family = Family::kAdr;
                    out->insn.kind = InsnKind::kPcRelativeAddr;
                    out->insn.abs_target = pc4;
                    out->rd = static_cast<std::uint8_t>(rdn);
                }
                return true;
            default:  // BX / BLX (reg)
                if (rm == 15) {
                    return false;  // BX PC / BLX PC
                }
                out->insn.kind = InsnKind::kBranch;
                out->writes_pc = true;
                if (((hw1 >> 7) & 1u) != 0) {
                    out->link = true;
                }
                return true;
        }
    }
    if ((hw1 & 0xFC00u) == 0x5000u) {  // LDR / STR (register): Rm is in bits[8:6]
        if (((hw1 >> 6) & 0x7u) == 0x7u) {
            return false;  // the index register is PC
        }
        return true;
    }
    if ((hw1 & 0xFF00u) == 0xBD00u) {  // POP {..., PC}
        if ((hw1 & 0x0100u) != 0) {
            out->insn.kind = InsnKind::kBranch;
            out->writes_pc = true;
        }
        return true;
    }
    return true;
}

}  // namespace

std::uint32_t T32InsnSize(std::uint16_t hw1) {
    return static_cast<std::uint32_t>(hw1 >> 11) >= 0x1Du ? 4u : 2u;
}

void SetArmSiteMode(Mode mode) {
    g_site_mode = mode;
}

Mode GetArmSiteMode() {
    return g_site_mode;
}

bool Decode(Mode mode, std::uint64_t pc, const std::uint8_t* code, InsnInfo* out) {
    return Decode(mode, pc, code, kMaxInsnSize, out);
}

bool Decode(Mode mode, std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out) {
    if (out == nullptr) {
        return false;
    }
    InsnInfo info;
    info.insn.pc = pc;
    info.insn.kind = InsnKind::kUnsupported;
    info.insn.length = 0;
    info.mode = mode;

    const auto fail = [&info, out](RejectReason reason) {
        info.reject = reason;
        info.insn.kind = InsnKind::kUnsupported;
        info.insn.length = 0;
        info.insn.abs_target = 0;
        *out = info;
        return false;
    };

    if (code == nullptr) {
        return fail(RejectReason::kTruncated);
    }
    const std::uint32_t length = (mode == Mode::kA32) ? 4u : T32InsnSize(ReadHw(code));
    if (available < length) {
        return fail(RejectReason::kTruncated);
    }

    info.insn.kind = InsnKind::kNormal;
    bool ok = false;
    if (mode == Mode::kA32) {
        ok = DecodeA32(pc, ReadWord(code), &info);
    } else {
        const std::uint32_t hw1 = ReadHw(code);
        const std::uint32_t hw2 = length == 4 ? ReadHw(code + 2) : 0;
        ok = length == 4 ? DecodeT32Wide(pc, hw1, hw2, &info) : DecodeT32Narrow(pc, hw1, &info);
        info.hw1 = hw1;
        info.hw2 = hw2;
    }
    if (!ok) {
        return fail(info.reject == RejectReason::kNone ? RejectReason::kUnpredictable : info.reject);
    }

    info.insn.length = length;
    std::memset(info.insn.raw, 0, sizeof(info.insn.raw));
    std::memcpy(info.insn.raw, code, length);
    info.reject = RejectReason::kNone;
    *out = info;
    return true;
}

std::uint32_t GroupSpan(Mode mode, const std::uint8_t* code, std::size_t available, const InsnInfo& info) {
    if (mode != Mode::kT32 || info.family != Family::kItBlock || code == nullptr) {
        return 0;
    }
    std::size_t offset = info.insn.length;
    for (std::uint32_t i = 0; i < info.it_count; ++i) {
        if (offset + 2 > available) {
            return 0;
        }
        offset += T32InsnSize(ReadHw(code + offset));
    }
    return static_cast<std::uint32_t>(offset);
}

}  // namespace arm
}  // namespace skihook
