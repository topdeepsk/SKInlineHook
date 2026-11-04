// Implementation of the A64 encoding table: family classification and register-access analysis.
//
// Family classification uses masks directly. Register-access analysis descends one level from the ARM ARM
// top-level grouping (bits[28:25]), which is enough to answer "does this instruction read/write x16, x17".
// Groups that are not recognized return kAccessBoth.
#include "arch/arm64/decoder/decode_table.h"

namespace skihook {
namespace arm64 {
namespace {

// Track only x0..x30: x31 is XZR / SP, not a scratch candidate, and does not take part in "value flows out"
// decisions.
constexpr std::uint32_t Bit(std::uint32_t reg) {
    return reg < 31 ? (1u << reg) : 0u;
}

// Rd / Rt field (bits[4:0]).
constexpr std::uint32_t FieldRt(std::uint32_t word) {
    return word & 0x1Fu;
}

// Rn field (bits[9:5]).
constexpr std::uint32_t FieldRn(std::uint32_t word) {
    return (word >> 5) & 0x1Fu;
}

// Rm field (bits[20:16]).
constexpr std::uint32_t FieldRm(std::uint32_t word) {
    return (word >> 16) & 0x1Fu;
}

// Data processing -- immediate (op0 = 100x).
RegAccess DpImmediate(std::uint32_t word) {
    RegAccess access{0, 0};
    const std::uint32_t rd = FieldRt(word);
    access.writes |= Bit(rd);

    const std::uint32_t op1 = (word >> 23) & 0x7u;
    if ((op1 & 0x6u) == 0) {
        return access;  // ADR / ADRP: writes Rd only
    }
    if (op1 == 2 || op1 == 3) {
        access.reads |= Bit(FieldRn(word));  // ADD/SUB (immediate)
    } else if (op1 == 4 || op1 == 6) {
        access.reads |= Bit(FieldRn(word));  // Logical (immediate) / Bitfield
    } else if (op1 == 7) {
        access.reads |= Bit(FieldRn(word)) | Bit(FieldRm(word));  // Extract
    }
    return access;  // op1 == 5: Move wide (immediate), writes Rd only
}

// Loads and stores (op0 = x1x0).
RegAccess LoadStore(std::uint32_t word) {
    const std::uint32_t rt = FieldRt(word);
    const std::uint32_t rn = FieldRn(word);
    const bool vector = ((word >> 26) & 1u) != 0;

    // LDR literal: reads memory, does not read the base register.
    if ((word & 0x3B000000u) == 0x18000000u) {
        RegAccess access{0, 0};
        const std::uint32_t opc = (word >> 30) & 0x3u;
        if (!(opc == 3 && !vector)) {  // for PRFM, Rt is prfop
            if (!vector) {
                access.writes |= Bit(rt);
            }
        }
        return access;
    }

    // Load/store pair: with bits[24:23] = 01 post-index or 11 pre-index, the base register is written back.
    if ((word & 0x3A000000u) == 0x28000000u) {
        RegAccess access{0, 0};
        access.reads |= Bit(rn);
        const bool load = ((word >> 22) & 1u) != 0;
        if (!vector) {
            const std::uint32_t rt2 = (word >> 10) & 0x1Fu;
            if (load) {
                access.writes |= Bit(rt) | Bit(rt2);
            } else {
                access.reads |= Bit(rt) | Bit(rt2);
            }
        }
        const std::uint32_t mode = (word >> 23) & 0x3u;
        if (mode == 1 || mode == 3) {
            access.writes |= Bit(rn);
        }
        return access;
    }

    // Load/store register (unsigned offset / unscaled / pre-post / register offset).
    const bool unsigned_imm = (word & 0x3B000000u) == 0x39000000u;
    const bool imm9_form = (word & 0x3B200000u) == 0x38000000u;
    const bool reg_offset = (word & 0x3B200C00u) == 0x38200800u;
    if (unsigned_imm || imm9_form || reg_offset) {
        RegAccess access{0, 0};
        access.reads |= Bit(rn);
        const std::uint32_t opc = (word >> 22) & 0x3u;
        const std::uint32_t size = (word >> 30) & 0x3u;
        const bool prefetch = !vector && opc == 2 && size == 3;
        if (!vector && !prefetch) {
            if (opc == 0) {
                access.reads |= Bit(rt);  // store: Rt is the source
            } else {
                access.writes |= Bit(rt);  // load: Rt is the destination
            }
        }
        if (imm9_form) {
            const std::uint32_t mode = (word >> 10) & 0x3u;
            if (mode == 1 || mode == 3) {
                access.writes |= Bit(rn);  // post / pre index write-back
            }
        }
        if (reg_offset) {
            access.reads |= Bit(FieldRm(word));
        }
        return access;
    }

    return kAccessBoth;  // atomic / exclusive / structured multi-register forms: not subdivided
}

// Branches, exception generating and system instructions (op0 = 101x).
RegAccess BranchSystem(std::uint32_t word) {
    RegAccess access{0, 0};

    if ((word & 0x7C000000u) == 0x14000000u) {  // B / BL (bit31 = op)
        if (((word >> 31) & 1u) != 0) {
            access.writes |= Bit(30);  // BL writes LR
        }
        return access;
    }
    if ((word & 0xFF000000u) == 0x54000000u) {  // B.cond / BC.cond
        return access;
    }
    if ((word & 0x7E000000u) == 0x34000000u) {  // CBZ / CBNZ
        access.reads |= Bit(FieldRt(word));
        return access;
    }
    if ((word & 0x7E000000u) == 0x36000000u) {  // TBZ / TBNZ
        access.reads |= Bit(FieldRt(word));
        return access;
    }
    if ((word & 0xFF000000u) == 0xD4000000u) {  // SVC / HVC / SMC / BRK / HLT / DCPS
        return access;
    }
    if ((word & 0xFE000000u) == 0xD6000000u) {  // BR / BLR / RET / ERET / *AA / *AB
        access.reads |= Bit(FieldRn(word));
        if (((word >> 21) & 1u) != 0) {
            access.writes |= Bit(30);  // BLR / BLRAA / BLRAB write LR
        }
        return access;
    }
    if ((word & 0xFFC00000u) == 0xD5000000u) {  // MSR / MRS / system register
        access.reads |= Bit(FieldRt(word));
        access.writes |= Bit(FieldRt(word));
        return access;
    }
    return kAccessBoth;
}

}  // namespace

const FamilyEntry kFamilyTable[] = {
    {0xFF000010u, 0x54000010u, Family::kBcCond},         // BC.cond (bit4 = 1)
    {0xFF000010u, 0x54000000u, Family::kBranchCond},     // B.cond
    {0xFC000000u, 0x94000000u, Family::kBranchLink},     // BL imm26
    {0xFC000000u, 0x14000000u, Family::kBranch},         // B imm26
    {0x7E000000u, 0x34000000u, Family::kCompareBranch},  // CBZ / CBNZ
    {0x7E000000u, 0x36000000u, Family::kTestBranch},     // TBZ / TBNZ
    {0xFF600C00u, 0xF8200400u, Family::kLdraa},          // LDRAA / LDRAB (bit23 selects AA/AB)
    {0x9F000000u, 0x10000000u, Family::kAdr},            // ADR (bit31 = 0)
    {0x9F000000u, 0x90000000u, Family::kAdrp},           // ADRP (bit31 = 1)
    {0x3B000000u, 0x18000000u, Family::kLoadLiteral},    // LDR literal family
};

const std::size_t kFamilyCount = sizeof(kFamilyTable) / sizeof(kFamilyTable[0]);

Family LookupFamily(std::uint32_t word) {
    for (std::size_t i = 0; i < kFamilyCount; ++i) {
        if ((word & kFamilyTable[i].mask) == kFamilyTable[i].value) {
            return kFamilyTable[i].family;
        }
    }
    return Family::kNormal;
}

RegAccess GetRegAccess(std::uint32_t word) {
    const std::uint32_t op0 = (word >> 25) & 0xFu;
    if ((op0 & 0xEu) == 0x8u) {
        return DpImmediate(word);
    }
    if ((op0 & 0xEu) == 0xAu) {
        return BranchSystem(word);
    }
    if ((op0 & 0x5u) == 0x4u) {
        return LoadStore(word);
    }
    if ((op0 & 0x7u) == 0x5u) {
        // Data processing -- register: nearly every group has Rd as destination and Rn/Rm as sources.
        // Over-reporting reads is conservative; only under-reporting breaks semantics, so treat all three
        // as touched here.
        RegAccess access{0, 0};
        access.writes |= Bit(FieldRt(word));
        access.reads |= Bit(FieldRn(word)) | Bit(FieldRm(word));
        return access;
    }
    // 0111 / 1111 (SIMD&FP) and the reserved groups starting at 0000: no bit-level analysis, treated as
    // "both read and write".
    return kAccessBoth;
}

}  // namespace arm64
}  // namespace skihook
