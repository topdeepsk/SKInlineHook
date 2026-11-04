// A64 decode implementation. The order is fixed: read the 32-bit little-endian word -> look up the family
// table -> extract fields -> compute the absolute target -> classify InsnKind.
//
// Every PC-relative target is based on the instruction itself: for A64 both branch and literal offsets are
// relative to **the instruction's own** address (not the next one); for ADRP the base is the page base of
// the page the instruction lies in.
#include "arch/arm64/decoder/decoder.h"

#include <cstring>

namespace skihook {
namespace arm64 {
namespace {

std::uint32_t ReadWord(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

// Take the low `bits` bits and sign-extend using two's complement.
std::int64_t SignExtend(std::uint32_t value, std::uint32_t bits) {
    const std::uint32_t sign = 1u << (bits - 1);
    const std::uint32_t mask = (bits == 32) ? 0xFFFFFFFFu : ((1u << bits) - 1u);
    const std::uint32_t truncated = value & mask;
    // The subtraction must be done in 32-bit **signed** arithmetic: a plain subtraction wraps as unsigned,
    // turning a negative offset into 0xFFFFFFxx.
    const std::int32_t signed_value = static_cast<std::int32_t>(truncated ^ sign) - static_cast<std::int32_t>(sign);
    return static_cast<std::int64_t>(signed_value);
}

// pc + delta overflow check: A64 addresses are 64-bit; wrapping produces a different object and must be
// rejected.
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

// immhi[23:5] : immlo[30:29], 21-bit signed.
std::int64_t AdrImmediate(std::uint32_t word) {
    const std::uint32_t immlo = (word >> 29) & 0x3u;
    const std::uint32_t immhi = (word >> 5) & 0x7FFFFu;
    return SignExtend((immhi << 2) | immlo, 21);
}

}  // namespace

bool Decode(std::uint64_t pc, const std::uint8_t* code, InsnInfo* out) {
    return Decode(pc, code, kInsnSize, out);
}

bool Decode(std::uint64_t pc, const std::uint8_t* code, std::size_t available, InsnInfo* out) {
    if (out == nullptr) {
        return false;
    }

    InsnInfo info;
    info.insn.pc = pc;
    info.insn.kind = InsnKind::kUnsupported;
    info.insn.length = 0;

    const auto fail = [&info, out](RejectReason reason) {
        info.reject = reason;
        info.insn.kind = InsnKind::kUnsupported;
        info.insn.length = 0;
        info.insn.abs_target = 0;
        *out = info;
        return false;
    };

    if (code == nullptr || available < kInsnSize) {
        return fail(RejectReason::kTruncated);
    }

    const std::uint32_t word = ReadWord(code);
    info.raw_word = word;
    const Family family = LookupFamily(word);

    // Fields are filled only within their own family: the same bit means something else in another family
    // (CBZ's Rt and B.cond's cond both live in bits[3:0]); filling them all would let Pass 2 read
    // fields that "look populated but are actually garbage".
    const auto field_rd = static_cast<std::uint8_t>(word & 0x1Fu);

    InsnKind kind = InsnKind::kNormal;
    std::uint64_t target = 0;

    switch (family) {
        case Family::kBcCond:
            // Same semantics as B.cond, but B.cond's mask does not cover it; reject the family.
            return fail(RejectReason::kBcCond);

        case Family::kBranchLink:
        case Family::kBranch: {
            const std::int64_t imm = SignExtend(word & 0x03FFFFFFu, 26) * 4;
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.link = family == Family::kBranchLink;
            kind = info.link ? InsnKind::kBranchLink : InsnKind::kBranch;
            break;
        }

        case Family::kBranchCond: {
            const std::int64_t imm = SignExtend((word >> 5) & 0x7FFFFu, 19) * 4;
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.cond = static_cast<std::uint8_t>(word & 0xFu);
            // cond = 1110 (AL) / 1111 (NV) has no invertible condition; treat it as an unconditional B.
            if (info.cond == 0xE || info.cond == 0xF) {
                info.cond_always = true;
                kind = InsnKind::kBranch;
            } else {
                kind = InsnKind::kBranchCond;
            }
            break;
        }

        case Family::kCompareBranch: {
            const std::int64_t imm = SignExtend((word >> 5) & 0x7FFFFu, 19) * 4;
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.rt = field_rd;
            info.op = ((word >> 24) & 1u) != 0;
            kind = InsnKind::kCompareBranch;
            break;
        }

        case Family::kTestBranch: {
            const std::int64_t imm = SignExtend((word >> 5) & 0x3FFFu, 14) * 4;
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.rt = field_rd;
            info.op = ((word >> 24) & 1u) != 0;
            info.bit = static_cast<std::uint8_t>((((word >> 31) & 1u) << 5) | ((word >> 19) & 0x1Fu));
            kind = InsnKind::kTestBranch;
            break;
        }

        case Family::kAdr: {
            const std::int64_t imm = AdrImmediate(word);
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.rd = field_rd;
            kind = InsnKind::kPcRelativeAddr;
            break;
        }

        case Family::kAdrp: {
            // Page distance: imm21 * 4KB, based on the page base of the page the instruction lies in.
            // Overflow must be rejected, never truncated.
            const std::int64_t imm = AdrImmediate(word) * 0x1000;
            const std::uint64_t page = pc & ~static_cast<std::uint64_t>(0xFFFu);
            if (!AddNoWrap(page, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            info.rd = field_rd;
            info.is_adrp = true;
            kind = InsnKind::kPcRelativeAddr;
            break;
        }

        case Family::kLoadLiteral: {
            info.rt = field_rd;
            info.opc = static_cast<std::uint8_t>((word >> 30) & 0x3u);
            info.v = ((word >> 26) & 1u) != 0;
            // opc = 11 & V = 1 is an unallocated encoding; opc = 11 & V = 0 is PRFM.
            if (info.opc == 3 && info.v) {
                return fail(RejectReason::kUnallocated);
            }
            const std::int64_t imm = SignExtend((word >> 5) & 0x7FFFFu, 19) * 4;
            if (!AddNoWrap(pc, imm, &target)) {
                return fail(RejectReason::kTargetOverflow);
            }
            kind = InsnKind::kLoadLiteral;
            break;
        }

        case Family::kLdraa:
            return fail(RejectReason::kLdraa);

        case Family::kNormal: {
            // Top-level groups 0001 / 0011 (unallocated) and 0010 (SVE) are all rejected:
            // they are in neither the "must rewrite" list nor the "can copy verbatim" list.
            const std::uint32_t op0 = (word >> 25) & 0xFu;
            if (op0 == 0x1u || op0 == 0x2u || op0 == 0x3u) {
                return fail(RejectReason::kUnknownGroup);
            }
            kind = InsnKind::kNormal;
            break;
        }
    }

    info.insn.length = kInsnSize;
    info.insn.kind = kind;
    info.insn.abs_target = target;
    std::memset(info.insn.raw, 0, sizeof(info.insn.raw));
    std::memcpy(info.insn.raw, code, kInsnSize);
    info.reject = RejectReason::kNone;
    *out = info;
    return true;
}

}  // namespace arm64
}  // namespace skihook
