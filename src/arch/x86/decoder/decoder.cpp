// Semantic layer of 32-bit x86 decoding: length and fields come from the shared engine
// (arch/x86/common/x86_length.h); only relative target resolution and InsnKind are added
// here (32-bit has no PC-relative memory addressing, hence no kRipRelativeMem).
#include "arch/x86/decoder/decoder.h"

#include <cstring>

namespace skihook {
namespace x86 {
namespace {

std::int64_t SignExtend8(std::uint32_t value) {
    return static_cast<std::int64_t>(static_cast<std::int8_t>(static_cast<std::uint8_t>(value)));
}

std::int64_t SignExtend32(std::uint32_t value) {
    return static_cast<std::int64_t>(static_cast<std::int32_t>(value));
}

}  // namespace

bool Decode(std::uint64_t pc, const std::uint8_t* code, InsnInfo* out) {
    return Decode(pc, code, kMaxInsnLen, out);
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
        *out = info;
        return false;
    };

    if (code == nullptr) {
        return fail(RejectReason::kTruncated);
    }

    x86core::Fields fields;
    if (!x86core::DecodeLength(x86core::Mode::k32, code, available, &fields)) {
        return fail(fields.reject);
    }
    static_cast<x86core::Fields&>(info) = fields;

    const std::uint32_t total = fields.length;
    info.insn.length = total;
    std::memcpy(info.insn.raw, code, total);

    // ---- InsnKind----
    InsnKind kind = InsnKind::kNormal;
    if (info.map == OpMap::kOneByte) {
        switch (info.opcode) {
            case 0xE9:
            case 0xEB:
                kind = InsnKind::kBranch;
                break;
            case 0xE8:
                kind = InsnKind::kBranchLink;
                break;
            case 0xC7:
                if (info.modrm == 0xF8) {
                    kind = InsnKind::kLoop;  // XBEGIN
                }
                break;
            default:
                if (info.opcode >= 0x70 && info.opcode <= 0x7F) {
                    kind = InsnKind::kBranchCond;
                } else if (info.opcode >= 0xE0 && info.opcode <= 0xE3) {
                    kind = InsnKind::kLoop;  // LOOP / LOOPE / LOOPNE / JECXZ
                }
                break;
        }
    } else if (info.map == OpMap::k0F && info.opcode >= 0x80 && info.opcode <= 0x8F) {
        kind = InsnKind::kBranchCond;
    }

    // ---- absolute target: the base is the address "after the whole instruction" ----
    // 32-bit flat address space, so the target wraps at 32 bits; rel is only 1 or 4 bytes
    // (rel16 is already rejected during decoding).
    const std::uint64_t next_pc = pc + total;
    if (info.rel_len == 1) {
        info.insn.abs_target = next_pc + static_cast<std::uint64_t>(SignExtend8(info.rel));
    } else if (info.rel_len == 4) {
        info.insn.abs_target = next_pc + static_cast<std::uint64_t>(SignExtend32(info.rel));
    }

    info.is_call_next = kind == InsnKind::kBranchLink && info.rel == 0;

    info.insn.kind = kind;
    info.reject = RejectReason::kNone;
    *out = info;
    return true;
}

}  // namespace x86
}  // namespace skihook
