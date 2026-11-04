// Semantic layer of x86-64 decoding: the length and fields come from the shared engine
// (arch/x86/common/x86_length.h); this file only adds the three 64-bit-specific things --
// RIP-relative, relative-target resolution, and the call $+5 idiom.
#include "arch/x64/decoder/decoder.h"

#include <cstring>

namespace skihook {
namespace x64 {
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

    // ---- 1~4. prefixes / opcode / ModRM / immediate: shared engine ----
    x86core::Fields fields;
    if (!x86core::DecodeLength(x86core::Mode::k64, code, available, &fields)) {
        return fail(fields.reject);
    }
    static_cast<x86core::Fields&>(info) = fields;

    const std::uint32_t total = fields.length;
    info.insn.length = total;
    std::memcpy(info.insn.raw, code, total);

    // ---- 5. InsnKind ----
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
                    kind = InsnKind::kLoop;  // LOOP / LOOPE / LOOPNE / JRCXZ
                }
                break;
        }
    } else if (info.map == OpMap::k0F && info.opcode >= 0x80 && info.opcode <= 0x8F) {
        kind = InsnKind::kBranchCond;
    }
    if (kind == InsnKind::kNormal && info.rip_relative) {
        kind = InsnKind::kRipRelativeMem;
    }

    // ---- 6. absolute target: the base is the address right after the whole instruction ----
    const std::uint64_t next_pc = pc + total;
    if (info.rel_len == 1) {
        info.insn.abs_target = next_pc + static_cast<std::uint64_t>(SignExtend8(info.rel));
    } else if (info.rel_len == 4) {
        info.insn.abs_target = next_pc + static_cast<std::uint64_t>(SignExtend32(info.rel));
    } else if (info.rip_relative) {
        info.insn.abs_target = next_pc + static_cast<std::uint64_t>(SignExtend32(info.disp));
    }

    info.is_call_next = kind == InsnKind::kBranchLink && info.rel == 0;
    info.is_self_lea =
        kind == InsnKind::kRipRelativeMem && info.opcode == 0x8D && info.map == OpMap::kOneByte && info.disp == 0;

    info.insn.kind = kind;
    info.reject = RejectReason::kNone;
    *out = info;
    return true;
}

}  // namespace x64
}  // namespace skihook
