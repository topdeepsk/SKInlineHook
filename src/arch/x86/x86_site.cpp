// Site rules for x86: decoding / terminator instructions / padding detection / trampoline
// emission.
// The routing flow is not here; this file only answers "what does this byte sequence mean on
// x86".
#include "arch/x86/x86_site.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <skihook/status.h>

#include "arch/x86/decoder/decoder.h"
#include "arch/x86/relocator/ir.h"
#include "arch/x86/x86_arch.h"
#include "core/diag/log.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace routing {
namespace {

// Maximum number of bytes a single instruction can occupy in the trampoline: with 67,
// LOOPE/LOOPNE gives lea(4) + jcxz(3) + jcc rel32(6) = 13.
constexpr std::uint32_t kMaxOutPerInsn = 13;
// Longest tail-jump-back form: E9 rel32(5) / PUSH imm32;RET(6).
constexpr std::uint32_t kTailJumpMax = 6;
// Maximum number of instructions the footprint can cover: N has a lower bound of 5 bytes and
// each instruction takes at least 1 byte, so 16 is necessarily enough.
constexpr std::uint32_t kMaxInsnCount = 16;
// Upper bound of the head read window: the largest N (32) + one 15-byte instruction + margin
// for boundary scanning.
constexpr std::size_t kReadWindowMax = 96;
// Margin for the forward scan of the boundary proof.
constexpr std::uint32_t kBoundaryScan = 32;
constexpr std::uint8_t kNop = 0x90;
constexpr std::uint8_t kInt3 = 0xCC;

DecodeOutcome DecodeSite(std::uint64_t pc, const std::uint8_t* code, std::size_t available, DecodedInsn* out) {
    x86::InsnInfo info;
    if (x86::Decode(pc, code, available, &info)) {
        *out = info.insn;
        return DecodeOutcome::kOk;
    }
    return info.reject == x86::RejectReason::kTruncated ? DecodeOutcome::kTruncated : DecodeOutcome::kUnsupported;
}

// Terminator instructions: the "sequence of valid instructions" ends here. ret is not a
// function boundary; it only says that the following bytes must be handled as
// "padding / valid instructions" separately.
bool IsTerminator(const DecodedInsn& insn) {
    x86::InsnInfo info;
    if (!x86::Decode(insn.pc, insn.raw, x86::kMaxInsnLen, &info)) {
        return false;
    }
    if (info.map == x86::OpMap::kOneByte) {
        switch (info.opcode) {
            case 0xC2:  // ret imm16
            case 0xC3:  // ret
            case 0xE9:  // jmp rel32
            case 0xEB:  // jmp rel8
                return true;
            case 0xFF:  // jmp r/m32 (/4, /5) -- an indirect jump elsewhere, never returns here
                return info.reg == 4 || info.reg == 5;
            default:
                return false;
        }
    }
    return info.map == x86::OpMap::k0F && info.opcode == 0x0B;  // UD2
}

bool IsPadding(const std::uint8_t* bytes, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        if (bytes[i] != kInt3 && bytes[i] != kNop) {
            return false;
        }
    }
    return true;
}

bool DecodeAll(const DecodedInsn* insns, std::size_t count, std::vector<x86::InsnInfo>* out) {
    out->resize(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (!x86::Decode(insns[i].pc, insns[i].raw, x86::kMaxInsnLen, &(*out)[i])) {
            return false;
        }
    }
    return true;
}

// The `dec` / `test` expansions write flags, so they are only allowed when deadness can be
// proven; if it cannot be proven this returns E_UNSUPPORTED_INSN (not "form unavailable",
// because the bytes themselves are legal, they simply cannot be rewritten safely).
bool LoopExpansionAllowed(const std::vector<x86::InsnInfo>& infos) {
    for (std::size_t i = 0; i < infos.size(); ++i) {
        const x86::InsnInfo& info = infos[i];
        if (info.insn.kind != InsnKind::kLoop || info.map != x86::OpMap::kOneByte) {
            continue;
        }
        if (info.opcode == 0xE2 || info.opcode == 0xE3) {  // LOOP / JECXZ
            if (!x86::LoopFlagsProven(infos.data(), infos.size(), i)) {
                return false;
            }
        }
    }
    return true;
}

int EmitTrampoline(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                   const skihook_rules& rules, CodeBuffer* out) {
    (void)rules;  // the x86 trampoline forms have no rule switches
    std::vector<x86::InsnInfo> infos;
    if (!DecodeAll(insns, count, &infos)) {
        return SKIHOOK_E_UNSUPPORTED_INSN;
    }
    if (!LoopExpansionAllowed(infos)) {
        return SKIHOOK_E_UNSUPPORTED_INSN;
    }

    x86::RelocPlan plan;
    if (!x86::EmitTrampolineAt(infos.data(), infos.size(), resume_pc, block_addr, out, &plan)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    // The tail jump back must be a direct jump: PUSH;RET would be judged by the CET shadow
    // stack as "a ret without a matching call".
    // In the flat 32-bit address space rel32 is always reachable, so this path is unreachable
    // in a real process; it still stays fail-closed.
    if (plan.tail_absolute) {
        SKIHOOK_LOGW("skihook: trampoline block 0x%llx is out of rel32 range from 0x%llx, cannot jump back",
                     static_cast<unsigned long long>(block_addr), static_cast<unsigned long long>(resume_pc));
        return SKIHOOK_E_NO_NEAR_MEMORY;
    }
    return SKIHOOK_OK;
}

bool EmitAbsoluteJumpOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules& site, CodeBuffer* out) {
    (void)site;  // the x86 `PUSH imm32; RET` clobbers no general-purpose register
    return x86::EmitAbsoluteJump(from, to, 0, out);
}

const SiteOps kX86SiteOps = {
    "x86",
    x86::kLandingPadBytes,
    kMaxOutPerInsn,
    kTailJumpMax,
    kMaxInsnCount,
    kReadWindowMax,
    kBoundaryScan,
    5,  // short form: E9 rel32
    6,  // long form: PUSH imm32; RET
    0,  // atomic write: no 8-byte aligned block write on 32-bit, use block write
    &DecodeSite,
    &IsTerminator,
    &IsPadding,
    &EmitTrampoline,
    &EmitAbsoluteJumpOp,
};

}  // namespace

const SiteOps* GetX86SiteOps() {
    return &kX86SiteOps;
}

}  // namespace routing
}  // namespace skihook
