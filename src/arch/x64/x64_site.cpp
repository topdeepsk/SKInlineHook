// Site rules for x64: decoding / terminator instructions / padding detection / trampoline
// emission.
// The routing flow is not here; this file only answers "what this byte sequence means on x64".
#include "arch/x64/x64_site.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include <skihook/status.h>

#include "arch/x64/decoder/decoder.h"
#include "arch/x64/relocator/ir.h"
#include "arch/x64/x64_arch.h"
#include "core/diag/log.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace routing {
namespace {

// Maximum number of bytes a single instruction occupies in the trampoline.
constexpr std::uint32_t kMaxOutPerInsn = 22;
// The longest form of the tail jump back: FF 25 + .quad.
constexpr std::uint32_t kTailJumpMax = 14;
// Maximum number of instructions the footprint may cover: N has a 5-byte lower bound and each
// instruction is at least 1 byte, so 16 is always enough.
constexpr std::uint32_t kMaxInsnCount = 16;
// Upper bound of the head read window: max N (32) + one 15-byte instruction + margin for the
// boundary scan.
constexpr std::size_t kReadWindowMax = 96;
// Margin for the forward scan of the boundary proof.
constexpr std::uint32_t kBoundaryScan = 32;
constexpr std::uint8_t kNop = 0x90;
constexpr std::uint8_t kInt3 = 0xCC;

DecodeOutcome DecodeSite(std::uint64_t pc, const std::uint8_t* code, std::size_t available, DecodedInsn* out) {
    x64::InsnInfo info;
    if (x64::Decode(pc, code, available, &info)) {
        *out = info.insn;
        return DecodeOutcome::kOk;
    }
    return info.reject == x64::RejectReason::kTruncated ? DecodeOutcome::kTruncated : DecodeOutcome::kUnsupported;
}

// Terminator instruction: the "valid instruction sequence" ends here. Note that ret is not a
// function boundary,
// it only means the following bytes must be handled separately as "padding / valid instruction".
// Only DecodedInsn is available here (the contract is frozen), so the raw bytes are decoded once
// more to recover the opcode details.
bool IsTerminator(const DecodedInsn& insn) {
    x64::InsnInfo info;
    if (!x64::Decode(insn.pc, insn.raw, x64::kMaxInsnLen, &info)) {
        return false;
    }
    if (info.map == x64::OpMap::kOneByte) {
        switch (info.opcode) {
            case 0xC2:  // ret imm16
            case 0xC3:  // ret
            case 0xE9:  // jmp rel32
            case 0xEB:  // jmp rel8
                return true;
            case 0xFF:  // jmp r/m64 (/4, /5) -- indirect jump elsewhere, never returns here
                return info.reg == 4 || info.reg == 5;
            default:
                return false;
        }
    }
    return info.map == x64::OpMap::k0F && info.opcode == 0x0B;  // UD2
}

bool IsPadding(const std::uint8_t* bytes, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        if (bytes[i] != kInt3 && bytes[i] != kNop) {
            return false;
        }
    }
    return true;
}

bool DecodeAll(const DecodedInsn* insns, std::size_t count, std::vector<x64::InsnInfo>* out) {
    out->resize(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (!x64::Decode(insns[i].pc, insns[i].raw, x64::kMaxInsnLen, &(*out)[i])) {
            return false;
        }
    }
    return true;
}

int EmitTrampoline(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                   const skihook_rules& rules, CodeBuffer* out) {
    (void)rules;  // the x64 trampoline forms have no rule switches
    std::vector<x64::InsnInfo> infos;
    if (!DecodeAll(insns, count, &infos)) {
        return SKIHOOK_E_UNSUPPORTED_INSN;
    }

    x64::RelocPlan plan;
    if (!x64::EmitTrampolineAt(infos.data(), infos.size(), resume_pc, block_addr, out, &plan)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    // The jump back to T+N must be a direct jump: FF 25 would jump into the middle of a function,
    // where no landing pad can exist.
    // A trampoline block outside rel32 range means "no near address available"; leave that to the
    // P4 veneer.
    if (plan.tail_absolute) {
        SKIHOOK_LOGW("skihook: trampoline block 0x%llx is out of rel32 range from 0x%llx, cannot jump back",
                     static_cast<unsigned long long>(block_addr), static_cast<unsigned long long>(resume_pc));
        return SKIHOOK_E_NO_NEAR_MEMORY;
    }
    return SKIHOOK_OK;
}

bool EmitAbsoluteJumpOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules& site, CodeBuffer* out) {
    (void)site;  // x64's `JMP [RIP+0]` does not clobber any general-purpose register
    return x64::EmitAbsoluteJump(from, to, 0, out);
}

const SiteOps kX64SiteOps = {
    "x64",
    x64::kLandingPadBytes,
    kMaxOutPerInsn,
    kTailJumpMax,
    kMaxInsnCount,
    kReadWindowMax,
    kBoundaryScan,
    5,   // short form: E9 rel32
    14,  // long form: FF 25 + .quad
    8,   // atomic write: E9 rel32 + 90 90 90 padded to 8 bytes, one aligned qword store
    &DecodeSite,
    &IsTerminator,
    &IsPadding,
    &EmitTrampoline,
    &EmitAbsoluteJumpOp,
};

}  // namespace

const SiteOps* GetX64SiteOps() {
    return &kX64SiteOps;
}

}  // namespace routing
}  // namespace skihook
