// Site rules for arm: decoding / terminator instructions / padding detection /
// trampoline emission.
// Both execution states share one SiteOps; the state is decided by GetArmSiteMode()
// (bit0 of a Thumb function pointer has already been cleared and registered by
// ArchOps::normalize_target).
#include "arch/arm/arm_site.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <skihook/status.h>

#include "arch/arm/arm_arch.h"
#include "arch/arm/decoder/decoder.h"
#include "arch/arm/relocator/ir.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace routing {
namespace {

// Max bytes one instruction may take in the trampoline: an IT block member = 2 for the
// inverted conditional branch + 10/12 for the absolute jump = 14, doubled for headroom.
constexpr std::uint32_t kMaxOutPerInsn = arm::kMaxOutPerInsn;
// Longest tail-jump-back form: T32 `NOP; LDR.W PC,[PC,#0]; .word` = 10.
constexpr std::uint32_t kTailJumpMax = arm::kTailJumpMax;
// Max number of instructions the footprint may cover: an IT block alone is 5, plus
// headroom.
constexpr std::uint32_t kMaxInsnCount = 16;
// Upper bound of the head read window: footprint + one longest instruction + boundary
// scan headroom.
constexpr std::size_t kReadWindowMax = 128;
// Headroom for the forward scan of the boundary proof.
constexpr std::uint32_t kBoundaryScan = 32;
// Max size of a T32 IT block: the IT itself 2 + four 32-bit instructions = 18.
constexpr std::uint32_t kMaxGroupBytes = 18;

std::uint32_t ReadWord(const std::uint8_t* p) {
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

DecodeOutcome DecodeSite(std::uint64_t pc, const std::uint8_t* code, std::size_t available, DecodedInsn* out) {
    arm::InsnInfo info;
    if (arm::Decode(arm::GetArmSiteMode(), pc, code, available, &info)) {
        *out = info.insn;
        return DecodeOutcome::kOk;
    }
    return info.reject == arm::RejectReason::kTruncated ? DecodeOutcome::kTruncated : DecodeOutcome::kUnsupported;
}

// Terminator instructions: the decoding stage already labels "unconditional control
// transfer / exception" uniformly as kBranch
// (B, BX/BLX Rm, MOV PC, POP/LDM {...,PC}, LDR PC, TBB/TBH, SVC/BKPT/UDF).
// BL / BLX (with link) and b.cond are not terminators.
bool IsTerminator(const DecodedInsn& insn) {
    return insn.kind == InsnKind::kBranch;
}

// Only NOP counts as padding: A32 uses the 4-byte nop word, T32 the 0xBF00 halfword.
bool IsPadding(const std::uint8_t* bytes, std::size_t size) {
    if (bytes == nullptr || size == 0) {
        return false;
    }
    if (arm::GetArmSiteMode() == arm::Mode::kA32) {
        if (size % 4 != 0) {
            return false;
        }
        for (std::size_t offset = 0; offset < size; offset += 4) {
            if (ReadWord(bytes + offset) != 0xE320F000u) {
                return false;
            }
        }
        return true;
    }
    if (size % 2 != 0) {
        return false;
    }
    for (std::size_t offset = 0; offset < size; offset += 2) {
        if ((bytes[offset] == 0x00 && bytes[offset + 1] == 0xBF) == false) {
            return false;
        }
    }
    return true;
}

int EmitTrampoline(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                   const skihook_rules& rules, CodeBuffer* out) {
    if (insns == nullptr || count == 0) {
        return SKIHOOK_E_UNSUPPORTED_INSN;
    }
    const arm::Mode mode = arm::GetArmSiteMode();
    std::vector<arm::InsnInfo> infos(count);
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t available = insns[i].length == 0 ? arm::kMaxInsnSize : insns[i].length;
        if (!arm::Decode(mode, insns[i].pc, insns[i].raw, available, &infos[i])) {
            return SKIHOOK_E_UNSUPPORTED_INSN;
        }
    }
    (void)rules;  // ARM32 has no rule-dependent form (there is no literal pool alignment option)

    arm::PlanOptions options;
    options.tramp_known = true;                           // install knows block addr, keep relative branches
    options.scratch_mask = rules.relocated.scratch_regs;  // the trampoline is the relocated group
    if (!arm::EmitTrampolineAt(infos.data(), infos.size(), resume_pc, block_addr, options, out, nullptr)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    return SKIHOOK_OK;
}

bool EmitAbsoluteJumpOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules& site, CodeBuffer* out) {
    (void)site;  // absolute ARM32 jump `LDR PC,[PC,#-4]`: no GPR used, literal 4-byte aligned
    return arm::EmitAbsoluteJump(arm::GetArmSiteMode(), from, to, out);
}

// IT block: returns the whole block size in bytes (including the IT itself); the
// footprint must extend to the end of the block.
std::uint32_t GroupSpan(std::uint64_t pc, const std::uint8_t* code, std::size_t available, const DecodedInsn& insn) {
    (void)pc;
    arm::InsnInfo info;
    if (!arm::Decode(arm::Mode::kT32, insn.pc, code, available, &info)) {
        return 0;
    }
    return arm::GroupSpan(arm::Mode::kT32, code, available, info);
}

// How a generated block (veneer / trampoline) is written as a "branch target": Thumb
// state carries bit0, A32 state does not.
// The instruction encoding inside the block is decided by the current site's execution
// state, so the state bit is taken from the same mode registration (see decoder.h).
std::uint64_t CodeAddress(std::uint64_t block) {
    return arm::GetArmSiteMode() == arm::Mode::kT32 ? (block | 1u) : block;
}

const SiteOps kArmSiteOps = {
    "arm",
    0,               // landing pad: ARM32 has no entry requirement such as BTI
    kMaxOutPerInsn,  // 16
    kTailJumpMax,    // 10
    kMaxInsnCount,   // 16
    kReadWindowMax,  // 128
    kBoundaryScan,   // 32
    4,               // short form: A32 B / T32 B.W
    8,               // long form: A32 `LDR PC` / `LDR.W PC` when T32 is 4-byte aligned
    0,               // atomic write: ARM32 does no aligned store
    &DecodeSite,
    &IsTerminator,
    &IsPadding,
    &EmitTrampoline,
    &EmitAbsoluteJumpOp,
    &GroupSpan,
    kMaxGroupBytes,
    &CodeAddress,
};

}  // namespace

const SiteOps* GetArmSiteOps() {
    return &kArmSiteOps;
}

}  // namespace routing
}  // namespace skihook
