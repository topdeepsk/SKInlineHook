// arm64 site rules: decoding / terminator instructions / padding detection / trampoline emission.
// Instructions are fixed-length 4 bytes, so "instruction boundaries" hold naturally; this needs one whole
// class less boundary inference than x64.
#include "arch/arm64/arm64_site.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <skihook/status.h>

#include "arch/arm64/arm64_arch.h"
#include "arch/arm64/decoder/decoder.h"
#include "arch/arm64/relocator/ir.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace routing {
namespace {

// Max bytes per instruction inside the trampoline: a B.cond promoted to "inverted condition + LDR absolute
// jump" is 4 + 20 = 24.
constexpr std::uint32_t kMaxOutPerInsn = 24;
// Longest tail jump-back form: LDR xS,#8; BR xS; [NOP]; .quad = 20 bytes.
constexpr std::uint32_t kTailJumpMax = 20;
// Max instructions a footprint may cover: N is at most 16 bytes = 4 instructions; 2x headroom.
constexpr std::uint32_t kMaxInsnCount = 8;
// Upper bound of the head read window: longest form 16 + one instruction 4 + boundary-scan margin.
constexpr std::size_t kReadWindowMax = 64;
// Margin for the forward scan of the boundary proof.
constexpr std::uint32_t kBoundaryScan = 32;

std::uint32_t RawWord(const DecodedInsn& insn) {
    return static_cast<std::uint32_t>(insn.raw[0]) | (static_cast<std::uint32_t>(insn.raw[1]) << 8) |
           (static_cast<std::uint32_t>(insn.raw[2]) << 16) | (static_cast<std::uint32_t>(insn.raw[3]) << 24);
}

DecodeOutcome DecodeSite(std::uint64_t pc, const std::uint8_t* code, std::size_t available, DecodedInsn* out) {
    arm64::InsnInfo info;
    if (arm64::Decode(pc, code, available, &info)) {
        *out = info.insn;
        return DecodeOutcome::kOk;
    }
    return info.reject == arm64::RejectReason::kTruncated ? DecodeOutcome::kTruncated : DecodeOutcome::kUnsupported;
}

// Terminators: unconditional B (tail call), BR (indirect jump away), RET.
// BL returns, so it is not a terminator; B.cond only jumps away conditionally, so it is not one either.
bool IsTerminator(const DecodedInsn& insn) {
    if (insn.length != arm64::kInsnSize) {
        return false;
    }
    const std::uint32_t word = RawWord(insn);
    if ((word & 0xFC000000u) == arm64::kBranchBase) {  // B (BL excluded: that 0x94 bit is inside the mask)
        return true;
    }
    if ((word & 0xFFFFFC1Fu) == arm64::kBrBase) {  // BR Xn
        return true;
    }
    return (word & 0xFFFFFC1Fu) == 0xD65F0000u;  // RET Xn
}

// Padding recognizes only nop: other bytes may be another function or a literal pool; never guess.
bool IsPadding(const std::uint8_t* bytes, std::size_t size) {
    if (size % arm64::kInsnSize != 0) {
        return false;
    }
    for (std::size_t offset = 0; offset < size; offset += arm64::kInsnSize) {
        const std::uint32_t word = static_cast<std::uint32_t>(bytes[offset]) |
                                   (static_cast<std::uint32_t>(bytes[offset + 1]) << 8) |
                                   (static_cast<std::uint32_t>(bytes[offset + 2]) << 16) |
                                   (static_cast<std::uint32_t>(bytes[offset + 3]) << 24);
        if (word != arm64::kNop) {
            return false;
        }
    }
    return true;
}

int EmitTrampoline(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, std::uint64_t block_addr,
                   const skihook_rules& rules, CodeBuffer* out) {
    std::vector<arm64::InsnInfo> infos(count);
    for (std::size_t i = 0; i < count; ++i) {
        if (!arm64::Decode(insns[i].pc, insns[i].raw, &infos[i])) {
            return SKIHOOK_E_UNSUPPORTED_INSN;
        }
    }

    arm64::PlanOptions options;
    options.tramp_known = true;  // install path knows the block address; keep relative branches
    // The trampoline is a relocated group: literal alignment and the scratch whitelist both come from it.
    // The long form of a site patch goes through ArchOps::emit_patch, which uses the patch group; each path
    // uses its own rules.
    options.literal_align = rules.relocated.literal_align;  // 0 is treated as the default 4 by the layout
    options.scratch_mask = rules.relocated.scratch_regs;
    if (!arm64::EmitTrampolineAt(infos.data(), infos.size(), resume_pc, block_addr, options, out, nullptr)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    return SKIHOOK_OK;
}

bool EmitAbsoluteJumpOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules& site, CodeBuffer* out) {
    return arm64::EmitAbsoluteJump(from, to, site.literal_align, site.scratch_regs, out);
}

const SiteOps kArm64SiteOps = {
    "arm64",
    arm64::kLandingPadBytes,
    kMaxOutPerInsn,
    kTailJumpMax,
    kMaxInsnCount,
    kReadWindowMax,
    kBoundaryScan,
    4,   // short form: B imm26
    16,  // long form: LDR x17,#8; BR x17; .quad
    0,   // atomic write: arm64 patches here always use whole-block writes, no 4-byte aligned store
    &DecodeSite,
    &IsTerminator,
    &IsPadding,
    &EmitTrampoline,
    &EmitAbsoluteJumpOp,
};

}  // namespace

const SiteOps* GetArm64SiteOps() {
    return &kArm64SiteOps;
}

}  // namespace routing
}  // namespace skihook
