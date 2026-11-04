// Assembly layer for arm64 ArchOps: wires the decoder and the three-pass layout into the frozen contract.
// All this layer does is "pick which instruction / write which bytes"; byte semantics come entirely from
// the decoder and the relocator.
#include "arch/arm64/arm64_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm64 {

// Provided by trampoline.cpp: the position-independent version of ArchOps::emit_relocated (see that file).
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out);

namespace {

constexpr std::int64_t kImm26Max = 0x7FFFFFC;   // +128MB - 4
constexpr std::int64_t kImm26Min = -0x8000000;  // -128MB

bool FitsImm26(std::uint64_t at, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - at);
    return delta >= kImm26Min && delta <= kImm26Max;
}

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

// ArchOps::decode yields only a DecodedInsn (contract frozen); caller guarantees 4 readable bytes.
bool DecodeOp(std::uint64_t pc, const std::uint8_t* code, DecodedInsn* out) {
    if (code == nullptr || out == nullptr) {
        return false;
    }
    InsnInfo info;
    if (!Decode(pc, code, &info)) {
        return false;
    }
    *out = info.insn;
    return true;
}

bool EmitPatchOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out) {
    return EmitPatch(from, to, site_rules, out);
}

// The closure bridge is compiled in only when SKIHOOK_ENABLE_INSTRUMENT=ON; when off, report failure
// truthfully and the bridge emission source file is excluded from the build.
bool EmitClosureBridgeOp(const BridgeConfig* cfg, CodeBuffer* out) {
#if defined(SKIHOOK_INSTRUMENT_ENABLED)
    return cfg != nullptr && EmitClosureBridge(*cfg, out);
#else
    (void)cfg;
    (void)out;
    return false;
#endif
}

const ArchOps kArm64Ops = {
    "arm64",
    4,           // max_insn_len: A64 instructions are fixed-length
    4,           // min_patch_bytes: a single B
    0x8000000u,  // branch_range: +/-128MB of B, used for near allocation
    &DecodeOp,  &EmitPatchOp, &EmitRelocatedOp, &EmitClosureBridgeOp,
};

}  // namespace

const ArchOps* Arm64ArchOps() {
    return &kArm64Ops;
}

bool EmitPatch(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }

    // Smallest footprint first: within range, only a 4-byte B is ever used.
    if (FitsImm26(from, to)) {
        std::uint8_t bytes[4] = {};
        Put32(bytes, kBranchBase | (static_cast<std::uint32_t>((to - from) >> 2) & 0x03FFFFFFu));
        return out->Append(bytes, 4);
    }
    // 16-byte form: LDR xS,#8; BR xS; .quad. Shares the same encoding as the veneer / trampoline.
    // The long form always clobbers scratch, so the patch group rules must be honored here: stay
    // within the scratch whitelist, and pick 16/20 bytes according to literal_align (site_rules ==
    // nullptr only occurs in reachability probing and never emits bytes).
    const std::uint32_t align = site_rules != nullptr ? site_rules->literal_align : 0;
    const std::uint32_t mask = site_rules != nullptr ? site_rules->scratch_regs : 0;
    return EmitAbsoluteJump(from, to, align, mask, out);
}

}  // namespace arm64

const ArchOps* GetArm64ArchOps() {
    return arm64::Arm64ArchOps();
}

}  // namespace skihook
