// Assembly layer for the arm ArchOps: plugs the decoder and the three-pass layout into
// the frozen contract.
// This only decides "which form / which bytes to write"; all byte semantics come from
// the decoder and the relocator.
#include "arch/arm/arm_arch.h"

#include <vector>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm {

// Provided by trampoline.cpp: the position-independent version of ArchOps::emit_relocated
// (see the notes in that file).
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out);

namespace {

constexpr std::int64_t kImm24Max = 0x01FFFFFC;   // +32MB - 4
constexpr std::int64_t kImm24Min = -0x02000000;  // -32MB
constexpr std::int64_t kImm25Max = 0x00FFFFFE;   // +16MB - 2 (T32 B.W / BL)
constexpr std::int64_t kImm25Min = -0x01000000;  // -16MB

void Put16(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
}

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

bool FitsImm24(std::uint64_t at, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (at + 8u));
    return delta >= kImm24Min && delta <= kImm24Max;
}

bool FitsImm25(std::uint64_t at, std::uint64_t target) {
    const std::int64_t delta = static_cast<std::int64_t>(target - (at + 4u));
    return (delta % 2 == 0) && delta >= kImm25Min && delta <= kImm25Max;
}

void EmitT32BranchWide(std::uint8_t* dst, std::uint32_t hw2_base, std::uint64_t at, std::uint64_t target) {
    const std::uint32_t imm = static_cast<std::uint32_t>(static_cast<std::int64_t>(target - (at + 4u))) & 0x01FFFFFFu;
    const std::uint32_t s = (imm >> 24) & 1u;
    // I1 = NOT(J1 EOR S), I2 = NOT(J2 EOR S): when S = 1 the J bits must flip as well.
    const std::uint32_t j1 = (((imm >> 23) & 1u) ^ s) ^ 1u;
    const std::uint32_t j2 = (((imm >> 22) & 1u) ^ s) ^ 1u;
    Put16(dst, 0xF000u | (s << 10) | ((imm >> 12) & 0x3FFu));
    Put16(dst + 2, hw2_base | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FFu));
}

// ArchOps::decode only hands out a DecodedInsn (the contract is frozen); the caller
// guarantees that max_insn_len bytes are readable.
// The execution state comes from the site mode: the A32 and T32 encodings are completely
// different and cannot be guessed from the bytes (see decoder.h).
bool DecodeOp(std::uint64_t pc, const std::uint8_t* code, DecodedInsn* out) {
    if (code == nullptr || out == nullptr) {
        return false;
    }
    InsnInfo info;
    if (!Decode(GetArmSiteMode(), pc, code, &info)) {
        return false;
    }
    *out = info.insn;
    return true;
}

bool EmitPatchOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out) {
    (void)site_rules;  // ARM32 jump forms use no optional scratch; the rules never affect encoding
    return EmitPatch(GetArmSiteMode(), from, to, out);
}

// The closure bridge is only compiled in when SKIHOOK_ENABLE_INSTRUMENT=ON; when it is
// off this honestly returns failure, and the bridge's emitting source file is not built.
bool EmitClosureBridgeOp(const BridgeConfig* cfg, CodeBuffer* out) {
#if defined(SKIHOOK_INSTRUMENT_ENABLED)
    return cfg != nullptr && EmitClosureBridge(*cfg, out);
#else
    (void)cfg;
    (void)out;
    return false;
#endif
}

std::uint64_t NormalizeTargetOp(std::uint64_t address) {
    return NormalizeTarget(address);
}

const ArchOps kArmOps = {
    "arm",
    4,            // max_insn_len: a 32-bit T32 instruction is 4 bytes as well
    4,            // min_patch_bytes: a single A32 B
    0x01000000u,  // branch_range: the +/-16MB of T32 B.W (A32 B is +/-32MB, so take the smaller)
    &DecodeOp,   &EmitPatchOp, &EmitRelocatedOp, &EmitClosureBridgeOp, &NormalizeTargetOp,
};

}  // namespace

const ArchOps* ArmArchOps() {
    return &kArmOps;
}

std::uint64_t NormalizeTarget(std::uint64_t address) {
    // bit0 = 1 means a Thumb function: clear the state bit to get the real instruction address.
    if ((address & 1u) != 0) {
        SetArmSiteMode(Mode::kT32);
        return address & ~static_cast<std::uint64_t>(1u);
    }
    SetArmSiteMode(Mode::kA32);
    return address;
}

bool EmitPatch(Mode mode, std::uint64_t from, std::uint64_t to, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    if (mode == Mode::kA32) {
        // A32 `LDR PC` does not switch the ARM/Thumb state, so a cross-state target cannot
        // be encoded within 8 bytes.
        if ((to & 1u) != 0) {
            return false;
        }
        if (FitsImm24(from, to)) {
            std::uint8_t bytes[4] = {};
            Put32(bytes, 0xEA000000u | (static_cast<std::uint32_t>((to - (from + 8u)) >> 2) & 0x00FFFFFFu));
            return out->Append(bytes, 4);
        }
        std::uint8_t bytes[8] = {};
        Put32(bytes, 0xE51FF004u);  // LDR PC,[PC,#-4]: PC reads site+8, i.e. the word right after
        Put32(bytes + 4, static_cast<std::uint32_t>(to));
        return out->Append(bytes, 8);
    }
    // T32: `LDR.W PC` cannot switch to ARM state from Thumb state, so only Thumb targets
    // are accepted.
    if ((to & 1u) == 0) {
        return false;
    }
    const std::uint64_t aligned = to & ~static_cast<std::uint64_t>(1u);
    if (FitsImm25(from, aligned)) {
        std::uint8_t bytes[4] = {};
        EmitT32BranchWide(bytes, 0x9000u, from, aligned);
        return out->Append(bytes, 4);
    }
    return EmitAbsoluteJump(mode, from, to, out);
}

}  // namespace arm

const ArchOps* GetArmArchOps() {
    return arm::ArmArchOps();
}

}  // namespace skihook
