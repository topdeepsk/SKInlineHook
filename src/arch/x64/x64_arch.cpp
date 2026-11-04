// Assembly layer for the x64 ArchOps: wires the existing decoder and form generation into the
// frozen contract.
// This file only decides "which instruction / which bytes are written"; all byte semantics come
// from the decoder and the relocator.
#include "arch/x64/x64_arch.h"

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x64 {

// Provided by trampoline.cpp: the "position-independent" variant of ArchOps::emit_relocated
// (see the notes in that file).
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out);

namespace {

// The +/-2GB check uses unsigned wraparound.
constexpr std::uint64_t kRel32PosMax = 0x7FFFFFFFull;
constexpr std::uint64_t kRel32NegMin = 0xFFFFFFFF80000000ull;

bool FitsRel32(std::uint64_t next_pc, std::uint64_t target) {
    const std::uint64_t delta = target - next_pc;
    return delta <= kRel32PosMax || delta >= kRel32NegMin;
}

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

void Put64(std::uint8_t* p, std::uint64_t value) {
    Put32(p, static_cast<std::uint32_t>(value & 0xFFFFFFFFull));
    Put32(p + 4, static_cast<std::uint32_t>(value >> 32));
}

// ArchOps::decode only hands out DecodedInsn (the contract is frozen); the caller guarantees
// max_insn_len readable bytes.
bool DecodeOp(std::uint64_t pc, const std::uint8_t* code, DecodedInsn* out) {
    if (code == nullptr || out == nullptr) {
        return false;
    }
    InsnInfo info;
    if (!Decode(pc, code, kMaxInsnLen, &info)) {
        return false;
    }
    *out = info.insn;
    return true;
}

bool EmitPatchOp(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out) {
    (void)site_rules;  // the long form of this architecture uses no optional scratch, so the
                       // rules do not affect the encoding
    return EmitPatch(from, to, out);
}

// The closure bridge is only compiled in when SKIHOOK_ENABLE_INSTRUMENT=ON; when it is off this
// path reports failure truthfully,
// and the bridge's emission source file does not take part in the build.
bool EmitClosureBridgeOp(const BridgeConfig* cfg, CodeBuffer* out) {
#if defined(SKIHOOK_INSTRUMENT_ENABLED)
    return cfg != nullptr && EmitClosureBridge(*cfg, out);
#else
    (void)cfg;
    (void)out;
    return false;
#endif
}

const ArchOps kX64Ops = {
    "x64",
    kMaxInsnLen,  // 15: hard upper bound on x86 instruction length
    5,            // min_patch_bytes: E9 rel32
    0x80000000u,  // branch_range: the +/-2GB reach of rel32, used for near allocation
    &DecodeOp,   &EmitPatchOp, &EmitRelocatedOp, &EmitClosureBridgeOp,
};

}  // namespace

const ArchOps* X64ArchOps() {
    return &kX64Ops;
}

bool EmitPatch(std::uint64_t from, std::uint64_t to, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }

    if (FitsRel32(from + 5, to)) {
        std::uint8_t bytes[5] = {0xE9};
        Put32(bytes + 1, static_cast<std::uint32_t>(to - (from + 5)));
        return out->Append(bytes, 5);
    }
    // FF 25 [RIP+0] is followed immediately by the 8-byte target; it is distance independent
    // and does not clobber registers.
    return EmitAbsoluteJump(from, to, 0, out);
}

// Absolute form: position independent (RIP-relative disp32 = 0, taking the 8 bytes that follow
// immediately), so neither from nor literal_align participates in the encoding. The site's long
// form and the veneer share this copy.
bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, CodeBuffer* out) {
    (void)from;
    (void)literal_align;
    if (out == nullptr) {
        return false;
    }
    std::uint8_t bytes[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    Put64(bytes + 6, to);
    return out->Append(bytes, sizeof(bytes));
}

}  // namespace x64

const ArchOps* GetX64ArchOps() {
    return x64::X64ArchOps();
}

}  // namespace skihook
