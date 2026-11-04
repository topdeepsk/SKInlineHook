// Assembly layer of the x86 ArchOps: it wires the decoder and form generation into the
// frozen contract. This file only decides "which instruction to choose / which bytes to
// write"; all byte semantics come from the decoder and the relocator.
#include "arch/x86/x86_arch.h"

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x86 {

// Provided by trampoline.cpp: the "position-independent" version of
// ArchOps::emit_relocated (see the notes in that file).
bool EmitRelocatedOp(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out);

namespace {

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

// ArchOps::decode only hands out a DecodedInsn (the contract is frozen); the caller
// guarantees that max_insn_len bytes are readable.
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
    (void)site_rules;  // long form uses no optional scratch, so rules do not affect it
    return EmitPatch(from, to, out);
}

// The closure bridge is only compiled in when SKIHOOK_ENABLE_INSTRUMENT=ON; when it is off
// this honestly reports failure, and the bridge's emission source file is not part of the
// build.
bool EmitClosureBridgeOp(const BridgeConfig* cfg, CodeBuffer* out) {
#if defined(SKIHOOK_INSTRUMENT_ENABLED)
    return cfg != nullptr && EmitClosureBridge(*cfg, out);
#else
    (void)cfg;
    (void)out;
    return false;
#endif
}

const ArchOps kX86Ops = {
    "x86",
    kMaxInsnLen,  // 15: hard upper limit on x86 instruction length
    5,            // min_patch_bytes: E9 rel32
    0x80000000u,  // branch_range: the +-2GB reach of rel32, used for near allocation
    &DecodeOp,   &EmitPatchOp, &EmitRelocatedOp, &EmitClosureBridgeOp,
};

}  // namespace

const ArchOps* X86ArchOps() {
    return &kX86Ops;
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
    // PUSH imm32; RET. Reachable across the whole 32-bit space and clobbers no register;
    // PUSH subtracts 4 and RET adds 4, so the net stack change is zero.
    return EmitAbsoluteJump(from, to, 0, out);
}

// Absolute form. Note that `FF 25 imm32` cannot be used: that is `jmp dword ptr [imm32]`,
// which jumps to "the pointer stored at that address" rather than to the address itself;
// PUSH/RET is the only register-preserving absolute jump.
bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, CodeBuffer* out) {
    (void)from;
    (void)literal_align;
    if (out == nullptr) {
        return false;
    }
    std::uint8_t bytes[6] = {0x68};
    Put32(bytes + 1, static_cast<std::uint32_t>(to));
    bytes[5] = 0xC3;
    return out->Append(bytes, sizeof(bytes));
}

}  // namespace x86

const ArchOps* GetX86ArchOps() {
    return x86::X86ArchOps();
}

}  // namespace skihook
