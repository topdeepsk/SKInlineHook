// The arm32 closure bridge.
//
// A site may be A32 or T32 (decided by bit0 of the function pointer), while neither
// `LDR.W PC` nor `B.W` can switch execution state, so a Thumb site must jump to Thumb
// code. Only **one A32 body** is emitted here; Thumb sites get a 12-byte state-switch
// thunk in front of it:
//
//   Thumb entry                                  ARM body
//   P+0  ldr.w r12, [pc, #4]                     sub sp, sp, #816
//   P+4  bx    r12     <- bit0=0 -> switch to ARM  save r0-r12 / lr / apsr / sp / pc
//   P+6  nop (align)                             save d0-d31
//   P+8  .word <P+12>                            blx dispatcher
//   P+12 body                                    restore -> ldr pc, [sp,#-16]
//
// The epilogue uses `ldr pc, [sp, #-16]`: on ARMv7 LDR pc switches ARM/Thumb state
// according to bit0, so **both paths (pc unchanged / pc changed) are exact**, and it
// occupies no general-purpose register.
//
// Frame layout: [0..800) = skihook_register_context, [800] = jump target slot,
// [808..816) reserved.
// The general-purpose registers of ctx are 64-bit slots, so 32-bit registers must be
// written zero-extended (high half explicitly cleared), otherwise the handler reads
// leftover bytes on the stack.
#include "arch/arm/arm_arch.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <skihook/register_context.h>

#include "arch/arm/decoder/decoder.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm {
namespace {

constexpr std::uint32_t kFrameBytes = 816;
constexpr std::uint32_t kSlotOffset = static_cast<std::uint32_t>(sizeof(skihook_register_context));

constexpr std::size_t kGpOffset = offsetof(skihook_register_context, gp);
constexpr std::size_t kSpOffset = offsetof(skihook_register_context, sp);
constexpr std::size_t kPcOffset = offsetof(skihook_register_context, pc);
constexpr std::size_t kFlagsOffset = offsetof(skihook_register_context, flags);
constexpr std::size_t kFpOffset = offsetof(skihook_register_context, fp);

static_assert(kFrameBytes % 8 == 0, "frame must stay 8-byte aligned");
static_assert(kSlotOffset + 8 <= kFrameBytes, "frame must hold context and slot");

constexpr std::uint32_t kLr = 14;

// A32 imm12 is imm8 plus a rotate by an even amount: F must be expressible that way.
bool ArmImm12(std::uint32_t value, std::uint32_t* imm12) {
    for (std::uint32_t rotate = 0; rotate < 16; ++rotate) {
        const std::uint32_t shift = rotate * 2;
        const std::uint32_t rotated = shift == 0 ? value : ((value << shift) | (value >> (32 - shift)));
        if (rotated <= 0xFFu) {
            *imm12 = (rotate << 8) | rotated;
            return true;
        }
    }
    return false;
}

std::uint32_t AddSubSp(bool sub, std::uint32_t imm12) {
    return (sub ? 0xE24DD000u : 0xE28DD000u) | (imm12 & 0xFFFu);
}

std::uint32_t StrSp(std::uint32_t reg, std::uint32_t offset) {
    return 0xE58D0000u | (reg << 12) | offset;
}
std::uint32_t LdrSp(std::uint32_t reg, std::uint32_t offset) {
    return 0xE59D0000u | (reg << 12) | offset;
}

// vstr/vldr dN, [sp, #offset]: off must be a multiple of 4; 32-bit VFP single-register
// access.
std::uint32_t VstrVldr(bool load, std::uint32_t reg, std::uint32_t offset) {
    const std::uint32_t base = load ? 0xED9D0B00u : 0xED8D0B00u;
    const std::uint32_t d_bit = (reg >= 16) ? (1u << 22) : 0u;
    return base | d_bit | ((reg & 0xFu) << 12) | ((offset / 4) & 0xFFu);
}

std::uint32_t MovWide(bool top, std::uint32_t reg, std::uint32_t imm16) {
    return (top ? 0xE3400000u : 0xE3000000u) | (((imm16 >> 12) & 0xFu) << 16) | (reg << 12) | (imm16 & 0xFFFu);
}

std::uint32_t Blx(std::uint32_t reg) {
    return 0xE12FFF30u | reg;
}
constexpr std::uint32_t kMovR0Sp = 0xE1A0000Du;
constexpr std::uint32_t kMrsR0Apsr = 0xE10F0000u;
constexpr std::uint32_t kMsrApsrR0 = 0xE128F000u;
// ldr pc, [sp, #-16]: the negative-offset form with U=0; the target comes from the slot
// (no register involved).
constexpr std::uint32_t kLdrPcNeg16 = 0xE51DF010u;

class Code {
public:
    void Word(std::uint32_t value) {
        Half(static_cast<std::uint16_t>(value & 0xFFFFu));
        Half(static_cast<std::uint16_t>(value >> 16));
    }
    void Half(std::uint16_t value) {
        bytes_.push_back(static_cast<std::uint8_t>(value & 0xFFu));
        bytes_.push_back(static_cast<std::uint8_t>(value >> 8));
    }
    bool Flush(CodeBuffer* out) const { return out->Append(bytes_.data(), bytes_.size()); }

private:
    std::vector<std::uint8_t> bytes_;
};

}  // namespace

bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    std::uint32_t frame_imm12 = 0;
    if (!ArmImm12(kFrameBytes, &frame_imm12)) {
        return false;
    }

    const bool thumb_site = GetArmSiteMode() == Mode::kT32;
    const std::uint32_t body_addr = static_cast<std::uint32_t>(cfg.block_addr + (thumb_site ? 12u : 0u));

    // Thumb site: switch to ARM state first. The literal of the state-switch thunk is the
    // address of the A32 body (bit0 = 0).
    std::uint16_t thunk[4] = {};
    if (thumb_site) {
        thunk[0] = 0xF8DFu;  // ldr.w r12, [pc, #4]: low halfword
        thunk[1] = 0xC004u;  // high halfword (imm12 = 4 -> the literal lands at P+8)
        thunk[2] = 0x4760u;  // bx r12
        thunk[3] = 0xBF00u;  // nop: aligns the literal to P+8
    }

    std::vector<std::uint32_t> code;
    code.reserve(160);
    const auto emit = [&code](std::uint32_t word) { code.push_back(word); };

    emit(AddSubSp(/*sub=*/true, frame_imm12));
    // Spill the low 32 bits first (r0-r12 each own an 8-byte slot), then clear the high
    // halves uniformly with r3=0.
    for (std::uint32_t reg = 0; reg <= 12; ++reg) {
        emit(StrSp(reg, static_cast<std::uint32_t>(kGpOffset + reg * 8)));
    }
    emit(StrSp(kLr, static_cast<std::uint32_t>(kGpOffset + kLr * 8)));
    emit(0xE3A03000u);  // mov r3, #0 (r3 is already saved)
    for (std::uint32_t reg = 0; reg <= 12; ++reg) {
        emit(StrSp(3, static_cast<std::uint32_t>(kGpOffset + reg * 8 + 4)));
    }
    emit(StrSp(3, static_cast<std::uint32_t>(kGpOffset + kLr * 8 + 4)));

    // flags (only the NZCVQ-style condition bits are taken from APSR; high half cleared)
    emit(kMrsR0Apsr);
    emit(StrSp(0, static_cast<std::uint32_t>(kFlagsOffset)));
    emit(StrSp(3, static_cast<std::uint32_t>(kFlagsOffset + 4)));
    // ctx->sp = the sp at the hit point
    emit(0xE28D0000u | frame_imm12);  // add r0, sp, #kFrameBytes
    emit(StrSp(0, static_cast<std::uint32_t>(kSpOffset)));
    emit(StrSp(3, static_cast<std::uint32_t>(kSpOffset + 4)));
    // ctx->pc = the hit point (32-bit)
    const std::uint32_t hit_low = static_cast<std::uint32_t>(cfg.hit_pc & 0xFFFFFFFFull);
    emit(MovWide(false, 0, hit_low & 0xFFFFu));
    emit(MovWide(true, 0, (hit_low >> 16) & 0xFFFFu));
    emit(StrSp(0, static_cast<std::uint32_t>(kPcOffset)));
    emit(StrSp(3, static_cast<std::uint32_t>(kPcOffset + 4)));
    // d0-d31 are always saved
    for (std::uint32_t reg = 0; reg < 32; ++reg) {
        emit(VstrVldr(false, reg, static_cast<std::uint32_t>(kFpOffset + reg * 8)));
    }

    // dispatcher(ctx, record): r0 = ctx, r1 = record, r3 = entry
    emit(kMovR0Sp);
    const std::uint32_t record = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(cfg.record));
    emit(MovWide(false, 1, record & 0xFFFFu));
    emit(MovWide(true, 1, (record >> 16) & 0xFFFFu));
    const std::uint32_t dispatcher = static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(cfg.dispatcher));
    emit(MovWide(false, 3, dispatcher & 0xFFFFu));
    emit(MovWide(true, 3, (dispatcher >> 16) & 0xFFFFu));
    emit(Blx(3));
    emit(StrSp(0, kSlotOffset));  // return value = final jump target (including the Thumb state bit)

    for (std::uint32_t reg = 0; reg < 32; ++reg) {
        emit(VstrVldr(true, reg, static_cast<std::uint32_t>(kFpOffset + reg * 8)));
    }
    emit(LdrSp(0, static_cast<std::uint32_t>(kFlagsOffset)));
    emit(kMsrApsrR0);
    for (std::uint32_t reg = 0; reg <= 12; ++reg) {
        emit(LdrSp(reg, static_cast<std::uint32_t>(kGpOffset + reg * 8)));
    }
    emit(LdrSp(kLr, static_cast<std::uint32_t>(kGpOffset + kLr * 8)));
    emit(AddSubSp(/*sub=*/false, frame_imm12));
    emit(kLdrPcNeg16);  // the slot sits at sp-16

    // Output: for a Thumb site write the 12-byte state-switch thunk first (4 halfwords +
    // a 4-byte literal), then the A32 body.
    Code buffer;
    if (thumb_site) {
        buffer.Half(thunk[0]);
        buffer.Half(thunk[1]);
        buffer.Half(thunk[2]);
        buffer.Half(thunk[3]);
        buffer.Word(body_addr);
    }
    for (const std::uint32_t word : code) {
        buffer.Word(word);
    }
    return buffer.Flush(out);
}

}  // namespace arm
}  // namespace skihook
