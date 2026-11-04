// Closure bridge for x86 (32-bit).
//
// Frame layout (ebp points at the frame start, frame = [esp, esp+832)):
//   [ +0x00 ]            jump target slot
//   [ +0x10 .. +0x330)  skihook_register_context
//   [ +0x330 .. +0x340) alignment slack
//
// 32-bit has no red zone and no trouble beyond "borrow a register to hold a 64-bit
// constant"; the epilogue likewise uses `jmp dword ptr [esp+disp32]` and consumes no
// general-purpose register.
// 64-bit fields (ctx->sp / pc / flags) are written zero-extended in 32-bit mode: the
// upper half is cleared explicitly, otherwise the handler would read leftover stack
// bytes.
#include "arch/x86/x86_arch.h"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

#include <skihook/register_context.h>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x86 {
namespace {

constexpr std::size_t kSlotOffset = 0x00;
constexpr std::size_t kCtxOffset = 0x10;
constexpr std::size_t kAlignmentSlack = 16;
constexpr std::size_t kFrameBytes = kCtxOffset + sizeof(skihook_register_context) + kAlignmentSlack;

constexpr std::size_t kGpOffset = offsetof(skihook_register_context, gp);
constexpr std::size_t kSpOffset = offsetof(skihook_register_context, sp);
constexpr std::size_t kPcOffset = offsetof(skihook_register_context, pc);
constexpr std::size_t kFlagsOffset = offsetof(skihook_register_context, flags);
constexpr std::size_t kFpOffset = offsetof(skihook_register_context, fp);

static_assert(kCtxOffset % 8 == 0, "context must stay 8-byte aligned");
static_assert(kFrameBytes <= 0x7FFFFFFF, "frame must fit imm32");

class ByteSink {
public:
    void U8(std::uint8_t value) { bytes_.push_back(value); }
    void U16(std::uint32_t value) {
        U8(static_cast<std::uint8_t>(value & 0xFFu));
        U8(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    }
    void U32(std::uint32_t value) {
        U16(value & 0xFFFFu);
        U16(value >> 16);
    }
    void Raw(std::initializer_list<std::uint8_t> values) {
        for (const std::uint8_t value : values) {
            U8(value);
        }
    }

    bool Flush(CodeBuffer* out) const { return out->Append(bytes_.data(), bytes_.size()); }

private:
    std::vector<std::uint8_t> bytes_;
};

// 32-bit register numbers (the subset eax/ecx/edx/ebx/esp/ebp/esi/edi) are expressed
// verbatim in ModRM.
constexpr std::uint8_t kEax = 0;
constexpr std::uint8_t kEbp = 5;

// mov [ebp+disp32], reg
void StoreReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(0x89);
    sink->U8(static_cast<std::uint8_t>(0x85 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void LoadReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(0x8B);
    sink->U8(static_cast<std::uint8_t>(0x85 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

// Write a 64-bit field whose low 32 bits are meaningful and whose high 32 bits must be
// cleared.
void StoreRegZeroExtended(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    StoreReg(sink, reg, offset);
    sink->Raw({0xC7, 0x85});
    sink->U32(static_cast<std::uint32_t>(offset + 4));
    sink->U32(0);
}

void StoreXmm(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->Raw({0xF3, 0x0F, 0x7F});
    sink->U8(static_cast<std::uint8_t>(0x85 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void LoadXmm(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->Raw({0xF3, 0x0F, 0x6F});
    sink->U8(static_cast<std::uint8_t>(0x85 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void LeaReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(0x8D);
    sink->U8(static_cast<std::uint8_t>(0x85 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void MovImm32(ByteSink* sink, std::uint8_t reg, std::uint32_t value) {
    sink->U8(static_cast<std::uint8_t>(0xB8 + (reg & 7u)));
    sink->U32(value);
}

}  // namespace

bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    ByteSink sink;

    // sub esp, kFrameBytes
    sink.Raw({0x81, 0xEC});
    sink.U32(static_cast<std::uint32_t>(kFrameBytes));
    // Save ebp through esp first (the base is not established yet), then lea ebp, [esp]
    sink.Raw({0x89, 0xAC, 0x24});
    sink.U32(static_cast<std::uint32_t>(kCtxOffset + kGpOffset + kEbp * 8));
    sink.Raw({0x8D, 0x2C, 0x24});

    static const std::uint8_t kGprs[] = {0, 1, 2, 3, 6, 7};  // eax ecx edx ebx esi edi
    for (const std::uint8_t reg : kGprs) {
        StoreRegZeroExtended(&sink, reg, kCtxOffset + kGpOffset + reg * 8);
    }

    // flags: pushfd/pop eax, then store (eax is already saved and can be borrowed safely)
    sink.Raw({0x9C, 0x58});
    StoreRegZeroExtended(&sink, kEax, kCtxOffset + kFlagsOffset);
    // ctx->sp = esp at the hit point (= ebp + kFrameBytes)
    LeaReg(&sink, kEax, kFrameBytes);
    StoreRegZeroExtended(&sink, kEax, kCtxOffset + kSpOffset);
    // ctx->pc = hit point (32-bit address)
    MovImm32(&sink, kEax, static_cast<std::uint32_t>(cfg.hit_pc & 0xFFFFFFFFull));
    StoreRegZeroExtended(&sink, kEax, kCtxOffset + kPcOffset);
    // xmm0-7 are saved unconditionally
    for (std::uint8_t reg = 0; reg < 8; ++reg) {
        StoreXmm(&sink, reg, kCtxOffset + kFpOffset + reg * 16);
    }

    // dispatcher(ctx, record): cdecl, arguments pushed right to left.
    sink.Raw({0x83, 0xE4, 0xF0});  // and esp, -16
    sink.Raw({0x83, 0xEC, 0x08});  // sub esp, 8 (round up so esp is 16-aligned before call)
    sink.Raw({0x68});              // push record
    sink.U32(static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(cfg.record)));
    LeaReg(&sink, kEax, kCtxOffset);
    sink.U8(0x50);  // push eax
    MovImm32(&sink, kEax, static_cast<std::uint32_t>(reinterpret_cast<std::uintptr_t>(cfg.dispatcher)));
    sink.Raw({0xFF, 0xD0});        // call eax
    sink.Raw({0x83, 0xC4, 0x10});  // add esp, 16
    // Return value = final jump target (the trampoline entry when pc was not changed),
    // written into the slot at the frame start.
    StoreReg(&sink, kEax, kSlotOffset);

    for (std::uint8_t reg = 0; reg < 8; ++reg) {
        LoadXmm(&sink, reg, kCtxOffset + kFpOffset + reg * 16);
    }
    for (const std::uint8_t reg : kGprs) {
        LoadReg(&sink, reg, kCtxOffset + kGpOffset + reg * 8);
    }
    // flags: push [ebp+flags]; popfd
    sink.Raw({0xFF, 0xB5});
    sink.U32(static_cast<std::uint32_t>(kCtxOffset + kFlagsOffset));
    sink.U8(0x9D);
    // mov esp, [ebp+ctx.sp]: restore the exact esp at the hit point (writes the handler
    // made to ctx->sp are ignored)
    sink.Raw({0x8B, 0xA5});
    sink.U32(static_cast<std::uint32_t>(kCtxOffset + kSpOffset));
    LoadReg(&sink, kEbp, kCtxOffset + kGpOffset + kEbp * 8);
    // jmp dword ptr [esp + (kSlotOffset - kFrameBytes)]
    sink.Raw({0xFF, 0xA4, 0x24});
    sink.U32(static_cast<std::uint32_t>(kSlotOffset - kFrameBytes));

    return sink.Flush(out);
}

}  // namespace x86
}  // namespace skihook
