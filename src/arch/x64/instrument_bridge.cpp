// x64 closure bridge: save the full context -> call the dispatcher -> restore -> indirect jump
// from a slot inside the frame.
//
// What is emitted here is **bytes**, not assembly: MSVC / clang / GCC share one implementation,
// so no architecture branch shows up in core either. The SysV and MS ABIs differ in only two
// places (argument registers, MS's 32-byte shadow space); the rest of the sequence is identical,
// so it is not split into two copies.
//
// Frame layout (rbx points at the frame start, frame = [rsp, rsp+992)):
//   [ +0x00 .. +0x20)  alignment drift margin (and rsp,-16 moves down at most 15 bytes, and the
//                      callee's shadow space lands in [rsp', rsp'+32) -- this area must come
//                      before the slot, otherwise the callee would overwrite it)
//   [ +0x20 ]          jump target slot (8 bytes)
//   [ +0x30 .. +0x350) skihook_register_context (800 bytes)
//   [ +0x350 .. +0x3D0) red zone protection: the top of ctx is at rsp-144, so the whole red
//                      zone [rsp-128, rsp) is left untouched
//
// The epilogue uses `jmp qword ptr [rsp+disp32]` rather than `ret`: it touches no general-purpose
// register (the path that did not change pc must restore values such as r11 exactly), and it
// does not conflict with CET's shadow stack.
#include "arch/x64/x64_arch.h"

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <vector>

#include <skihook/register_context.h>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace x64 {
namespace {

constexpr std::size_t kSlotOffset = 0x20;
constexpr std::size_t kCtxOffset = 0x30;
constexpr std::size_t kRedZone = 0x80;
// 16 bytes of alignment drift margin: `and rsp, -16` can consume another 15 bytes at most.
constexpr std::size_t kAlignmentSlack = 16;
constexpr std::size_t kFrameBytes = kCtxOffset + sizeof(skihook_register_context) + kRedZone + kAlignmentSlack;

constexpr std::size_t kGpOffset = offsetof(skihook_register_context, gp);
constexpr std::size_t kSpOffset = offsetof(skihook_register_context, sp);
constexpr std::size_t kPcOffset = offsetof(skihook_register_context, pc);
constexpr std::size_t kFlagsOffset = offsetof(skihook_register_context, flags);
constexpr std::size_t kFpOffset = offsetof(skihook_register_context, fp);

// Frame base and the registers that are "not dumped": rsp is written separately via ctx->sp,
// rbx is the frame base.
constexpr std::uint8_t kBase = 3;          // rbx
constexpr std::uint8_t kStackPointer = 4;  // rsp

// ctx must lie entirely below the red zone: the top of ctx is at rsp-144 and the red zone
// starts at rsp-128, so the two do not overlap.
static_assert(kCtxOffset + sizeof(skihook_register_context) + kRedZone <= kFrameBytes,
              "closure bridge frame too small");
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
    void U64(std::uint64_t value) {
        U32(static_cast<std::uint32_t>(value & 0xFFFFFFFFull));
        U32(static_cast<std::uint32_t>(value >> 32));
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

// REX: W=1 is always set (everything operates on 64 bits), R supplies the register extension
// bit. The rbx base register needs no B bit.
std::uint8_t Rex(bool reg_ext) {
    return static_cast<std::uint8_t>(0x48 | (reg_ext ? 0x04 : 0x00));
}

// mov [rbx+disp32], reg -- the frame base is always rbx (rsp gets changed by the and, and a
// volatile register will not survive the callback).
void StoreReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(Rex(reg >= 8));
    sink->U8(0x89);
    sink->U8(static_cast<std::uint8_t>(0x83 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void LoadReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(Rex(reg >= 8));
    sink->U8(0x8B);
    sink->U8(static_cast<std::uint8_t>(0x83 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

// movdqu [rbx+disp32], xmmN / movdqu xmmN, [rbx+disp32]: F3 prefix + optional REX.R.
void StoreXmm(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->Raw({0xF3, Rex(reg >= 8), 0x0F, 0x7F});
    sink->U8(static_cast<std::uint8_t>(0x83 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void LoadXmm(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->Raw({0xF3, Rex(reg >= 8), 0x0F, 0x6F});
    sink->U8(static_cast<std::uint8_t>(0x83 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

// lea reg, [rbx+disp32]; the dispatcher / record pointer is loaded straight into the target
// register with mov imm64.
void LeaReg(ByteSink* sink, std::uint8_t reg, std::size_t offset) {
    sink->U8(Rex(reg >= 8));
    sink->U8(0x8D);
    sink->U8(static_cast<std::uint8_t>(0x83 | ((reg & 7u) << 3)));
    sink->U32(static_cast<std::uint32_t>(offset));
}

void MovImm64(ByteSink* sink, std::uint8_t reg, std::uint64_t value) {
    sink->U8(Rex(reg >= 8));
    sink->U8(static_cast<std::uint8_t>(0xB8 + (reg & 7u)));
    sink->U64(value);
}

// The save / restore order is deliberately split: store rbx first (it is the base), then use
// rbx to store the remaining registers.
void EmitSave(ByteSink* sink, const BridgeConfig& cfg) {
    // sub rsp, kFrameBytes
    sink->Raw({0x48, 0x81, 0xEC});
    sink->U32(static_cast<std::uint32_t>(kFrameBytes));
    // mov [rsp+kCtxOffset+gp[rbx]], rbx -- the base is not established yet, so go through rsp
    sink->Raw({0x48, 0x89, 0x9C, 0x24});
    sink->U32(static_cast<std::uint32_t>(kCtxOffset + kGpOffset + kBase * 8));
    // lea rbx, [rsp]
    sink->Raw({0x48, 0x8D, 0x1C, 0x24});

    for (std::uint8_t reg = 0; reg < 16; ++reg) {
        if (reg == kStackPointer || reg == kBase) {
            continue;  // rsp is not dumped (ctx->sp is written separately); rbx is already stored
        }
        StoreReg(sink, reg, kCtxOffset + kGpOffset + reg * 8);
    }

    // flags: pushfq/pop rax, then dump it (rax is already saved, so it can be borrowed safely)
    sink->Raw({0x9C, 0x58});
    StoreReg(sink, 0, kCtxOffset + kFlagsOffset);
    // ctx->sp = rsp at the hit point (= rbx + kFrameBytes)
    LeaReg(sink, 0, kFrameBytes);
    StoreReg(sink, 0, kCtxOffset + kSpOffset);
    // ctx->pc = the hit point
    MovImm64(sink, 0, cfg.hit_pc);
    StoreReg(sink, 0, kCtxOffset + kPcOffset);
    // xmm0-15 are saved unconditionally: the handler is a C function and will overwrite them
    // (under the MS ABI xmm6-15 are even non-volatile)
    for (std::uint8_t reg = 0; reg < 16; ++reg) {
        StoreXmm(sink, reg, kCtxOffset + kFpOffset + reg * 16);
    }
}

void EmitRestore(ByteSink* sink, bool skip_base) {
    for (std::uint8_t reg = 0; reg < 16; ++reg) {
        LoadXmm(sink, reg, kCtxOffset + kFpOffset + reg * 16);
    }
    for (std::uint8_t reg = 0; reg < 16; ++reg) {
        if (reg == kStackPointer || (skip_base && reg == kBase)) {
            continue;
        }
        LoadReg(sink, reg, kCtxOffset + kGpOffset + reg * 8);
    }
    // flags: push [rbx+flags]; popfq -- at this point rsp is still inside the frame, so the
    // write does not touch the red zone
    sink->Raw({0xFF, 0xB3});
    sink->U32(static_cast<std::uint32_t>(kCtxOffset + kFlagsOffset));
    sink->U8(0x9D);
}

}  // namespace

bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    // The only differences between SysV and MS x64 are the argument registers and whether
    // shadow space exists: here it is only the numbering of rdi/rsi versus rcx/rdx. Shadow space
    // is covered by the 0x20 margin in the frame, which is reserved under both ABIs.
    constexpr bool kMicrosoftAbi =
#if defined(_WIN32)
        true;
#else
        false;
#endif
    ByteSink sink;
    EmitSave(&sink, cfg);

    // dispatcher(ctx, record): SysV uses rdi/rsi, MS uses rcx/rdx.
    const std::uint8_t arg0 = kMicrosoftAbi ? 1 : 7;
    const std::uint8_t arg1 = kMicrosoftAbi ? 2 : 6;
    LeaReg(&sink, arg0, kCtxOffset);
    MovImm64(&sink, arg1, static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(cfg.record)));
    MovImm64(&sink, 0, static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(cfg.dispatcher)));
    // The rsp alignment at the hit point is unknown (it may come from mid-function), so it must
    // be aligned here before calling a C function;
    // inside the frame everything is addressed via rbx, so changing rsp does not affect later
    // reads and writes, and the epilogue restores it exactly from ctx->sp.
    sink.Raw({0x48, 0x83, 0xE4, 0xF0});
    sink.Raw({0xFF, 0xD0});  // call rax
    // return value = the final jump target (the trampoline block entry when pc was not changed)
    StoreReg(&sink, 0, kSlotOffset);

    EmitRestore(&sink, /*skip_base=*/true);
    // mov rsp, [rbx+ctx.sp]: restore rsp exactly as at the hit point (a handler rewrite of
    // ctx->sp is ignored)
    sink.Raw({0x48, 0x8B, 0xA3});
    sink.U32(static_cast<std::uint32_t>(kCtxOffset + kSpOffset));
    // rbx is restored last (it is the base)
    LoadReg(&sink, kBase, kCtxOffset + kGpOffset + kBase * 8);
    // jmp qword ptr [rsp + (kSlotOffset - kFrameBytes)]
    sink.Raw({0xFF, 0xA4, 0x24});
    sink.U32(static_cast<std::uint32_t>(kSlotOffset - kFrameBytes));

    return sink.Flush(out);
}

}  // namespace x64
}  // namespace skihook
