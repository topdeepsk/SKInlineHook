// The arm64 closure bridge.
//
// Frame layout (sp is used directly as the base; frame = [sp, sp+816)):
//   [ 0   .. 800 )  skihook_register_context
//   [ 800 ]         jump-target slot
//   [ 808 ]         reserved
//
// Two epilogue paths:
//   - pc unchanged: `b <trampoline block entry>` jumps directly and consumes no general-purpose register --
//     the common path is 100% exact;
//   - pc changed: `ldur x17,[sp,#-16]; br x17`. A64 has no memory-indirect jump and no `ldr pc`, so any
//     indirect branch must consume a general-purpose register. x17(IP1) is chosen because the ABI defines
//     it as the "linker veneer scratch": the cost is known, and it only affects the path where the handler
//     actively changes pc.
#include "arch/arm64/arm64_arch.h"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <skihook/register_context.h>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm64 {
namespace {

constexpr std::uint32_t kFrameBytes = 816;  // must be 16-byte aligned (SP is always 16-aligned)
constexpr std::uint32_t kCtxBytes = static_cast<std::uint32_t>(sizeof(skihook_register_context));
constexpr std::uint32_t kSlotOffset = kCtxBytes;

constexpr std::size_t kGpOffset = offsetof(skihook_register_context, gp);
constexpr std::size_t kSpOffset = offsetof(skihook_register_context, sp);
constexpr std::size_t kPcOffset = offsetof(skihook_register_context, pc);
constexpr std::size_t kFlagsOffset = offsetof(skihook_register_context, flags);
constexpr std::size_t kFpOffset = offsetof(skihook_register_context, fp);

static_assert(kFrameBytes % 16 == 0, "sp adjustment must be 16-byte aligned");
static_assert(kCtxBytes + 8 <= kFrameBytes, "frame must hold context and slot");
static_assert(kFpOffset % 16 == 0, "vector save must be 16-byte aligned for stp q");

constexpr std::uint32_t kSp = 31;

// SUB/ADD (immediate, 64-bit): the imm12 field.
std::uint32_t AddSubImm(bool sub, std::uint32_t rd, std::uint32_t rn, std::uint32_t imm12) {
    return (sub ? 0xD1000000u : 0x91000000u) | (imm12 << 10) | (rn << 5) | rd;
}

// STP/LDP: off must be aligned to the element size (8 or 16).
std::uint32_t StpLdp(bool load, bool vector, std::uint32_t rt, std::uint32_t rt2, std::uint32_t rn,
                     std::uint32_t offset) {
    const std::uint32_t base = vector ? (load ? 0xAD400000u : 0xAD000000u) : (load ? 0xA9400000u : 0xA9000000u);
    const std::uint32_t scale = vector ? 16u : 8u;
    return base | (((offset / scale) & 0x7Fu) << 15) | (rt2 << 10) | (rn << 5) | rt;
}

// STR/LDR (immediate, unsigned offset).
std::uint32_t StrLdr(bool load, bool wide, std::uint32_t rt, std::uint32_t rn, std::uint32_t offset) {
    const std::uint32_t base = wide ? (load ? 0xF9400000u : 0xF9000000u) : (load ? 0xB9400000u : 0xB9000000u);
    const std::uint32_t scale = wide ? 8u : 4u;
    return base | ((offset / scale) << 10) | (rn << 5) | rt;
}

// LDR (literal, 64-bit): only one word in the body; constants all go into the pool at the bridge tail.
std::uint32_t LdrLiteral(std::uint32_t rt) {
    return 0x58000000u | rt;
}

constexpr std::uint32_t kMrsNzcv = 0xD53B4200u;  // | Rt
constexpr std::uint32_t kMsrNzcv = 0xD51B4200u;  // | Rt
constexpr std::uint32_t kBlr = 0xD63F0000u;      // | Rn
constexpr std::uint32_t kBr = 0xD61F0000u;       // | Rn
constexpr std::uint32_t kLdurX = 0xF8400000u;    // | (imm9<<12) | (Rn<<5) | Rt

class Code {
public:
    std::size_t Emit(std::uint32_t word) {
        words_.push_back(word);
        return words_.size() - 1;
    }
    void Set(std::size_t index, std::uint32_t word) { words_[index] = word; }
    std::size_t size() const { return words_.size(); }

    bool Flush(CodeBuffer* out) const {
        for (const std::uint32_t word : words_) {
            if (!out->AppendU32(word)) {
                return false;
            }
        }
        return true;
    }

private:
    std::vector<std::uint32_t> words_;
};

void EmitSave(Code* code, std::size_t* literal_hit_pc) {
    code->Emit(0xD503245Fu);  // bti c: landing stays safe even at BTI targets
    code->Emit(AddSubImm(/*sub=*/true, kSp, kSp, kFrameBytes));
    for (std::uint32_t reg = 0; reg < 30; reg += 2) {
        code->Emit(StpLdp(false, false, reg, reg + 1, kSp, kGpOffset + reg * 8));
    }
    code->Emit(StrLdr(false, true, 30, kSp, kGpOffset + 30 * 8));  // x30(lr)
    code->Emit(kMrsNzcv | 9u);
    code->Emit(StrLdr(false, false, 9, kSp, kFlagsOffset));
    code->Emit(AddSubImm(/*sub=*/false, 9, kSp, kFrameBytes));  // sp at the time of the hit
    code->Emit(StrLdr(false, true, 9, kSp, kSpOffset));
    *literal_hit_pc = code->Emit(LdrLiteral(9));
    code->Emit(StrLdr(false, true, 9, kSp, kPcOffset));
    for (std::uint32_t reg = 0; reg < 32; reg += 2) {
        code->Emit(StpLdp(false, true, reg, reg + 1, kSp, kFpOffset + reg * 16));
    }
}

void EmitRestore(Code* code) {
    for (std::uint32_t reg = 0; reg < 32; reg += 2) {
        code->Emit(StpLdp(true, true, reg, reg + 1, kSp, kFpOffset + reg * 16));
    }
    // nzcv is restored through x9: the general-purpose registers have not been written back yet, so x9 is
    // free to use.
    code->Emit(StrLdr(true, false, 9, kSp, kFlagsOffset));
    code->Emit(kMsrNzcv | 9u);
    for (std::uint32_t reg = 0; reg < 30; reg += 2) {
        code->Emit(StpLdp(true, false, reg, reg + 1, kSp, kGpOffset + reg * 8));
    }
    code->Emit(StrLdr(true, true, 30, kSp, kGpOffset + 30 * 8));
    code->Emit(AddSubImm(/*sub=*/false, kSp, kSp, kFrameBytes));
}

}  // namespace

bool EmitClosureBridge(const BridgeConfig& cfg, CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    Code code;
    std::size_t literal_hit_pc = 0;
    EmitSave(&code, &literal_hit_pc);

    code.Emit(0x910003E0u);  // mov x0, sp -- ctx is the frame base
    const std::size_t literal_record = code.Emit(LdrLiteral(1));
    const std::size_t literal_dispatcher = code.Emit(LdrLiteral(9));
    code.Emit(kBlr | (9u << 5));
    code.Emit(StrLdr(false, true, 0, kSp, kSlotOffset));  // return value = final jump target

    code.Emit(StrLdr(true, true, 9, kSp, kSlotOffset));
    const std::size_t literal_resume = code.Emit(LdrLiteral(10));
    code.Emit(0xEB00001Fu | (10u << 16) | (9u << 5));            // cmp x9, x10
    const std::size_t branch_override = code.Emit(0x54000001u);  // b.ne

    // pc unchanged: jump straight to the trampoline block entry (direct b, uses no register)
    EmitRestore(&code);
    const std::size_t branch_resume = code.Emit(0x14000000u);

    const std::size_t override_index = code.size();  // the next word is the start of the override tail
    EmitRestore(&code);
    code.Emit(kLdurX | ((static_cast<std::uint32_t>(-16) & 0x1FFu) << 12) | (kSp << 5) | 17u);
    code.Emit(kBr | (17u << 5));

    // Constant pool: both epilogue paths are unconditional jumps, so landing on the pool can never execute.
    const std::size_t pool_hit_pc = code.size();
    const auto push64 = [&code](std::uint64_t value) {
        code.Emit(static_cast<std::uint32_t>(value & 0xFFFFFFFFull));
        code.Emit(static_cast<std::uint32_t>(value >> 32));
    };
    push64(cfg.hit_pc);
    const std::size_t pool_record = code.size();
    push64(static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(cfg.record)));
    const std::size_t pool_dispatcher = code.size();
    push64(static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(cfg.dispatcher)));
    const std::size_t pool_resume = code.size();
    push64(cfg.resume_entry);

    // LDR literal's imm19 is relative to "this instruction's address", in units of 4 bytes.
    const auto fix_literal = [&code](std::size_t at, std::size_t target, std::uint32_t rt) {
        const auto delta = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(at);
        code.Set(at, 0x58000000u | ((static_cast<std::uint32_t>(delta) & 0x7FFFFu) << 5) | rt);
    };
    fix_literal(literal_hit_pc, pool_hit_pc, 9);
    fix_literal(literal_record, pool_record, 1);
    fix_literal(literal_dispatcher, pool_dispatcher, 9);
    fix_literal(literal_resume, pool_resume, 10);

    // b.ne override: imm19 = number of instructions relative to this instruction.
    const auto cond_delta = static_cast<std::int64_t>(override_index) - static_cast<std::int64_t>(branch_override);
    code.Set(branch_override, 0x54000001u | ((static_cast<std::uint32_t>(cond_delta) & 0x7FFFFu) << 5));

    // direct b to the trampoline block entry: imm26 = (resume - this instruction's address) / 4.
    const std::uint64_t branch_at = cfg.block_addr + branch_resume * 4;
    const auto delta = static_cast<std::int64_t>(cfg.resume_entry) - static_cast<std::int64_t>(branch_at);
    if ((delta % 4) != 0 || delta > 0x7FFFFFC || delta < -0x8000000) {
        return false;  // bridge and trampoline block must be within +/-128MB (same near page pool)
    }
    code.Set(branch_resume, 0x14000000u | ((static_cast<std::uint32_t>(delta / 4)) & 0x3FFFFFFu));

    return code.Flush(out);
}

}  // namespace arm64
}  // namespace skihook
