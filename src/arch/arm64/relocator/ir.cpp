// Pass 3 (emit + backfill): turn the IR into bytes. The trampoline entry's landing pad is not here;
// it is emitted by the trampoline.
#include "arch/arm64/relocator/ir.h"

#include <cstring>

#include "core/memory/code_buffer.h"

namespace skihook {
namespace arm64 {
namespace {

constexpr std::uint32_t kCondImmMask = 0x00FFFFE0u;  // B.cond / CBZ imm19
constexpr std::uint32_t kTestImmMask = 0x0007FFE0u;  // TBZ / TBNZ imm14 (b40 lives in bits[23:19], keep it)
constexpr std::uint32_t kOpBit = 0x01000000u;        // CBNZ / TBNZ op bit (bit24)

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

std::uint32_t Imm26(std::uint64_t at, std::uint64_t target) {
    return static_cast<std::uint32_t>((target - at) >> 2) & 0x03FFFFFFu;
}

// MOVZ / MOVK sequence: MOVZ sets the low 16 bits, the remaining chunks are covered with MOVK (MOVZ has
// already cleared the high bits).
void EmitMovWide(std::uint8_t* dst, std::uint8_t rd, std::uint64_t value, std::uint32_t count) {
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::uint32_t chunk = static_cast<std::uint32_t>((value >> (16 * i)) & 0xFFFFu);
        const std::uint32_t base = (i == 0) ? kMovzXBase : kMovkXBase;
        Put32(dst + 4 * i, base | (i << 21) | (chunk << 5) | rd);
    }
}

// Encoding bases for LDR (immediate, unsigned offset), dispatched by LDR literal's opc / V.
std::uint32_t LdrImmediateBase(std::uint8_t opc, bool v) {
    if (!v) {
        switch (opc) {
            case 0:
                return 0xB9400000u;  // LDR Wt
            case 1:
                return 0xF9400000u;  // LDR Xt
            case 2:
                return 0xB9800000u;  // LDRSW Xt
            default:
                return 0xF9800000u;  // PRFM (the Rt field is prfop)
        }
    }
    switch (opc) {
        case 0:
            return 0xBD400000u;  // LDR St
        case 1:
            return 0xFD400000u;  // LDR Dt
        default:
            return 0x3DC00000u;  // LDR Qt
    }
}

// LDR xS,#off; BR|BLR xS; [NOP]; .quad target
void EmitAbsJump(std::uint8_t* dst, std::uint8_t scratch, bool link, bool pad, std::uint64_t target) {
    const std::uint32_t literal_off = pad ? 12u : 8u;
    Put32(dst + 0, kLdrLiteralXBase | ((literal_off / 4u) << 5) | scratch);
    Put32(dst + 4, (link ? kBlrBase : kBrBase) | (static_cast<std::uint32_t>(scratch) << 5));
    if (pad) {
        Put32(dst + 8, kNop);
    }
    Put64(dst + literal_off, target);
}

// Inverted conditional branch: skip the block that follows (skip_bytes); on failure control falls into the
// next sequence.
std::uint32_t InvertedCondWord(const RelocInsn& ri, std::uint32_t skip_bytes) {
    const std::uint32_t word = ri.info.raw_word;
    const std::uint32_t imm = (skip_bytes >> 2) & 0x7FFFFu;
    switch (ri.in.kind) {
        case InsnKind::kBranchCond:
            // cond = 1110 / 1111 has already been decoded into kBranch and never reaches here.
            return kBranchCondBase | (imm << 5) | static_cast<std::uint32_t>(ri.info.cond ^ 1u);
        case InsnKind::kCompareBranch:
            return ((word & ~kCondImmMask) ^ kOpBit) | (imm << 5);
        case InsnKind::kTestBranch: {
            const std::uint32_t imm14 = (skip_bytes >> 2) & 0x3FFFu;
            return ((word & ~kTestImmMask) ^ kOpBit) | (imm14 << 5);
        }
        default:
            return 0;
    }
}

// Pick scratch: a mask of 0 means the architecture default (x17 preferred); otherwise take the first
// allowed register in the order x17 -> x16.
// Returning 0 means none is allowed -- the caller must fail truthfully and must not switch to a register
// outside the bitmap.
std::uint8_t PickScratch(std::uint32_t mask) {
    if (mask == 0 || (mask & (1u << kScratchX17)) != 0) {
        return kScratchX17;
    }
    if ((mask & (1u << kScratchX16)) != 0) {
        return kScratchX16;
    }
    return 0;
}

}  // namespace

bool EmitAbsoluteJump(std::uint64_t from, std::uint64_t to, std::uint32_t literal_align, std::uint32_t scratch_mask,
                      CodeBuffer* out) {
    if (out == nullptr) {
        return false;
    }
    const std::uint8_t scratch = PickScratch(scratch_mask);
    if (scratch == 0) {
        return false;
    }
    const std::uint32_t size = AbsJumpSize(from, literal_align);
    std::uint8_t bytes[20] = {};
    EmitAbsJump(bytes, scratch, false, size == 20u, to);
    return out->Append(bytes, size);
}

bool EmitPlan(const RelocPlan& plan, CodeBuffer* out) {
    if (out == nullptr || plan.total_size == 0) {
        return false;
    }

    std::vector<std::uint8_t> bytes(plan.total_size, 0u);

    for (const RelocInsn& ri : plan.insns) {
        std::uint8_t* dst = bytes.data() + ri.out_offset;
        const std::uint64_t addr = plan.tramp_pc + ri.out_offset;

        switch (ri.form) {
            case OutForm::kCopy:
                std::memcpy(dst, ri.in.raw, kInsnSize);
                break;

            case OutForm::kBranchRel: {
                const std::uint32_t base = (ri.in.kind == InsnKind::kBranchLink) ? kBranchLinkBase : kBranchBase;
                Put32(dst, base | Imm26(addr, ri.target));
                break;
            }

            case OutForm::kBranchAbs:
                EmitAbsJump(dst, ri.scratch, ri.in.kind == InsnKind::kBranchLink, ri.literal_pad, ri.target);
                break;

            case OutForm::kCondRel: {
                Put32(dst, InvertedCondWord(ri, ri.out_size));
                Put32(dst + kInsnSize, kBranchBase | Imm26(addr + kInsnSize, ri.target));
                break;
            }

            case OutForm::kCondAbs: {
                // The inverted branch's imm is a byte offset "counted from **its own** address", so
                // what must be skipped is the conditional instruction itself (4 bytes) + the whole absolute
                // jump = out_size. Skipping only the jump (out_size - 4) lands inside the .quad.
                Put32(dst, InvertedCondWord(ri, ri.out_size));
                EmitAbsJump(dst + kInsnSize, ri.scratch, false, ri.literal_pad, ri.target);
                break;
            }

            case OutForm::kAdrMovWide:
                EmitMovWide(dst, ri.info.rd, ri.target, ri.mov_count);
                break;

            case OutForm::kLoadLiteralAbs: {
                EmitMovWide(dst, ri.scratch, ri.target, ri.mov_count);
                std::uint8_t* tail = dst + kInsnSize * ri.mov_count;
                const std::uint32_t base = LdrImmediateBase(ri.info.opc, ri.info.v);
                Put32(tail, base | (static_cast<std::uint32_t>(ri.scratch) << 5) | ri.info.rt);
                break;
            }
        }
    }

    // Tail jump back to T+N.
    EmitAbsJump(bytes.data() + plan.code_size - plan.tail_size, plan.tail_scratch, false, plan.tail_pad,
                plan.resume_pc);

    // Self-check: every fixup slot must hold exactly the expected absolute address.
    for (const FixupSlot& slot : plan.fixups) {
        if (static_cast<std::size_t>(slot.offset) + 8 > bytes.size()) {
            return false;
        }
        std::uint64_t actual = 0;
        for (int i = 7; i >= 0; --i) {
            actual = (actual << 8) | bytes[slot.offset + static_cast<std::size_t>(i)];
        }
        if (actual != slot.target) {
            return false;
        }
    }

    return out->Append(bytes.data(), bytes.size());
}

}  // namespace arm64
}  // namespace skihook
