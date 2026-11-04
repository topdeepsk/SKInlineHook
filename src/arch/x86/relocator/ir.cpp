// Pass 3 (emit + backfill): only turns the IR into bytes, no trampoline entry / landing
// pad (that belongs to trampoline.cpp).
#include "arch/x86/relocator/ir.h"

#include <cstring>

#include "arch/x86/common/prefix.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace x86 {
namespace {

void Put32(std::uint8_t* p, std::uint32_t value) {
    p[0] = static_cast<std::uint8_t>(value & 0xFFu);
    p[1] = static_cast<std::uint8_t>((value >> 8) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((value >> 16) & 0xFFu);
    p[3] = static_cast<std::uint8_t>((value >> 24) & 0xFFu);
}

std::uint32_t Rel32(std::uint64_t from, std::uint64_t to) {
    return static_cast<std::uint32_t>(to - from);
}

// Condition code of the jcc inside the LOOP* / JECXZ expansion (0x84 = JE, 0x85 = JNE):
// E1 (LOOPE) / E3 (JECXZ) test ZF=1, E0 (LOOPNE) / E2 (LOOP) test ZF=0.
std::uint8_t LoopCond(std::uint8_t opcode) {
    return static_cast<std::uint8_t>(0x80 | ((opcode == 0xE1 || opcode == 0xE3) ? 0x04 : 0x05));
}

// The jcc inside the expansion is always emitted as rel32 (consistent with the layout
// budget, see the notes in layout.cpp), so the jcxz skip length used by LOOPE/LOOPNE is
// always 6.
constexpr std::uint8_t kLoopTailJcc = 6;

}  // namespace

bool EmitPlan(const RelocPlan& plan, CodeBuffer* out) {
    if (out == nullptr || plan.total_size == 0) {
        return false;
    }

    std::vector<std::uint8_t> bytes(plan.total_size, 0u);
    std::uint8_t prefix[kMaxInsnLen];

    for (const RelocInsn& ri : plan.insns) {
        std::uint8_t* dst = bytes.data() + ri.out_offset;
        const std::uint64_t addr = plan.tramp_pc + ri.out_offset;
        const std::uint64_t next = addr + ri.out_size;
        std::size_t pos = 0;

        switch (ri.form) {
            case OutForm::kCopy:
                std::memcpy(dst, ri.in.raw, ri.in.length);
                pos = ri.in.length;
                break;

            case OutForm::kJmpRel32: {
                const std::size_t n =
                    x86core::CollectKeptPrefixes(ri.in.raw, ri.info.legacy_len, ri.in.length, 5, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xE9;
                Put32(dst + n + 1, Rel32(next, ri.target));
                pos = n + 5;
                break;
            }

            case OutForm::kJmpPushRet:
                // PUSH imm32; RET is the only absolute jump on 32-bit that does not clobber
                // a register. PUSH subtracts 4 and RET adds 4, so the net ESP change is zero;
                // prefixes are meaningless here and are dropped.
                dst[0] = 0x68;
                Put32(dst + 1, static_cast<std::uint32_t>(ri.target));
                dst[5] = 0xC3;
                pos = 6;
                break;

            case OutForm::kJccRel32: {
                const std::size_t n =
                    x86core::CollectKeptPrefixes(ri.in.raw, ri.info.legacy_len, ri.in.length, 6, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0x0F;
                dst[n + 1] = static_cast<std::uint8_t>(0x80 | (ri.info.opcode & 0x0F));
                Put32(dst + n + 2, Rel32(next, ri.target));
                pos = n + 6;
                break;
            }

            case OutForm::kXbeginRel32: {
                const std::size_t n =
                    x86core::CollectKeptPrefixes(ri.in.raw, ri.info.legacy_len, ri.in.length, 6, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xC7;
                dst[n + 1] = 0xF8;
                Put32(dst + n + 2, Rel32(next, ri.target));
                pos = n + 6;
                break;
            }

            case OutForm::kCallRel32: {
                const std::size_t n =
                    x86core::CollectKeptPrefixes(ri.in.raw, ri.info.legacy_len, ri.in.length, 5, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xE8;
                // call $+5 must keep rel32 = 0 so that the pushed value is the next
                // instruction inside the trampoline.
                Put32(dst + n + 1, ri.info.is_call_next ? 0u : Rel32(next, ri.target));
                pos = n + 5;
                break;
            }

            case OutForm::kCallIndirect: {
                // FF 15 disp32 is **absolute** addressing in 32-bit mode: [disp32] is the
                // pointer slot itself.
                const std::size_t n =
                    x86core::CollectKeptPrefixes(ri.in.raw, ri.info.legacy_len, ri.in.length, 6, prefix);
                std::memcpy(dst, prefix, n);
                const std::uint64_t slot = plan.tramp_pc + plan.code_size + 4ull * ri.pool_slot;
                dst[n] = 0xFF;
                dst[n + 1] = 0x15;
                Put32(dst + n + 2, static_cast<std::uint32_t>(slot));
                pos = n + 6;
                break;
            }

            case OutForm::kLoopDec:
                if (ri.info.p67) {
                    dst[pos++] = 0x66;  // dec cx
                }
                dst[pos++] = 0x49;  // dec ecx
                break;

            case OutForm::kLoopTest:
                if (ri.info.p67) {
                    dst[pos++] = 0x66;  // test cx, cx
                }
                dst[pos++] = 0x85;
                dst[pos++] = 0xC9;
                break;

            case OutForm::kLoopLea:
                if (ri.info.p67) {
                    dst[pos++] = 0x66;  // lea cx, [ecx-1]: no flag writes, keeps ZF
                }
                dst[pos++] = 0x8D;
                dst[pos++] = 0x49;
                dst[pos++] = 0xFF;
                if (ri.info.p67) {
                    dst[pos++] = 0x67;  // jcxz: the zero-test width follows 67
                }
                dst[pos++] = 0xE3;
                dst[pos++] = static_cast<std::uint8_t>(kLoopTailJcc);  // rel8: skip next jcc
                break;
        }

        if (ri.form == OutForm::kLoopDec || ri.form == OutForm::kLoopTest || ri.form == OutForm::kLoopLea) {
            const std::uint64_t jcc_addr = addr + pos;
            dst[pos] = 0x0F;
            dst[pos + 1] = LoopCond(ri.info.opcode);
            Put32(dst + pos + 2, Rel32(jcc_addr + 6, ri.target));
            pos += 6;
        }

        if (pos != ri.out_size) {
            return false;  // form length does not match the layout budget
        }
    }

    // Tail jump back to T+N.
    if (plan.tail_absolute) {
        std::uint8_t* dst = bytes.data() + plan.code_size - 6;
        dst[0] = 0x68;
        Put32(dst + 1, static_cast<std::uint32_t>(plan.resume_pc));
        dst[5] = 0xC3;
    } else {
        std::uint8_t* dst = bytes.data() + plan.code_size - 5;
        dst[0] = 0xE9;
        Put32(dst + 1, Rel32(plan.tramp_pc + plan.code_size, plan.resume_pc));
    }

    // Pointer slots.
    for (const RelocInsn& ri : plan.insns) {
        if (ri.form == OutForm::kCallIndirect) {
            Put32(bytes.data() + plan.code_size + 4u * ri.pool_slot, static_cast<std::uint32_t>(ri.target));
        }
    }

    // Self-check: every fixup slot must hold exactly the expected absolute address.
    for (const FixupSlot& slot : plan.fixups) {
        if (static_cast<std::size_t>(slot.offset) + 4 > bytes.size()) {
            return false;
        }
        std::uint32_t actual = 0;
        for (int i = 3; i >= 0; --i) {
            actual = (actual << 8) | bytes[slot.offset + static_cast<std::size_t>(i)];
        }
        if (actual != slot.target) {
            return false;
        }
    }

    return out->Append(bytes.data(), bytes.size());
}

}  // namespace x86
}  // namespace skihook
