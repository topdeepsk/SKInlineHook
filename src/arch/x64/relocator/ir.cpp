// Pass 3 (emit + back-patch): only turns the IR into bytes; the trampoline entry / landing pad
// belong to P2b and are not handled here.
#include "arch/x64/relocator/ir.h"

#include <cstring>

#include "arch/x86/common/prefix.h"
#include "core/memory/code_buffer.h"

namespace skihook {
namespace x64 {
namespace {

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

}  // namespace

std::size_t CollectKeptPrefixes(const InsnInfo& info, std::uint32_t base_size, std::uint8_t* out) {
    // The keep/drop rules are exactly the same as for 32-bit x86 and live in the shared module.
    return x86core::CollectKeptPrefixes(info.insn.raw, info.legacy_len, info.insn.length, base_size, out);
}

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

        switch (ri.form) {
            case OutForm::kCopy:
                std::memcpy(dst, ri.in.raw, ri.in.length);
                break;

            case OutForm::kRipRel32: {
                std::memcpy(dst, ri.in.raw, ri.in.length);
                Put32(dst + ri.info.disp_off, static_cast<std::uint32_t>(ri.target - next));
                break;
            }

            case OutForm::kRipR11: {
                // MOV r11, imm64 -- then replace [rip+disp32] with [r11].
                dst[0] = 0x49;
                dst[1] = 0xBB;
                Put64(dst + 2, ri.target);
                std::size_t pos = 10;

                const InsnInfo& info = ri.info;
                const std::size_t head = info.has_rex ? info.rex_off : info.legacy_len;
                std::memcpy(dst + pos, ri.in.raw, head);
                pos += head;
                dst[pos++] = info.has_rex ? static_cast<std::uint8_t>(info.rex | 0x01) : 0x41;

                const std::size_t body = info.disp_off - info.opcode_off;
                std::memcpy(dst + pos, ri.in.raw + info.opcode_off, body);
                pos += body;
                dst[pos - 1] = static_cast<std::uint8_t>((info.modrm & 0xF8) | 0x03);  // rm = r11

                std::memcpy(dst + pos, ri.in.raw + info.imm_off, info.imm_len);
                pos += info.imm_len;
                if (pos != ri.out_size) {
                    return false;
                }
                break;
            }

            case OutForm::kJmpRel32: {
                const std::size_t n = CollectKeptPrefixes(ri.info, 5, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xE9;
                Put32(dst + n + 1, static_cast<std::uint32_t>(ri.target - next));
                break;
            }

            case OutForm::kJmpAbs: {
                const std::size_t n = CollectKeptPrefixes(ri.info, 14, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xFF;
                dst[n + 1] = 0x25;
                Put32(dst + n + 2, 0u);
                Put64(dst + n + 6, ri.target);
                break;
            }

            case OutForm::kJccRel32:
            case OutForm::kXbeginRel32: {
                const std::size_t n = CollectKeptPrefixes(ri.info, 6, prefix);
                std::memcpy(dst, prefix, n);
                if (ri.form == OutForm::kJccRel32) {
                    dst[n] = 0x0F;
                    dst[n + 1] = static_cast<std::uint8_t>(0x80 | (ri.info.opcode & 0x0F));
                } else {
                    dst[n] = 0xC7;
                    dst[n + 1] = 0xF8;
                }
                Put32(dst + n + 2, static_cast<std::uint32_t>(ri.target - next));
                break;
            }

            case OutForm::kCallRel32: {
                const std::size_t n = CollectKeptPrefixes(ri.info, 5, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xE8;
                // call $+5 must keep rel32 = 0 so the pushed value is the next instruction in
                // the trampoline.
                const std::uint64_t delta = ri.info.is_call_next ? 0ull : (ri.target - next);
                Put32(dst + n + 1, static_cast<std::uint32_t>(delta));
                break;
            }

            case OutForm::kCallIndirect: {
                const std::size_t n = CollectKeptPrefixes(ri.info, 6, prefix);
                std::memcpy(dst, prefix, n);
                dst[n] = 0xFF;
                dst[n + 1] = 0x15;
                const std::uint64_t slot = plan.tramp_pc + plan.code_size + 8ull * ri.pool_slot;
                Put32(dst + n + 2, static_cast<std::uint32_t>(slot - next));
                break;
            }

            case OutForm::kLoopDec:
            case OutForm::kLoopLea:
            case OutForm::kLoopTest: {
                if (ri.tail_jcc_len != 6) {
                    return false;
                }
                const bool p67 = ri.info.p67;
                // 0xE1 / 0xE3 test ZF=1, 0xE0 / 0xE2 test ZF=0.
                const std::uint8_t cond = (ri.info.opcode == 0xE1 || ri.info.opcode == 0xE3) ? 0x74 : 0x75;
                std::size_t pos = 0;
                if (ri.form == OutForm::kLoopDec) {
                    if (p67) {
                        dst[pos++] = 0xFF;  // dec ecx
                        dst[pos++] = 0xC9;
                    } else {
                        dst[pos++] = 0x48;  // dec rcx
                        dst[pos++] = 0xFF;
                        dst[pos++] = 0xC9;
                    }
                } else if (ri.form == OutForm::kLoopTest) {
                    if (p67) {
                        dst[pos++] = 0x85;  // test ecx, ecx
                        dst[pos++] = 0xC9;
                    } else {
                        dst[pos++] = 0x48;  // test rcx, rcx
                        dst[pos++] = 0x85;
                        dst[pos++] = 0xC9;
                    }
                } else {
                    if (p67) {
                        dst[pos++] = 0x8D;  // lea ecx,[rcx-1] (does not write flags)
                        dst[pos++] = 0x49;
                        dst[pos++] = 0xFF;
                    } else {
                        dst[pos++] = 0x48;  // lea rcx,[rcx-1]
                        dst[pos++] = 0x8D;
                        dst[pos++] = 0x49;
                        dst[pos++] = 0xFF;
                    }
                    if (p67) {
                        dst[pos++] = 0x67;
                    }
                    dst[pos++] = 0xE3;                                        // jcxz skips the jcc
                    dst[pos++] = static_cast<std::uint8_t>(ri.tail_jcc_len);  // rel8 = jcc length
                }
                const std::uint64_t jcc_addr = addr + pos;
                dst[pos] = 0x0F;
                dst[pos + 1] = static_cast<std::uint8_t>(0x80 | (cond & 0x0F));
                Put32(dst + pos + 2, static_cast<std::uint32_t>(ri.target - (jcc_addr + 6)));
                pos += 6;
                if (pos != ri.out_size) {
                    return false;
                }
                break;
            }
        }
    }

    // Tail jump back to T+N.
    if (plan.tail_absolute) {
        std::uint8_t* dst = bytes.data() + plan.code_size - 14;
        dst[0] = 0xFF;
        dst[1] = 0x25;
        Put32(dst + 2, 0u);
        Put64(dst + 6, plan.resume_pc);
    } else {
        std::uint8_t* dst = bytes.data() + plan.code_size - 5;
        dst[0] = 0xE9;
        Put32(dst + 1, static_cast<std::uint32_t>(plan.resume_pc - (plan.tramp_pc + plan.code_size)));
    }

    // Pointer slots.
    for (const RelocInsn& ri : plan.insns) {
        if (ri.form == OutForm::kCallIndirect) {
            Put64(bytes.data() + plan.code_size + 8u * ri.pool_slot, ri.target);
        }
    }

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

}  // namespace x64
}  // namespace skihook
