// Length decoding engine implementation. The order is fixed: prefixes -> opcode
// (including 0F/0F38/0F3A escapes) -> ModRM/SIB -> displacement -> immediate/branch
// displacement -> length and bounds validation.
#include "arch/x86/common/x86_length.h"

namespace skihook {
namespace x86core {
namespace {

bool IsLegacyPrefix(std::uint8_t byte) {
    switch (byte) {
        case 0x26:  // ES
        case 0x2E:  // CS
        case 0x36:  // SS
        case 0x3E:  // DS / notrack
        case 0x64:  // FS
        case 0x65:  // GS
        case 0x66:
        case 0x67:
        case 0xF0:
        case 0xF2:
        case 0xF3:
            return true;
        default:
            return false;
    }
}

bool IsRex(std::uint8_t byte) {
    return byte >= 0x40 && byte <= 0x4F;
}

// Little-endian assembly, at most 4 bytes (longer moffs are used for length only;
// the value itself takes no part in recomputation).
std::uint32_t ReadLittle(const std::uint8_t* p, std::uint32_t size) {
    std::uint32_t value = 0;
    for (std::uint32_t i = 0; i < size && i < 4; ++i) {
        value |= static_cast<std::uint32_t>(p[i]) << (8 * i);
    }
    return value;
}

std::uint32_t ImmSize(ImmKind kind, Mode mode, bool p66, bool rex_w, bool p67) {
    const bool is64 = mode == Mode::k64;
    switch (kind) {
        case ImmKind::kNone:
            return 0;
        case ImmKind::kIb:
            return 1;
        case ImmKind::kIz:
            return p66 ? 2u : 4u;
        case ImmKind::kIv:
            return rex_w ? 8u : (p66 ? 2u : 4u);
        case ImmKind::kIw:
            return 2;
        case ImmKind::kMoffs:
            // 64-bit defaults to 8 bytes (67 -> 4); 32-bit defaults to 4 bytes
            // (67 -> 2, address size falls back to 16 bits).
            if (is64) {
                return p67 ? 4u : 8u;
            }
            return p67 ? 2u : 4u;
        case ImmKind::kEnter:
            return 3;
        case ImmKind::kRel8:
            return 1;
        case ImmKind::kRel32:
            // In 64-bit mode the operand size of a near branch is forced to 64, so 66
            // only occupies a byte of length; in 32-bit mode 66 really turns the
            // displacement into 16 bits, and the caller reports kRel16.
            return (is64 || !p66) ? 4u : 2u;
    }
    return 0;
}

}  // namespace

bool DecodeLength(Mode mode, const std::uint8_t* code, std::size_t available, Fields* out) {
    if (out == nullptr) {
        return false;
    }
    const bool is64 = mode == Mode::k64;

    Fields f;
    const auto fail = [&f, out](Reject reason) {
        f.reject = reason;
        f.length = 0;
        *out = f;
        return false;
    };

    if (code == nullptr) {
        return fail(Reject::kTruncated);
    }
    const std::size_t limit = available < kMaxInsnLen ? available : kMaxInsnLen;

    // ---- 1. prefixes: legacy prefixes and REX may both repeat, and REX only takes
    // effect when it is immediately followed by the opcode ----
    std::size_t pos = 0;
    for (;;) {
        if (pos >= limit) {
            return fail(Reject::kTruncated);
        }
        const std::uint8_t byte = code[pos];
        if (IsLegacyPrefix(byte)) {
            switch (byte) {
                case 0x66:
                    f.p66 = true;
                    break;
                case 0x67:
                    f.p67 = true;
                    break;
                case 0x3E:
                    f.p3e = true;
                    break;
                case 0xF0:
                    f.p_f0 = true;
                    break;
                case 0xF2:
                    f.p_f2 = true;
                    break;
                case 0xF3:
                    f.p_f3 = true;
                    break;
                default:
                    break;  // the other segment prefixes only occupy length
            }
            f.has_rex = false;  // a prefix inserted after the REX invalidates that REX
            f.rex = 0;
            ++pos;
            continue;
        }
        if (is64 && IsRex(byte)) {
            f.has_rex = true;
            f.rex = byte;
            f.rex_off = static_cast<std::uint8_t>(pos);
            ++pos;
            continue;
        }
        break;
    }
    if (pos >= limit) {
        return fail(Reject::kTruncated);
    }
    f.prefix_len = static_cast<std::uint8_t>(pos);
    f.legacy_len = f.has_rex ? static_cast<std::uint8_t>(pos - 1) : static_cast<std::uint8_t>(pos);

    // ---- 2. opcode, including the 0F / 0F38 / 0F3A escapes ----
    const std::uint8_t first = code[pos];
    f.opcode_off = static_cast<std::uint8_t>(pos);
    ++pos;
    f.map = OpMap::kOneByte;
    f.opcode = first;
    f.opcode_len = 1;

    if (first == 0x0F) {
        if (pos >= limit) {
            return fail(Reject::kTruncated);
        }
        const std::uint8_t second = code[pos];
        ++pos;
        if (second == 0x38 || second == 0x3A) {
            if (pos >= limit) {
                return fail(Reject::kTruncated);
            }
            f.map = (second == 0x38) ? OpMap::k0F38 : OpMap::k0F3A;
            f.opcode = code[pos];
            ++pos;
            f.opcode_len = 3;
        } else {
            f.map = OpMap::k0F;
            f.opcode = second;
            f.opcode_len = 2;
            if (second == 0x0F) {
                return fail(Reject::k3DNow);  // 0F 0F /r ib; the whole family is rejected here
            }
        }
    } else if (first == 0xC4 || first == 0xC5) {
        // In 64-bit mode this is always VEX; in 32-bit mode the same byte is shared by
        // LES/LDS and the VEX prefix space, so the length cannot be determined -> reject.
        return fail(Reject::kVex);
    } else if (first == 0x62) {
        // In 64-bit mode this is always EVEX; in 32-bit mode it is BOUND (overlapping with
        // EVEX) -> rejected as well.
        return fail(Reject::kEvex);
    } else if (first == 0x9A || first == 0xEA) {
        return fail(Reject::kFarBranch);  // far jump / far call
    }

    const OpSpec& spec = Lookup(f.map, f.opcode, is64);
    if (!spec.valid) {
        return fail(Reject::kInvalidEncoding);
    }

    // ---- 3. ModRM / SIB / displacement ----
    // 32-bit + 67 -> 16-bit addressing: no SIB, and mod=00/rm=110 consumes disp16.
    const bool addr16 = !is64 && f.p67;
    std::uint32_t disp_len = 0;
    if (spec.has_modrm) {
        if (pos >= limit) {
            return fail(Reject::kTruncated);
        }
        const std::uint8_t modrm = code[pos];
        ++pos;
        f.has_modrm = true;
        f.modrm = modrm;
        f.mod = static_cast<std::uint8_t>(modrm >> 6);
        f.reg = static_cast<std::uint8_t>((modrm >> 3) & 0x7);
        f.rm = static_cast<std::uint8_t>(modrm & 0x7);

        // FF /3 and FF /5 (far call / far jump) are rejected; for 8F only /0 is POP,
        // the rest are XOP or illegal.
        if (f.map == OpMap::kOneByte && f.opcode == 0xFF && (f.reg == 3 || f.reg == 5)) {
            return fail(Reject::kFarBranch);
        }
        if (f.map == OpMap::kOneByte && f.opcode == 0x8F && f.reg != 0) {
            return fail(Reject::kXop);
        }

        if (addr16) {
            if (f.mod == 0 && f.rm == 6) {
                disp_len = 2;  // [disp16]
            } else if (f.mod == 1) {
                disp_len = 1;
            } else if (f.mod == 2) {
                disp_len = 2;
            }
        } else {
            std::uint8_t sib_base = 0;
            if (f.mod != 3 && f.rm == 4) {
                if (pos >= limit) {
                    return fail(Reject::kTruncated);
                }
                f.sib = code[pos];
                f.has_sib = true;
                sib_base = static_cast<std::uint8_t>(f.sib & 0x7);
                ++pos;
            }
            if (f.mod == 0) {
                if (f.rm == 5) {
                    disp_len = 4;
                } else if (f.rm == 4 && sib_base == 5) {
                    disp_len = 4;  // [disp32 + index*scale]: absolute addressing, not RIP-relative
                }
            } else if (f.mod == 1) {
                disp_len = 1;
            } else if (f.mod == 2) {
                disp_len = 4;
            }

            // RIP-relative only exists in 64-bit mode: mod=00, rm=101, no 67.
            // The same encoding in 32-bit mode is an **absolute disp32**; after the move
            // the target address is unchanged, so it can simply be copied as is.
            if (is64 && f.mod == 0 && f.rm == 5 && !f.p67) {
                f.rip_relative = true;
            }
        }
    }

    if (disp_len != 0) {
        if (pos + disp_len > limit) {
            return fail(Reject::kTruncated);
        }
        f.disp_off = static_cast<std::uint8_t>(pos);
        f.disp_len = static_cast<std::uint8_t>(disp_len);
        f.disp = ReadLittle(code + pos, disp_len);
        pos += disp_len;
    }

    // ---- 4. immediate / branch displacement ----
    ImmKind imm = spec.imm;
    if (f.map == OpMap::kOneByte) {
        if (f.opcode == 0xF6 || f.opcode == 0xF7) {
            // group3: only /0 and /1 (TEST) carry an immediate, whose width matches
            // Eb / Ev respectively.
            imm = f.reg < 2 ? (f.opcode == 0xF6 ? ImmKind::kIb : ImmKind::kIz) : ImmKind::kNone;
        } else if (f.opcode == 0xC7 && f.modrm == 0xF8) {
            imm = ImmKind::kRel32;  // XBEGIN rel32
        }
    }

    const bool rex_w = is64 && f.has_rex && (f.rex & 0x08) != 0;
    const std::uint32_t imm_len = ImmSize(imm, mode, f.p66, rex_w, f.p67);
    if (imm == ImmKind::kRel8 || imm == ImmKind::kRel32) {
        f.rel_len = static_cast<std::uint8_t>(imm_len);
        f.rel_off = static_cast<std::uint8_t>(pos);
    } else {
        f.imm_len = static_cast<std::uint8_t>(imm_len);
        f.imm_off = static_cast<std::uint8_t>(pos);
    }

    const std::size_t total = pos + imm_len;
    if (total > kMaxInsnLen) {
        return fail(Reject::kTooLong);
    }
    if (total > available) {
        return fail(Reject::kTruncated);
    }

    // `66 E9/E8/0F 8x` in 32-bit mode really is rel16: the length is consumed as 2 bytes
    // first and **then** rejected, so that diagnostics can distinguish "we do not support
    // rel16" from "not enough bytes".
    if (!is64 && f.p66 && imm == ImmKind::kRel32) {
        return fail(Reject::kRel16);
    }

    if (f.rel_len != 0) {
        f.rel = ReadLittle(code + f.rel_off, f.rel_len);
    }

    f.length = static_cast<std::uint32_t>(total);
    f.reject = Reject::kNone;
    *out = f;
    return true;
}

}  // namespace x86core
}  // namespace skihook
