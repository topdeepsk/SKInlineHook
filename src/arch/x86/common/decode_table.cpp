// Length decoding tables. An entry only states "is it legal + does it have a
// ModRM byte + immediate class"; the semantic classification (branch /
// RIP-relative / LOOP) is decided per opcode by the respective decoder.
//
// The one-byte map is split per mode: in 64-bit mode 0x40-0x4F are REX (eaten by
// the prefix loop) and 0x60/0x61/0xCE/0xD4/0xD5 are illegal; in 32-bit mode they
// are INC/DEC, PUSHA/POPA, INTO and AAM/AAD. The 0F map has identical length rules
// in both modes (3DNow 0F 0F is rejected uniformly by the decoder), so there is
// only one copy of it.
#include "arch/x86/common/decode_table.h"

namespace skihook {
namespace x86core {
namespace {

// Three orthogonal attributes, squeezed into a table of 256 rows that can be
// checked line by line via short macros.
#define M {true, true, ImmKind::kNone}   // has ModRM
#define N {true, false, ImmKind::kNone}  // no operands
#define I8 {true, false, ImmKind::kIb}
#define IZ {true, false, ImmKind::kIz}
#define IV {true, false, ImmKind::kIv}
#define IW {true, false, ImmKind::kIw}
#define MOFFS {true, false, ImmKind::kMoffs}
#define ENTER {true, false, ImmKind::kEnter}
#define R8 {true, false, ImmKind::kRel8}
#define R32 {true, false, ImmKind::kRel32}
#define MI8 {true, true, ImmKind::kIb}
#define MIZ {true, true, ImmKind::kIz}
#define X {false, false, ImmKind::kNone}  // illegal / unassigned / rejected early by decoder

// One-byte map (64-bit). 0x26/0x2E/0x36/0x3E/0x64/0x65/0x66/0x67/0xF0/0xF2/0xF3/0x40-0x4F
// are already consumed by the prefix loop during decoding, so the entries here are unreachable;
// they are marked X only so that they are not mistaken for opcodes.
const OpSpec kOneByte64[256] = {
    /* 0x00 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x08 */ M,     M,     M,     M,     I8, IZ, X,   X,  // 0x0F escapes to the two-byte map
    /* 0x10 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x18 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x20 */ M,     M,     M,     M,     I8, IZ, X,   X,  // 0x24/0x25 are AND AL/eAX,imm
    /* 0x28 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x30 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x38 */ M,     M,     M,     M,     I8, IZ, X,   X,
    /* 0x40 */ X,     X,     X,     X,     X,  X,  X,   X,  // REX
    /* 0x48 */ X,     X,     X,     X,     X,  X,  X,   X,
    /* 0x50 */ N,     N,     N,     N,     N,  N,  N,   N,  // PUSH r64
    /* 0x58 */ N,     N,     N,     N,     N,  N,  N,   N,  // POP r64
    /* 0x60 */ X,     X,     X,     M,     X,  X,  X,   X,  // 0x62=EVEX/illegal, 0x63=MOVSXD
    /* 0x68 */ IZ,    MIZ,   I8,    MI8,   N,  N,  N,   N,  // 0x6C-0x6F INS/OUTS
    /* 0x70 */ R8,    R8,    R8,    R8,    R8, R8, R8,  R8,
    /* 0x78 */ R8,    R8,    R8,    R8,    R8, R8, R8,  R8,
    /* 0x80 */ MI8,   MIZ,   X,     MI8,   M,  M,  M,   M,  // 0x82 is illegal in 64-bit mode
    /* 0x88 */ M,     M,     M,     M,     M,  M,  M,   M,
    /* 0x90 */ N,     N,     N,     N,     N,  N,  N,   N,
    /* 0x98 */ N,     N,     X,     N,     N,  N,  N,   N,  // 0x9A CALLF is illegal
    /* 0xA0 */ MOFFS, MOFFS, MOFFS, MOFFS, N,  N,  N,   N,
    /* 0xA8 */ I8,    IZ,    N,     N,     N,  N,  N,   N,
    /* 0xB0 */ I8,    I8,    I8,    I8,    I8, I8, I8,  I8,
    /* 0xB8 */ IV,    IV,    IV,    IV,    IV, IV, IV,  IV,
    /* 0xC0 */ MI8,   MI8,   IW,    N,     X,  X,  MI8, MIZ,  // 0xC4/0xC5 are VEX
    /* 0xC8 */ ENTER, N,     IW,    N,     N,  I8, X,   N,    // 0xC2/0xCA = RET imm16
    /* 0xD0 */ M,     M,     M,     M,     X,  X,  X,   N,
    /* 0xD8 */ M,     M,     M,     M,     M,  M,  M,   M,  // x87 escape
    /* 0xE0 */ R8,    R8,    R8,    R8,    I8, I8, I8,  I8,
    /* 0xE8 */ R32,   R32,   X,     R8,    N,  N,  N,   N,  // 0xEA JMPF is illegal
    /* 0xF0 */ X,     N,     X,     X,     N,  N,  M,   M,  // 0xF1=INT1, 0xF4=HLT, 0xF5=CMC
    /* 0xF8 */ N,     N,     N,     N,     N,  N,  M,   M,
};

// One-byte map (32-bit). All differences from the 64-bit map stem from "there is
// no REX, so these encodings are different instructions":
//   0x06/0x07/0x0E/0x16/0x17/0x1E/0x1F  PUSH/POP segment register
//   0x27/0x2F/0x37/0x3F                 DAA/DAS/AAA/AAS
//   0x40-0x4F                           INC/DEC r32
//   0x60/0x61                           PUSHA/POPA
//   0x63                                ARPL (still ModRM, same length as MOVSXD)
//   0x82                                alias of 80 in group1 (legal)
//   0xCE                                INTO
//   0xD4/0xD5                           AAM/AAD (imm8)
// In 32-bit mode 0xC4/0xC5/0x62/0x9A/0xEA overlap with VEX/EVEX/far jump and are
// rejected uniformly by the decoder.
const OpSpec kOneByte32[256] = {
    /* 0x00 */ M,     M,     M,     M,     I8, IZ, N,   N,
    /* 0x08 */ M,     M,     M,     M,     I8, IZ, N,   N,
    /* 0x10 */ M,     M,     M,     M,     I8, IZ, N,   N,
    /* 0x18 */ M,     M,     M,     M,     I8, IZ, N,   N,
    /* 0x20 */ M,     M,     M,     M,     I8, IZ, N,   N,  // 0x27=DAA
    /* 0x28 */ M,     M,     M,     M,     I8, IZ, N,   N,  // 0x2F=DAS
    /* 0x30 */ M,     M,     M,     M,     I8, IZ, N,   N,  // 0x37=AAA
    /* 0x38 */ M,     M,     M,     M,     I8, IZ, N,   N,  // 0x3F=AAS
    /* 0x40 */ N,     N,     N,     N,     N,  N,  N,   N,  // INC/DEC r32
    /* 0x48 */ N,     N,     N,     N,     N,  N,  N,   N,
    /* 0x50 */ N,     N,     N,     N,     N,  N,  N,   N,  // PUSH r32
    /* 0x58 */ N,     N,     N,     N,     N,  N,  N,   N,  // POP r32
    /* 0x60 */ N,     N,     X,     M,     X,  X,  X,   X,  // PUSHA/POPA, 0x62=BOUND (rejected)
    /* 0x68 */ IZ,    MIZ,   I8,    MI8,   N,  N,  N,   N,  // 0x6C-0x6F INS/OUTS
    /* 0x70 */ R8,    R8,    R8,    R8,    R8, R8, R8,  R8,
    /* 0x78 */ R8,    R8,    R8,    R8,    R8, R8, R8,  R8,
    /* 0x80 */ MI8,   MIZ,   MI8,   MI8,   M,  M,  M,   M,  // 0x82 is an alias of 0x80
    /* 0x88 */ M,     M,     M,     M,     M,  M,  M,   M,
    /* 0x90 */ N,     N,     N,     N,     N,  N,  N,   N,
    /* 0x98 */ N,     N,     X,     N,     N,  N,  N,   N,  // 0x9A CALLF (rejected)
    /* 0xA0 */ MOFFS, MOFFS, MOFFS, MOFFS, N,  N,  N,   N,
    /* 0xA8 */ I8,    IZ,    N,     N,     N,  N,  N,   N,
    /* 0xB0 */ I8,    I8,    I8,    I8,    I8, I8, I8,  I8,
    /* 0xB8 */ IV,    IV,    IV,    IV,    IV, IV, IV,  IV,
    /* 0xC0 */ MI8,   MI8,   IW,    N,     X,  X,  MI8, MIZ,  // 0xC4/0xC5 = LES/LDS/VEX (rejected)
    /* 0xC8 */ ENTER, N,     IW,    N,     N,  I8, N,   N,    // 0xCE=INTO, 0xCF=IRET
    /* 0xD0 */ M,     M,     M,     M,     I8, I8, X,   N,    // AAM/AAD, 0xD6=SALC (undefined)
    /* 0xD8 */ M,     M,     M,     M,     M,  M,  M,   M,    // x87 escape
    /* 0xE0 */ R8,    R8,    R8,    R8,    I8, I8, I8,  I8,
    /* 0xE8 */ R32,   R32,   X,     R8,    N,  N,  N,   N,  // 0xEA JMPF (rejected)
    /* 0xF0 */ X,     N,     X,     X,     N,  N,  M,   M,  // 0xF1=INT1, 0xF4=HLT, 0xF5=CMC
    /* 0xF8 */ N,     N,     N,     N,     N,  N,  M,   M,
};

// 0F map (shared by both modes).
const OpSpec k0F[256] = {
    /* 0x00 */ M,   M,   M,   M,   X,   N,   N,   N,
    /* 0x08 */ N,   N,   X,   N,   X,   M,   N,   X,  // 0x0B=UD2, 0x0D=PREFETCHW, 0x0E=FEMMS, 0x0F=3DNow
    /* 0x10 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x18 */ M,   M,   M,   M,   M,   M,   M,   M,  // 0x1E includes endbr64 (F3 0F 1E FA)
    /* 0x20 */ M,   M,   M,   M,   X,   X,   X,   X,
    /* 0x28 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x30 */ N,   N,   N,   N,   N,   N,   X,   X,
    /* 0x38 */ X,   X,   X,   X,   X,   X,   X,   X,  // 0x38/0x3A escape to the three-byte map
    /* 0x40 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x48 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x50 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x58 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x60 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x68 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x70 */ MI8, MI8, MI8, MI8, M,   M,   M,   N,
    /* 0x78 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x80 */ R32, R32, R32, R32, R32, R32, R32, R32,
    /* 0x88 */ R32, R32, R32, R32, R32, R32, R32, R32,
    /* 0x90 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0x98 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xA0 */ N,   N,   N,   M,   MI8, M,   X,   X,
    /* 0xA8 */ N,   N,   N,   M,   MI8, M,   M,   M,
    /* 0xB0 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xB8 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xC0 */ M,   M,   MI8, M,   MI8, MI8, MI8, M,
    /* 0xC8 */ N,   N,   N,   N,   N,   N,   N,   N,
    /* 0xD0 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xD8 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xE0 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xE8 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xF0 */ M,   M,   M,   M,   M,   M,   M,   M,
    /* 0xF8 */ M,   M,   M,   M,   M,   M,   M,   M,
};

#undef M
#undef N
#undef I8
#undef IZ
#undef IV
#undef IW
#undef MOFFS
#undef ENTER
#undef R8
#undef R32
#undef MI8
#undef MIZ
#undef X

const OpSpec kMap38 = {true, true, ImmKind::kNone};
const OpSpec kMap3A = {true, true, ImmKind::kIb};

}  // namespace

// The 0F38 / 0F3A maps are not verified entry by entry for "is this an assigned
// instruction" in this milestone: every assigned entry in these two maps is "has
// ModRM (0F3A plus an imm8)", so the length does not depend on the opcode value.
// Executing an unassigned entry is already #UD anyway, and length decoding is only
// responsible for "can one whole instruction be consumed safely", so no separate
// error is reported for unassigned entries here; the length advances according to
// the ModRM rules as usual.
const OpSpec& Lookup(OpMap map, std::uint8_t opcode, bool is64) {
    switch (map) {
        case OpMap::kOneByte:
            return is64 ? kOneByte64[opcode] : kOneByte32[opcode];
        case OpMap::k0F:
            return k0F[opcode];
        case OpMap::k0F38:
            return kMap38;
        case OpMap::k0F3A:
            return kMap3A;
    }
    return kMap38;  // unreachable: OpMap is fully covered by the switch
}

}  // namespace x86core
}  // namespace skihook
