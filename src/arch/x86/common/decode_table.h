// Encoding tables of the x86 family: x86-64 and 32-bit x86 share the same
// "what does this encoding consume" description; they differ only in the one-byte
// map (in 32-bit mode 0x40-0x4F are INC/DEC and 0x60/0x61 are PUSHA/POPA, etc.).
//
// The table only answers "is there a ModRM byte, which class the immediate belongs
// to", never the semantics (it is table-driven, so adding an instruction equals
// adding one table row).
#ifndef SKIHOOK_ARCH_X86_COMMON_DECODE_TABLE_H
#define SKIHOOK_ARCH_X86_COMMON_DECODE_TABLE_H

#include <cstdint>

namespace skihook {
namespace x86core {

// Encoding map the opcode belongs to: one byte / 0F / 0F38 / 0F3A.
enum class OpMap : std::uint8_t { kOneByte = 0, k0F = 1, k0F38 = 2, k0F3A = 3 };

// Width class of the immediate; the actual byte count also depends on 66 / REX.W /
// 67 (see ImmSize in x86_length.cpp).
enum class ImmKind : std::uint8_t {
    kNone = 0,
    kIb,     // 1 byte
    kIz,     // 66 ? 2 : 4 (REX.W does not change z)
    kIv,     // 64-bit: REX.W ? 8 : (66 ? 2 : 4); 32-bit: 66 ? 2 : 4
    kIw,     // fixed 2 bytes (first immediate of RET imm16 / ENTER)
    kMoffs,  // absolute address offset: 64-bit 67 ? 4 : 8; 32-bit 67 ? 2 : 4
    kEnter,  // ENTER: imm16 + imm8
    kRel8,   // 1-byte branch displacement
    kRel32,  // near branch displacement: always 4 bytes in 64-bit; **2 bytes** in
             // 32-bit mode with 66
};

struct OpSpec {
    bool valid;      // whether this encoding is legal in this mode
    bool has_modrm;  // whether a ModRM byte is present
    ImmKind imm;
};

// Table lookup entry point. is64 only affects the one-byte map; the 0F / 0F38 /
// 0F3A maps have the same width in both modes.
// When valid == false the decoder reports E_UNSUPPORTED_INSN.
const OpSpec& Lookup(OpMap map, std::uint8_t opcode, bool is64);

}  // namespace x86core
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_COMMON_DECODE_TABLE_H
