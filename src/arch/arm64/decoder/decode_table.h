// A64 encoding table: family classification and register-access analysis.
// Restricts "adding an instruction" to "adding one table row"; the decoder itself only extracts fields.
// Pure data: no platform headers / inline assembly; compiles on any host architecture.
#ifndef SKIHOOK_ARCH_ARM64_DECODER_DECODE_TABLE_H
#define SKIHOOK_ARCH_ARM64_DECODER_DECODE_TABLE_H

#include <cstddef>
#include <cstdint>

namespace skihook {
namespace arm64 {

// Instruction families. kNormal means "does not read PC, can be copied verbatim".
enum class Family : std::uint8_t {
    kBranch,         // B imm26
    kBranchLink,     // BL imm26
    kBranchCond,     // B.cond imm19 (includes the unconditional forms with cond = 1110 / 1111)
    kBcCond,         // BC.cond (v8.8 FEAT_HBC): rejects the whole family
    kCompareBranch,  // CBZ / CBNZ
    kTestBranch,     // TBZ / TBNZ
    kAdr,            // ADR imm21
    kAdrp,           // ADRP imm21 (page distance)
    kLoadLiteral,    // LDR literal family (W/X/SW/PRFM/S/D/Q)
    kLdraa,          // LDRAA / LDRAB: rejects the whole family
    kNormal,
};

struct FamilyEntry {
    std::uint32_t mask;
    std::uint32_t value;
    Family family;
};

// Table order is match priority; BC.cond must precede B.cond (both masks require bits[31:24] = 0x54).
extern const FamilyEntry kFamilyTable[];
extern const std::size_t kFamilyCount;

Family LookupFamily(std::uint32_t word);

// Register access: bit i corresponds to x<i>; only x0..x30 are tracked (x31 is XZR / SP, never in any mask).
//
// The purpose is scratch liveness analysis: before the trampoline clobbers x16/x17 it must know whether the
// covered range reads them (a value flows in from outside) or writes them (a value flows out of the
// range). A **conservative approximation** is used here: unrecognized encodings return kAccessBoth; rather
// than guessing, let the caller switch scratch or reject.
struct RegAccess {
    std::uint32_t reads;
    std::uint32_t writes;
};

// All-bits-set "both read and write" result; every uncovered encoding returns it (fail-closed).
constexpr RegAccess kAccessBoth{0xFFFFFFFFu, 0xFFFFFFFFu};

RegAccess GetRegAccess(std::uint32_t word);

inline bool Touches(std::uint32_t mask, std::uint32_t reg) {
    return reg < 32 && ((mask >> reg) & 1u) != 0;
}

}  // namespace arm64
}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARM64_DECODER_DECODE_TABLE_H
