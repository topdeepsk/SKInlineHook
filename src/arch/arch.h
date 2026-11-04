// Architecture layer interface: pure data transforms, compilable on any host.
#ifndef SKIHOOK_ARCH_ARCH_H
#define SKIHOOK_ARCH_ARCH_H

#include <cstddef>
#include <cstdint>

#include <skihook/rules.h>

namespace skihook {

class CodeBuffer;

enum class InsnKind : std::uint8_t {
    kNormal,          // no PC dependency, can be copied verbatim
    kBranch,          // b / jmp
    kBranchLink,      // bl / call
    kBranchCond,      // b.cond / jcc
    kCompareBranch,   // cbz / cbnz
    kTestBranch,      // tbz / tbnz
    kLoadLiteral,     // ldr literal (including LDRSW / PRFM / SIMD)
    kPcRelativeAddr,  // adr / adrp
    kRipRelativeMem,  // x64 RIP-relative memory operand
    kLoop,            // loop / loope / jecxz / xbegin
    kUnsupported,     // cannot be relocated safely
};

struct DecodedInsn {
    std::uint32_t length;
    InsnKind kind;
    std::uint64_t pc;          // original address
    std::uint64_t abs_target;  // branch target / literal address, already resolved
    std::uint8_t raw[16];
};

// Generation parameters for the closure bridge (instrument). The bridge is "bytes
// generated per architecture", so core only fills in the parameters and never touches
// encoding: MSVC / clang / GCC then share one implementation, and core never grows
// architecture branches.
struct BridgeConfig {
    std::uint64_t block_addr;    // final address of bridge's first byte (PC-relative forms use it)
    std::uint64_t hit_pc;        // hit point, written as the initial value of ctx->pc
    std::uint64_t resume_entry;  // jump block entry: run relocated originals, then go to target+N
    const void* dispatcher;      // extern "C" std::uintptr_t dispatcher(ctx, record)
    const void* record;          // installation record passed to dispatcher (stable address)
};

struct ArchOps {
    const char* name;
    std::uint32_t max_insn_len;
    std::uint32_t min_patch_bytes;  // minimum number of bytes covering a reachable jump
    std::uint32_t branch_range;     // short-jump reach, used for near allocation; 0 means none

    bool (*decode)(std::uint64_t pc, const std::uint8_t* code, DecodedInsn* out);
    // site_rules are the patch group rules (the long form uses literal_align and
    // scratch_regs); nullptr means "no restriction", used only for reachability probing,
    // and that path cares only about the length of the short form.
    bool (*emit_patch)(std::uint64_t from, std::uint64_t to, const skihook_site_rules* site_rules, CodeBuffer* out);
    bool (*emit_relocated)(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc, CodeBuffer* out);
    bool (*emit_closure_bridge)(const BridgeConfig* cfg, CodeBuffer* out);

    // Target address normalization: on ARM32 the function pointer's bit0 is the Thumb
    // state bit, and the actual code address to write must have it cleared; architectures
    // without this convention keep nullptr, meaning an identity mapping.
    std::uint64_t (*normalize_target)(std::uint64_t address) = nullptr;
};

// Provided by the arch directory selected by CMake; returns nullptr at the P0 stage.
const ArchOps* GetArchOps();

}  // namespace skihook

#endif  // SKIHOOK_ARCH_ARCH_H
