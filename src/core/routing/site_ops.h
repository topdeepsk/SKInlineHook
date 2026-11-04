// The "architecture dependent" part of a patch site.
//
// The routing flow (form selection -> footprint computation -> boundary proof -> trampoline emit ->
// transactional write) is shared by all architectures; only the following things vary with the
// instruction set: how instructions are decoded, which instruction is a terminator, what padding
// looks like, how many bytes each instruction may expand to inside the trampoline, and who emits the
// trampoline bytes.
// Hence only one function-pointer struct is kept here and routing.cpp stays a single implementation
// (no copy for arm64).
#ifndef SKIHOOK_CORE_ROUTING_SITE_OPS_H
#define SKIHOOK_CORE_ROUTING_SITE_OPS_H

#include <cstddef>
#include <cstdint>

#include <skihook/rules.h>

#include "arch/arch.h"

namespace skihook {

class CodeBuffer;

namespace routing {

enum class DecodeOutcome : std::uint8_t {
    kOk,
    kUnsupported,  // Illegal encoding / not supported yet: the whole path fails, no guessing
    kTruncated,    // Not enough readable bytes to decode one instruction: widen and retry
};

struct SiteOps {
    const char* name;

    // Number of bytes of the trampoline entry landing pad (endbr64 on x64, bti c on arm64); it is
    // not counted into any instruction's out_size and is not part of the patch footprint N.
    std::uint32_t landing_pad_bytes;
    // Maximum bytes of a single instruction inside the trampoline: the upper bound of the
    // trampoline block budget.
    std::uint32_t max_out_per_insn;
    // Byte count of the longest form of the tail jump back.
    std::uint32_t tail_jump_max;
    // Maximum number of instructions the footprint may cover: keeps a malformed input from sending
    // the scan out of control.
    std::uint32_t max_insn_count;
    // Upper bound of the head read window (footprint + one longest instruction + boundary scan
    // margin).
    std::size_t read_window_max;
    // Margin scanned past the terminator by the boundary proof.
    std::uint32_t boundary_scan;
    // Byte counts of the two patch forms: the short form lands inside the branch range, the long
    // form is used outside it.
    std::uint32_t form_short;
    std::uint32_t form_long;
    // Width of the atomic-write mode: 0 means this architecture has no such mode and uses a
    // whole-range write.
    // When non-zero, padding the short form to that many bytes and aligning T to it allows the whole
    // patch to be laid down by one aligned store; the padded width is also the footprint N (x64 uses
    // 8: E9 rel32 + 3 bytes). The padded tail bytes are filled by routing with the site's original
    // bytes (not NOP): those tail bytes belong to the original instruction stream, and writing NOP
    // would change the semantics.
    std::uint32_t atomic_width;

    // Decodes one instruction; available is the number of bytes the caller guarantees to be readable.
    DecodeOutcome (*decode)(std::uint64_t pc, const std::uint8_t* code, std::size_t available, DecodedInsn* out);
    // Terminator: the "valid instruction sequence" ends here. ret is not a function boundary.
    bool (*is_terminator)(const DecodedInsn& insn);
    // Whether [bytes, bytes+size) is entirely alignment padding at the tail of a function (byte by
    // byte on x64, 4-byte word by word on arm64).
    bool (*is_padding)(const std::uint8_t* bytes, std::size_t size);
    // Emits "landing pad + instruction area + tail jump back"; returns SKIHOOK_OK on success and
    // SKIHOOK_E_* on failure.
    int (*emit_trampoline)(const DecodedInsn* insns, std::size_t count, std::uint64_t resume_pc,
                           std::uint64_t block_addr, const skihook_rules& rules, CodeBuffer* out);
    // Absolute jump (shared by the veneer internals and the site's long form): from -> to does not
    // depend on distance and can only clobber scratch.
    // from is the real address where this sequence will land (the arm64 literal alignment is decided
    // from it); literal_align / scratch_regs both take the rules of that site: the veneer uses
    // rules.veneer, the trampoline tail uses rules.relocated.
    // Returns true on success; writes no byte on failure.
    bool (*emit_absolute_jump)(std::uint64_t from, std::uint64_t to, const skihook_site_rules& site, CodeBuffer* out);

    // Indivisible execution block: if this instruction opens a block, returns the byte count of the
    // whole block (including the instruction itself); otherwise returns 0. The footprint N must cover
    // through the end of the block -- an IT block must never be split.
    // Architectures without such a structure keep nullptr.
    std::uint32_t (*group_span)(std::uint64_t pc, const std::uint8_t* code, std::size_t available,
                                const DecodedInsn& insn) = nullptr;
    // Upper bound on the byte count of one execution block (0 = this architecture has no execution
    // block): when widening the window, this reads through to the block end in one go.
    std::uint32_t max_group_bytes = 0;

    // Target address used when jumping to a **code block generated by this library** (veneer /
    // trampoline block): converts the block address into a "target" that can be written into a branch
    // instruction. On ARM32 a Thumb-generated block must carry bit0, because `emit_patch` uses bit0 to
    // express "the target is in Thumb state" and `LDR.W PC` cannot switch state -- the block itself is
    // Thumb encoded and the site is Thumb too, so it counts as a Thumb target. The other architectures
    // (including ARM32 in A32 state) are the identity mapping and keep nullptr.
    // Note: the block address itself (the page base) does not change; only the value written into the
    // instruction carries the state bit.
    std::uint64_t (*code_address)(std::uint64_t block) = nullptr;
};

// Supplied by the arch directory selected by CMake (site_registry.cpp dispatches by target
// architecture).
const SiteOps* GetSiteOps();

}  // namespace routing
}  // namespace skihook

#endif  // SKIHOOK_CORE_ROUTING_SITE_OPS_H
