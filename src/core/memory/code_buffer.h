// Byte container: linear append plus reserve-then-backfill (fixup), hard limit 4KB.
// It only produces bytes and never allocates executable memory; moving into an executable block is
// done by the trampoline in P2.
#ifndef SKIHOOK_CORE_MEMORY_CODE_BUFFER_H
#define SKIHOOK_CORE_MEMORY_CODE_BUFFER_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace skihook {

class CodeBuffer {
public:
    static constexpr std::size_t kMaxCapacity = 4096;

    // capacity_hint is only used for preallocation; the logical limit is always kMaxCapacity and
    // going past it fails.
    explicit CodeBuffer(std::size_t capacity_hint = 128);

    std::size_t size() const { return bytes_.size(); }
    std::size_t capacity() const { return kMaxCapacity; }
    bool empty() const { return bytes_.empty(); }

    // data() may be nullptr when size() == 0.
    const std::uint8_t* data() const { return bytes_.data(); }
    std::uint8_t* data() { return bytes_.data(); }

    // On append failure the container is left unchanged; AppendU32/U64 write in host byte order
    // (all current targets are little-endian).
    bool Append(const void* src, std::size_t size);
    bool AppendU32(std::uint32_t value);
    bool AppendU64(std::uint64_t value);

    // Backfill: write 4 bytes at offset; fails without touching any byte if that would run past the
    // bytes written so far.
    bool PatchU32(std::size_t offset, std::uint32_t value);

    void Reset();  // Clears the contents only, keeping the allocated storage

private:
    std::vector<std::uint8_t> bytes_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_CODE_BUFFER_H
