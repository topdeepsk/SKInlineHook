#include "core/memory/code_buffer.h"

#include <cstring>

namespace skihook {

namespace {

bool Fits(std::size_t used, std::size_t extra) {
    return extra <= CodeBuffer::kMaxCapacity - used;
}

}  // namespace

CodeBuffer::CodeBuffer(std::size_t capacity_hint) {
    bytes_.reserve(capacity_hint < kMaxCapacity ? capacity_hint : kMaxCapacity);
}

bool CodeBuffer::Append(const void* src, std::size_t size) {
    if (size == 0) {
        return true;
    }
    if (src == nullptr || !Fits(bytes_.size(), size)) {
        return false;
    }
    const auto* first = static_cast<const std::uint8_t*>(src);
    bytes_.insert(bytes_.end(), first, first + size);
    return true;
}

bool CodeBuffer::AppendU32(std::uint32_t value) {
    return Append(&value, sizeof(value));
}

bool CodeBuffer::AppendU64(std::uint64_t value) {
    return Append(&value, sizeof(value));
}

bool CodeBuffer::PatchU32(std::size_t offset, std::uint32_t value) {
    // Only backfill the region already written out: a placeholder must be Append'ed first, so
    // size() never grows silently.
    if (offset > bytes_.size() || bytes_.size() - offset < sizeof(value)) {
        return false;
    }
    std::memcpy(bytes_.data() + offset, &value, sizeof(value));
    return true;
}

void CodeBuffer::Reset() {
    bytes_.clear();
}

}  // namespace skihook
