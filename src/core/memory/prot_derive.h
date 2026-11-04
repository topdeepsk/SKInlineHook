// Protection derivation: turns the "read once / write once" observations into the original
// protection without performing any memory access.
#ifndef SKIHOOK_CORE_MEMORY_PROT_DERIVE_H
#define SKIHOOK_CORE_MEMORY_PROT_DERIVE_H

#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

// Observations for one page. A fallback is only taken when the corresponding read or write
// returned kDenied.
struct ProtObservation {
    Status read = Status::kOk;                     // First result of vm_read
    Status read_fallback = Status::kUnsupported;   // Result of protect(R|X) after the read failed
    Status write = Status::kOk;                    // First result of vm_write
    Status write_fallback = Status::kUnsupported;  // Result of protect(R|W|X) after the write failed
};

struct ProtDerivation {
    Status status = Status::kOk;                      // kInvalid=unmapped, kDenied=protection
                                                      // refused, kUnknown=do not guess
    platform::Prot original = platform::Prot::kNone;  // Valid when status == kOk
    bool added_read = false;                          // R was added temporarily for the read (the
                                                      // original page lacked R)
    bool added_write = false;                         // W was added temporarily for the write (the
                                                      // original page lacked W)
};

// Probe-failure mapping: kInvalid (ENOMEM) -> unmapped, kDenied (EACCES) -> protection refused,
// everything else (kUnknown / kNoSpace / kUnsupported) becomes kUnknown and is never collapsed
// into kDenied.
Status MapProtectFailure(Status protect_status);

// Original protection = (was readable ? R : 0) | (was writable ? W : 0) | X; X is always 1.
platform::Prot ComposeOriginal(bool was_readable, bool was_writable);

// Derived from the observation above; X is always 1, and kUnknown is never treated as "not
// writable".
ProtDerivation DeriveProtection(const ProtObservation& observation);

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_PROT_DERIVE_H
