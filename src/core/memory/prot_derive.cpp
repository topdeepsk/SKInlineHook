#include "core/memory/prot_derive.h"

namespace skihook {
namespace {

// Read-phase classification: success means readable; only a denial qualifies for the fallback
// (re-read after adding R).
Status ClassifyRead(const ProtObservation& observation, bool* added_read) {
    *added_read = false;
    if (observation.read == Status::kOk) {
        return Status::kOk;
    }
    if (observation.read != Status::kDenied) {
        // ENOSYS / EPERM and the like are not permission problems: neither readable nor
        // unreadable is guessed.
        return Status::kUnknown;
    }
    const Status fallback = MapProtectFailure(observation.read_fallback);
    if (fallback != Status::kOk) {
        return fallback;  // kInvalid -> unmapped; kDenied -> execution not allowed
    }
    *added_read = true;  // R was originally 0 (XOM)
    return Status::kOk;
}

Status ClassifyWrite(const ProtObservation& observation, bool* added_write) {
    *added_write = false;
    if (observation.write == Status::kOk) {
        return Status::kOk;
    }
    if (observation.write != Status::kDenied) {
        return Status::kUnknown;
    }
    const Status fallback = MapProtectFailure(observation.write_fallback);
    if (fallback != Status::kOk) {
        return fallback;
    }
    *added_write = true;  // W was originally 0
    return Status::kOk;
}

}  // namespace

Status MapProtectFailure(Status protect_status) {
    switch (protect_status) {
        case Status::kOk:
            return Status::kOk;
        case Status::kInvalid:
            return Status::kInvalid;
        case Status::kDenied:
            return Status::kDenied;
        case Status::kNoSpace:
        case Status::kUnknown:
        case Status::kUnsupported:
            return Status::kUnknown;
    }
    return Status::kUnknown;
}

platform::Prot ComposeOriginal(bool was_readable, bool was_writable) {
    platform::Prot prot = platform::Prot::kExecute;
    if (was_readable) {
        prot = prot | platform::Prot::kRead;
    }
    if (was_writable) {
        prot = prot | platform::Prot::kWrite;
    }
    return prot;
}

ProtDerivation DeriveProtection(const ProtObservation& observation) {
    ProtDerivation derivation;
    derivation.status = ClassifyRead(observation, &derivation.added_read);
    if (derivation.status != Status::kOk) {
        return derivation;
    }
    derivation.status = ClassifyWrite(observation, &derivation.added_write);
    if (derivation.status != Status::kOk) {
        return derivation;
    }
    derivation.original = ComposeOriginal(!derivation.added_read, !derivation.added_write);
    return derivation;
}

}  // namespace skihook
