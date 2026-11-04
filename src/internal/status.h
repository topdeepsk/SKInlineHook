// Internal status codes: they only describe "what happened"; the api layer converts them
// to public error codes.
#ifndef SKIHOOK_INTERNAL_STATUS_H
#define SKIHOOK_INTERNAL_STATUS_H

#include <cstdint>

#include <skihook/status.h>

namespace skihook {

enum class Status : std::uint8_t {
    kOk,
    kDenied,       // page permissions forbid it (read/write/prot change denied)
    kNoSpace,      // address already taken (near allocation)
    kInvalid,      // address not mapped
    kUnknown,      // undeterminable (ENOSYS / EPERM etc.), must not be treated as kDenied
    kUnsupported,  // capability absent on this platform or in this build
};

inline int ToErrorCode(Status status) {
    switch (status) {
        case Status::kOk:
            return SKIHOOK_OK;
        case Status::kDenied:
            return SKIHOOK_E_DENIED;
        case Status::kNoSpace:
            return SKIHOOK_E_NO_NEAR_MEMORY;
        case Status::kInvalid:
            return SKIHOOK_E_UNMAPPED;
        case Status::kUnknown:
            return SKIHOOK_E_IO;
        case Status::kUnsupported:
            return SKIHOOK_E_UNSUPPORTED;
    }
    return SKIHOOK_E_IO;
}

}  // namespace skihook

#endif  // SKIHOOK_INTERNAL_STATUS_H
