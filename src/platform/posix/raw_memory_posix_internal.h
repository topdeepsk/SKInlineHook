// Failure-injection hooks for the POSIX backend: they expose the internal fallback state in
// an observable place, for diagnosing the process_vm_* / pipe fallback paths. The normal
// paths inside the repository never call them. They live in a separate file so that these
// implementation details do not leak into platform.h.
#ifndef SKIHOOK_PLATFORM_POSIX_RAW_MEMORY_POSIX_INTERNAL_H
#define SKIHOOK_PLATFORM_POSIX_RAW_MEMORY_POSIX_INTERNAL_H

namespace skihook::platform {
namespace posix_internal {

// Simulate process_vm_* returning ENOSYS: from then on vm_read / vm_write always use the
// pipe fallback.
void SetFallbackMode(bool pipe_only);

// Whether the pipe fallback is currently active (including "permanently degraded after a
// real ENOSYS was detected").
bool FallbackActive();

// Simulate the pipe failing to be created (fd exhaustion / seccomp denying pipe2): when the
// fallback is unavailable it must report kUnknown.
void SetPipeUnavailable(bool unavailable);

// Both ends of the fallback pipe, used to observe the "residue" and "full" states; returns
// -1 when the pipe has not been created.
int PipeWriteFd();
int PipeReadFd();

// Restore the initial state (close the pipe, go back to process_vm_*).
void ResetForTest();

}  // namespace posix_internal
}  // namespace skihook::platform

#endif  // SKIHOOK_PLATFORM_POSIX_RAW_MEMORY_POSIX_INTERNAL_H
