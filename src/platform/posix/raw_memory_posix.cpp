// POSIX primitive implementation (Linux / Android): every access to own memory goes
// through the kernel interface and never raises a signal.
//
// Reading / writing own memory prefers process_vm_readv / writev (1 iovec); when the kernel
// was built without CONFIG_CROSS_MEMORY_ATTACH, or seccomp disguises it as "nonexistent",
// it returns ENOSYS, and we then **degrade permanently** to the pipe fallback instead of
// hitting the wall on every call.
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <string>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#include "platform/platform.h"
#include "platform/posix/raw_memory_posix_internal.h"

// Early kernel headers lack this flag (added in 4.17). The value is part of the kernel
// ABI, so it can be supplied locally.
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

namespace skihook::platform {
namespace {

constexpr int kInvalidFd = -1;

// Scratch block used for draining / filling: small enough to read in one go, large enough
// to avoid too many rounds against a 64KB capacity.
constexpr std::size_t kDrainChunk = 4096;

std::size_t PageSize() {
    static const std::size_t value = []() {
        const long result = ::sysconf(_SC_PAGESIZE);
        return result > 0 ? static_cast<std::size_t>(result) : static_cast<std::size_t>(4096);
    }();
    return value;
}

// On POSIX the allocation granularity is exactly the page size.
std::size_t Grain() {
    return PageSize();
}

int ToNativeProt(Prot prot) {
    int native = PROT_NONE;
    if (HasProt(prot, Prot::kRead)) {
        native |= PROT_READ;
    }
    if (HasProt(prot, Prot::kWrite)) {
        native |= PROT_WRITE;
    }
    if (HasProt(prot, Prot::kExecute)) {
        native |= PROT_EXEC;
    }
    return native;
}

// Only EFAULT means "this address is inaccessible"; ENOSYS / EPERM / EINVAL etc. are never
// guessed.
Status MapVmError(int error) {
    return error == EFAULT ? Status::kDenied : Status::kUnknown;
}

// EINTR is retried internally and never propagated upward.
ssize_t ReadRetry(int fd, void* buffer, std::size_t size) {
    for (;;) {
        const ssize_t result = ::read(fd, buffer, size);
        if (result >= 0 || errno != EINTR) {
            return result;
        }
    }
}

ssize_t WriteRetry(int fd, const void* buffer, std::size_t size) {
    for (;;) {
        const ssize_t result = ::write(fd, buffer, size);
        if (result >= 0 || errno != EINTR) {
            return result;
        }
    }
}

// The pipe fallback. It is used only inside the api layer's exclusive section, so no extra
// synchronization is needed.
class PipeChannel {
public:
    // Created lazily, only once per process; after a failure it is not retried repeatedly
    // (pipe2 does not suddenly become available later in the same process).
    bool Ensure() {
        if (fds_[0] != kInvalidFd) {
            return true;
        }
        if (unavailable_) {
            return false;
        }
        int pair[2] = {kInvalidFd, kInvalidFd};
        // O_CLOEXEC prevents leaking into child processes; O_NONBLOCK turns "insufficient
        // capacity" from a permanent block into EAGAIN.
        if (::pipe2(pair, O_CLOEXEC | O_NONBLOCK) != 0) {
            return false;
        }
        fds_[0] = pair[0];
        fds_[1] = pair[1];
        return true;
    }

    void Close() {
        if (fds_[0] != kInvalidFd) {
            ::close(fds_[0]);
            fds_[0] = kInvalidFd;
        }
        if (fds_[1] != kInvalidFd) {
            ::close(fds_[1]);
            fds_[1] = kInvalidFd;
        }
    }

    // Safe read: a failed write(src) means src is unreadable; read(buf) merely moves the
    // data back.
    Status Read(std::uintptr_t source, void* buffer, std::size_t size) {
        if (!Ensure()) {
            return Status::kUnknown;
        }
        ssize_t written = WriteRetry(fds_[1], reinterpret_cast<const void*>(source), size);
        if (written < 0 && errno == EAGAIN) {
            DrainAll();  // residue left by the previous failure: drain, then retry once
            written = WriteRetry(fds_[1], reinterpret_cast<const void*>(source), size);
        }
        if (written < 0) {
            return MapVmError(errno);
        }
        if (static_cast<std::size_t>(written) != size) {
            DrainBytes(static_cast<std::size_t>(written));  // short writes are not stitched
            return Status::kUnknown;
        }
        const ssize_t read_back = ReadRetry(fds_[0], buffer, size);
        if (read_back < 0) {
            const int saved = errno;
            DrainAll();  // data remains in the pipe after a failed read into dst; drain it
            return MapVmError(saved);
        }
        if (static_cast<std::size_t>(read_back) != size) {
            DrainAll();
            return Status::kUnknown;
        }
        return Status::kOk;
    }

    // Safe write: write(buf) always succeeds (buf is our own buffer); a failed read(dst)
    // means dst is unwritable.
    Status Write(std::uintptr_t destination, const void* buffer, std::size_t size) {
        if (!Ensure()) {
            return Status::kUnknown;
        }
        ssize_t written = WriteRetry(fds_[1], buffer, size);
        if (written < 0 && errno == EAGAIN) {
            DrainAll();
            written = WriteRetry(fds_[1], buffer, size);
        }
        if (written < 0) {
            return MapVmError(errno);
        }
        if (static_cast<std::size_t>(written) != size) {
            DrainBytes(static_cast<std::size_t>(written));
            return Status::kUnknown;
        }
        const ssize_t read_back = ReadRetry(fds_[0], reinterpret_cast<void*>(destination), size);
        if (read_back < 0) {
            const int saved = errno;
            DrainAll();  // on read failure those n bytes stay in buffer and pollute the next op
            return MapVmError(saved);
        }
        if (static_cast<std::size_t>(read_back) != size) {
            DrainAll();
            return Status::kUnknown;
        }
        return Status::kOk;
    }

    void DrainAll() {
        if (fds_[0] == kInvalidFd) {
            return;
        }
        std::uint8_t scratch[kDrainChunk];
        for (;;) {
            const ssize_t result = ReadRetry(fds_[0], scratch, sizeof(scratch));
            if (result > 0) {
                continue;
            }
            // 0 or EAGAIN both mean "already empty"; other errors are not retried (retrying
            // would not read anything either).
            return;
        }
    }

    void DrainBytes(std::size_t size) {
        if (fds_[0] == kInvalidFd || size == 0) {
            return;
        }
        std::uint8_t scratch[kDrainChunk];
        while (size > 0) {
            const std::size_t chunk = size < sizeof(scratch) ? size : sizeof(scratch);
            const ssize_t result = ReadRetry(fds_[0], scratch, chunk);
            if (result <= 0) {
                return;
            }
            size -= static_cast<std::size_t>(result);
        }
    }

    int read_fd() const { return fds_[0]; }
    int write_fd() const { return fds_[1]; }
    void set_unavailable(bool unavailable) { unavailable_ = unavailable; }

private:
    int fds_[2] = {kInvalidFd, kInvalidFd};
    bool unavailable_ = false;
};

// The read / write channel. After the first ENOSYS it switches to the pipe permanently and
// stops hitting the wall on every call.
enum class Route : std::uint8_t { kProcessVm, kPipe };

// Android's bionic provides no libc wrappers for process_vm_readv / writev (it exports only
// the raw syscall numbers), so we start from the "already rejected by the kernel (ENOSYS)"
// state and go straight to the pipe fallback channel.
#if defined(__ANDROID__)
constexpr Route kInitialRoute = Route::kPipe;
#else
constexpr Route kInitialRoute = Route::kProcessVm;
#endif

Route g_route = kInitialRoute;
PipeChannel g_pipe;

#if !defined(__ANDROID__)
pid_t SelfPid() {
    static const pid_t value = ::getpid();
    return value;
}
#endif

Status Transfer(bool reading, std::uintptr_t addr, void* buffer, std::size_t size) {
    if (size == 0) {
        return Status::kOk;
    }
#if !defined(__ANDROID__)
    if (g_route == Route::kProcessVm) {
        iovec local{buffer, size};
        iovec remote{reinterpret_cast<void*>(addr), size};
        const ssize_t moved = reading ? ::process_vm_readv(SelfPid(), &local, 1, &remote, 1, 0)
                                      : ::process_vm_writev(SelfPid(), &local, 1, &remote, 1, 0);
        if (moved == static_cast<ssize_t>(size)) {
            return Status::kOk;
        }
        if (moved >= 0) {
            return Status::kUnknown;  // no stitching on a short transfer; backup must be complete
        }
        if (errno != ENOSYS) {
            return MapVmError(errno);
        }
        g_route = Route::kPipe;  // permanent degradation; the pipe branch below serves this call
    }
#endif
    return reading ? g_pipe.Read(addr, buffer, size) : g_pipe.Write(addr, buffer, size);
}

Status VmRead(std::uintptr_t addr, void* buf, std::size_t size) {
    return Transfer(true, addr, buf, size);
}

Status VmWrite(std::uintptr_t addr, const void* buf, std::size_t size) {
    return Transfer(false, addr, const_cast<void*>(buf), size);
}

// Precondition: addr/size are page-aligned, guaranteed by the caller.
// ENOMEM means the range is unmapped (kInvalid), EACCES means the VMA does not allow that
// combination (kDenied); the two form the basis for telling "unmapped vs insufficient
// permissions" apart.
Status Protect(void* addr, std::size_t size, Prot prot) {
    if (::mprotect(addr, size, ToNativeProt(prot)) == 0) {
        return Status::kOk;
    }
    switch (errno) {
        case ENOMEM:
            return Status::kInvalid;
        case EACCES:
            return Status::kDenied;
        default:
            return Status::kUnknown;
    }
}

std::size_t AlignUp(std::size_t value, std::size_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

Status ReserveAt(std::uintptr_t addr, std::size_t size, Prot initial, void** out) {
    if (out == nullptr) {
        return Status::kUnknown;
    }
    *out = nullptr;
    if (size == 0) {
        return Status::kNoSpace;
    }
    const std::size_t length = AlignUp(size, PageSize());
    const int prot = ToNativeProt(initial);

    // addr == 0: no fixed address, the kernel picks one (equivalent to mmap(NULL)).
    if (addr == 0) {
        void* block = ::mmap(nullptr, length, prot, MAP_PRIVATE | MAP_ANONYMOUS, kInvalidFd, 0);
        if (block == MAP_FAILED) {
            return Status::kNoSpace;
        }
        *out = block;
        return Status::kOk;
    }

    // Exact reservation: MAP_FIXED_NOREPLACE returns EEXIST when the address is taken, and
    // never tears down an existing mapping.
    void* block = ::mmap(reinterpret_cast<void*>(addr), length, prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                         kInvalidFd, 0);
    if (block == MAP_FAILED) {
        return Status::kNoSpace;
    }
    // Old kernels do not recognize the flag and treat it as a hint: a result elsewhere
    // means the requested address was not obtained, so it must be rejected.
    if (reinterpret_cast<std::uintptr_t>(block) != addr) {
        ::munmap(block, length);
        return Status::kNoSpace;
    }
    *out = block;
    return Status::kOk;
}

Status Release(void* addr, std::size_t size) {
    if (addr == nullptr || size == 0) {
        return Status::kUnknown;
    }
    return ::munmap(addr, size) == 0 ? Status::kOk : Status::kUnknown;
}

void FlushICache(void* addr, std::size_t size) {
    // On A64, after writing instructions the current core must refetch them; on x86 / x64
    // this is a no-op.
    auto* begin = static_cast<char*>(addr);
    __builtin___clear_cache(begin, begin + size);
}

// The raw text of /proc/self/maps: the platform layer only reads the file to the end;
// parsing happens in core. Called only once, when the pool is first built (and only with
// FEAT_PROC_MAPS on), never on the hot path. The upper bound is purely defensive: a normal
// process's mapping table is on the order of tens of KB, and exceeding it indicates an
// abnormal environment, which is treated as "cannot obtain".
Status ReadSelfMaps(std::string* text) {
    if (text == nullptr) {
        return Status::kInvalid;
    }
    text->clear();
    const int fd = ::open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return Status::kUnsupported;  // no procfs: this process can never obtain maps
    }
    constexpr std::size_t kMaxText = 8u * 1024u * 1024u;
    char buffer[4096];
    Status status = Status::kOk;
    for (;;) {
        const ssize_t got = ReadRetry(fd, buffer, sizeof(buffer));
        if (got == 0) {
            break;
        }
        if (got < 0) {
            status = MapVmError(errno);
            break;
        }
        text->append(buffer, static_cast<std::size_t>(got));
        if (text->size() > kMaxText) {
            status = Status::kUnknown;  // abnormal growth: do not guess, treat it as unavailable
            break;
        }
    }
    ::close(fd);
    if (status != Status::kOk) {
        text->clear();
    }
    return status;
}

const MemoryBackend kPosixBackend = {
    &PageSize, &Grain, &VmRead, &VmWrite, &Protect, &ReserveAt, &Release, &FlushICache, &ReadSelfMaps,
};

}  // namespace

const MemoryBackend& DefaultBackend() {
    return kPosixBackend;
}

namespace posix_internal {

void SetFallbackMode(bool pipe_only) {
    g_route = pipe_only ? Route::kPipe : Route::kProcessVm;
}

bool FallbackActive() {
    return g_route == Route::kPipe;
}

void SetPipeUnavailable(bool unavailable) {
    if (unavailable) {
        g_pipe.Close();  // close existing fds so the next op takes the "cannot create" branch
    }
    g_pipe.set_unavailable(unavailable);
}

int PipeWriteFd() {
    if (!g_pipe.Ensure()) {
        return kInvalidFd;
    }
    return g_pipe.write_fd();
}

int PipeReadFd() {
    if (!g_pipe.Ensure()) {
        return kInvalidFd;
    }
    return g_pipe.read_fd();
}

void ResetForTest() {
    g_route = Route::kProcessVm;
    g_pipe.set_unavailable(false);
    g_pipe.Close();
}

}  // namespace posix_internal

}  // namespace skihook::platform
