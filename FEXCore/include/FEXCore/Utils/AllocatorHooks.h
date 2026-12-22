// SPDX-License-Identifier: MIT
#pragma once
#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/EnumOperators.h>
#include <FEXCore/Utils/LogManager.h>

#ifndef _WIN32
#include <stdlib.h>
#include <malloc.h>
#include <sys/mman.h>
#else
#define NTDDI_VERSION 0x0A000005
#include <memoryapi.h>
#endif

#include <new>
#include <cstddef>
#include <cstdint>
#include <sys/types.h>

namespace FEXCore::Allocator {
// Some hosts map the memory that holds generated code twice, executable at the address that
// VirtualAlloc(..., true) returns and writable at another, and never let one mapping have both
// permissions: Paneport on iOS, whose executable memory is a pool that a debugger prepared. The
// frontend for such a host installs this hook, which returns the address at which a range of an
// executable allocation is writable, or nullptr for memory that is written where it lies.
//
// Generated code is then written through its write address and runs from its execute address.
// Every address that FEX records, compares, branches to or hands to the instruction cache is the
// execute address; only the store itself goes through JITWritePtr, or through an emitter, which
// takes the difference when it is given its buffer.
using JITWriteAddressPtr = void* (*)(const void* Exec, size_t Size);
FEX_DEFAULT_VISIBILITY extern JITWriteAddressPtr JITGetWriteAddress;

// Whether the hook above is installed. The frontend sets it before the first executable allocation.
FEX_DEFAULT_VISIBILITY extern bool JITDualMapped;

// How many bytes of generated code the host can hold at once, or 0 when it sets no limit.
FEX_DEFAULT_VISIBILITY extern size_t JITCodeLimit;

// Some hosts never let a thread write to memory that holds generated code while it may execute
// that memory, macOS on Apple silicon among them. The frontend for such a host installs this hook,
// which makes that memory writable for the calling thread (false) or executable again (true).
using JITWriteProtectPtr = void (*)(bool Protect);
FEX_DEFAULT_VISIBILITY extern JITWriteProtectPtr JITWriteProtect;

// Whether the host has special memory for generated code, which it gives only to an allocation that
// asks for it: one of the hooks above is installed.
inline bool JITMemoryIsSpecial() {
  return JITDualMapped || JITWriteProtect != nullptr;
}

// The table of executable allocations with their write addresses. VirtualAlloc and VirtualFree
// keep it; JITFindWriteDelta takes no lock, so an exception handler may call it.
FEX_DEFAULT_VISIBILITY void JITRegisterAllocation(void* Exec, size_t Size);
FEX_DEFAULT_VISIBILITY void JITUnregisterAllocation(void* Exec);
FEX_DEFAULT_VISIBILITY ptrdiff_t JITFindWriteDelta(const void* Exec);

// The distance from an execute address to its write address: 0 for memory that is written where
// it lies, which is all memory on a host without the hook.
inline ptrdiff_t JITWriteDelta(const void* Exec) {
  return JITDualMapped ? JITFindWriteDelta(Exec) : 0;
}

// The address through which the memory at an execute address is written.
template<typename T>
inline T* JITWritePtr(T* Exec) {
  return reinterpret_cast<T*>(reinterpret_cast<uintptr_t>(Exec) + static_cast<uintptr_t>(JITWriteDelta(Exec)));
}

enum class ProtectOptions : uint32_t {
  None = 0,
  Read = (1U << 0),
  Write = (1U << 1),
  Exec = (1U << 2),
};
FEX_DEF_NUM_OPS(ProtectOptions)

enum class THPControl {
  Enable,
  Disable,
};

#ifndef _WIN32
FEX_DEFAULT_VISIBILITY void SetupHooks(size_t PageSize);
#else
using VirtualNamePtr = void (*)(const char*, const void*, size_t);
using VirtualTHPPtr = void (*)(const void*, size_t, THPControl);
struct HookPtrs {
  VirtualNamePtr VirtualName;
  VirtualTHPPtr VirtualTHPControl;
};
FEX_DEFAULT_VISIBILITY void SetupHooks(size_t PageSize, HookPtrs Ptrs);
#endif
FEX_DEFAULT_VISIBILITY void ClearHooks();

#ifdef _WIN32
inline void* VirtualAlloc(void* Base, size_t Size, bool Execute = false, bool Commit = true) {
  // Allocate top-down to avoid polluting the lower VA space, as even on 64-bit some programs (i.e. LuaJIT) require allocations below 4GB.
  DWORD Flags = (Commit ? MEM_COMMIT : 0) | MEM_RESERVE | MEM_TOP_DOWN;
#ifndef ARCHITECTURE_arm64ec
  // The attribute below also tells Paneport's Wine that the memory is for generated code, in a WoW64
  // process too. Windows refuses it in a process that isn't ARM64EC, so only a host with special memory
  // for generated code gets it here.
  if (!Execute || !JITMemoryIsSpecial()) {
    return ::VirtualAlloc(Base, Size, Flags, Execute ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE);
  }
#endif
  MEM_EXTENDED_PARAMETER Parameter {};
  if (Execute) {
    Parameter.Type = MemExtendedParameterAttributeFlags;
    Parameter.ULong64 = MEM_EXTENDED_PARAMETER_EC_CODE;
  };
  void* Ptr = ::VirtualAlloc2(nullptr, Base, Size, Flags, Execute ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE,
                              Execute ? &Parameter : nullptr, Execute ? 1 : 0);
  if (Execute && Ptr && JITDualMapped) {
    JITRegisterAllocation(Ptr, Size);
  }
  return Ptr;
}

inline void* VirtualAlloc(size_t Size, bool Execute = false, bool Commit = true) {
  return VirtualAlloc(nullptr, Size, Execute, Commit);
}

inline void VirtualFree(void* Ptr, size_t Size) {
  if (JITDualMapped) {
    JITUnregisterAllocation(Ptr);
  }
  ::VirtualFree(Ptr, 0, MEM_RELEASE);
}

inline void VirtualDontNeed(void* Ptr, size_t Size, bool Recommit = true) {
  // Zero the page-aligned region, preserving permissions.
  MEMORY_BASIC_INFORMATION Info;
  ::VirtualQuery(Ptr, &Info, sizeof(Info));
  ::VirtualFree(Ptr, Size, MEM_DECOMMIT);
  if (Recommit) {
    ::VirtualAlloc(Ptr, Size, MEM_COMMIT, Info.Protect);
  }
}

inline bool VirtualProtect(void* Ptr, size_t Size, ProtectOptions options) {
  DWORD prot {PAGE_NOACCESS};

  if (options == ProtectOptions::None) {
    prot = PAGE_NOACCESS;
  } else if (options == ProtectOptions::Read) {
    prot = PAGE_READONLY;
  } else if (options == (ProtectOptions::Read | ProtectOptions::Write)) {
    prot = PAGE_READWRITE;
  } else if (options == (ProtectOptions::Read | ProtectOptions::Exec)) {
    prot = PAGE_EXECUTE_READ;
  } else if (options == (ProtectOptions::Read | ProtectOptions::Write | ProtectOptions::Exec)) {
    prot = PAGE_EXECUTE_READWRITE;
  } else {
    LOGMAN_MSG_A_FMT("Unknown VirtualProtect options combination");
  }

  DWORD OldProt {};
  return ::VirtualProtect(Ptr, Size, prot, &OldProt) != 0;
}

FEX_DEFAULT_VISIBILITY extern VirtualNamePtr VirtualName;
FEX_DEFAULT_VISIBILITY extern VirtualTHPPtr VirtualTHPControl;
#else
using MMAP_Hook = void* (*)(void*, size_t, int, int, int, off_t);
using MUNMAP_Hook = int (*)(void*, size_t);

FEX_DEFAULT_VISIBILITY extern MMAP_Hook mmap;
FEX_DEFAULT_VISIBILITY extern MUNMAP_Hook munmap;
FEX_DEFAULT_VISIBILITY extern void VirtualName(const char* Name, void* Ptr, size_t Size);

// All commit parameters are ignored here, they are unnecessary as Linux supports overcommit

inline void* VirtualAlloc(size_t Size, bool Execute = false, bool Commit = true) {
  return FEXCore::Allocator::mmap(nullptr, Size, PROT_READ | PROT_WRITE | (Execute ? PROT_EXEC : 0), MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

inline void* VirtualAlloc(void* Base, size_t Size, bool Execute = false, bool Commit = true) {
  return FEXCore::Allocator::mmap(Base, Size, PROT_READ | PROT_WRITE | (Execute ? PROT_EXEC : 0), MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

inline void VirtualFree(void* Ptr, size_t Size) {
  FEXCore::Allocator::munmap(Ptr, Size);
}
inline void VirtualDontNeed(void* Ptr, size_t Size, bool Recommit = true) {
  ::madvise(reinterpret_cast<void*>(Ptr), Size, MADV_DONTNEED);
}
inline bool VirtualProtect(void* Ptr, size_t Size, ProtectOptions options) {
  int prot {PROT_NONE};
  if ((options & ProtectOptions::Read) == ProtectOptions::Read) {
    prot |= PROT_READ;
  }
  if ((options & ProtectOptions::Write) == ProtectOptions::Write) {
    prot |= PROT_WRITE;
  }
  if ((options & ProtectOptions::Exec) == ProtectOptions::Exec) {
    prot |= PROT_EXEC;
  }

  return ::mprotect(Ptr, Size, prot) == 0;
}

inline void VirtualTHPControl(const void* Ptr, size_t Size, THPControl Control) {
  ::madvise(const_cast<void*>(Ptr), Size, Control == THPControl::Enable ? MADV_HUGEPAGE : MADV_NOHUGEPAGE);
}

#endif

/**
 * @brief Makes generated code writable for the current thread for the lifetime of the scope.
 *
 * Every write to memory from VirtualAlloc(..., true) goes inside one. Scopes don't nest, and the
 * thread must not run generated code while one is open.
 *
 * On a host that maps generated code twice (see JITGetWriteAddress), the scope switches nothing,
 * and its WriteAddress gives the address to store through. Code that stores into generated code
 * takes that address from its scope, so that no store is written without one.
 *
 * A scope can also count itself in a depth that belongs to the calling thread, such as its
 * InternalThreadState's JITWriteScopeDepth. A host that keeps generated code writable for every
 * thread lets a write outside a scope through, so code that writes to generated code from an
 * exception handler checks that depth instead.
 */
class JITWriteScope final {
public:
  JITWriteScope() {
    if (JITWriteProtect) {
      JITWriteProtect(false);
    }
  }
  explicit JITWriteScope(uint32_t& Depth)
    : JITWriteScope() {
    CountedDepth = &Depth;
    ++Depth;
  }
  ~JITWriteScope() {
    if (CountedDepth) {
      --*CountedDepth;
    }
    if (JITWriteProtect) {
      JITWriteProtect(true);
    }
  }
  JITWriteScope(const JITWriteScope&) = delete;
  JITWriteScope& operator=(const JITWriteScope&) = delete;

  // The address through which the generated code at an execute address is written while the
  // scope is open: the address itself, unless the host maps generated code twice.
  template<typename T>
  T* WriteAddress(T* Exec) const {
    return JITWritePtr(Exec);
  }

private:
  uint32_t* CountedDepth {};
};

// Memory allocation routines to be defined externally.
// This allows to use jemalloc for emulation while using the normal allocator
// for host tools without building FEXCore twice.
void* malloc(size_t size);
void* calloc(size_t n, size_t size);
void* memalign(size_t align, size_t s);
void* valloc(size_t size);
int posix_memalign(void** r, size_t a, size_t s);
void* realloc(void* ptr, size_t size);
void free(void* ptr);
size_t malloc_usable_size(void* ptr);
void* aligned_alloc(size_t a, size_t s);
void aligned_free(void* ptr);

FEX_DEFAULT_VISIBILITY extern void InitializeThread();

#ifndef _WIN32
void SetupAllocatorHooks(void* (*)(void* addr, size_t length, int prot, int flags, int fd, off_t offset), int (*)(void* addr, size_t length));
#else
void SetupAllocatorHooks(void (*)(const char* name, const void* address, size_t size));
#endif

struct FEXAllocOperators {
  FEXAllocOperators() = default;

  void* operator new(size_t size) {
    return FEXCore::Allocator::malloc(size);
  }

  void* operator new(size_t size, std::align_val_t align) {
    return FEXCore::Allocator::aligned_alloc(static_cast<size_t>(align), size);
  }

  void operator delete(void* ptr) {
    return FEXCore::Allocator::free(ptr);
  }

  void operator delete(void* ptr, std::align_val_t align) {
    return FEXCore::Allocator::aligned_free(ptr);
  }
};
} // namespace FEXCore::Allocator
