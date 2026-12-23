// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/IntervalList.h>
#include <FEXCore/HLE/SyscallHandler.h>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <string_view>
#include <windef.h>
#include <winternl.h>

namespace FEXCore::Core {
struct InternalThreadState;
}

namespace FEXCore::Context {
class Context;
}

// 1 while a thread invalidates code whose watch was lost, 0 otherwise. The ARM64EC assembly reads it as well.
extern "C" LONG HandlingLostCodeWatches;

namespace FEX::Windows {
/**
 * @brief Handles SMC and regular code invalidation
 *
 * All addresses here are host addresses: those that the tracker takes, keeps and returns. They differ from guest
 * addresses only if the context has a guest memory base. The tracker converts them where it calls the context.
 */
class InvalidationTracker {
public:
  InvalidationTracker(FEXCore::Context::Context& CTX, const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads);
  void HandleMemoryProtectionNotification(uint64_t Address, uint64_t Size, ULONG Prot);
  void HandleProcessExecuteFlagsChange(ULONG Flags);
  void HandleImageMap(std::string_view Name, uint64_t Address);
  struct InvalidateContainingSectionResult {
    uint64_t SectionStart;
    uint64_t SectionSize;
  };
  InvalidateContainingSectionResult InvalidateContainingSection(uint64_t Address, bool Free);
  void InvalidateAlignedInterval(uint64_t Address, uint64_t Size, bool Free);
  void ReprotectRWXIntervals(uint64_t Address, uint64_t Size);
  // Handles the fault of a write to a trapped page, and returns false for every other access violation.
  bool HandleRWXAccessViolation(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC, const EXCEPTION_RECORD& Exception);

  // Returns the aligned interval that a trapped write to `Address` makes writable, all of whose code was invalidated.
  std::pair<uint64_t, uint64_t> GetTrapInterval(uint64_t Address) const {
    return {Address & ~(TrapSize - 1), TrapSize};
  }

  // Invalidates the code of the pages that Wine stopped watching without asking, because a system call wrote to them. A thread
  // that made a system call must do this before it runs translated code again. If another thread is at it, this waits until
  // that one is done, as its page may be the one that this thread's system call wrote to.
  // NOTE: `ThreadsMutex` protects `Threads` and is only locked if there are any.
  template<typename Mutex>
  void HandleLostCodeWatches(Mutex& ThreadsMutex) {
    // The order matters: Wine's count drops after HandlingLostCodeWatches was set.
    if (!LostCodeWatchCount ||
        (!__atomic_load_n(LostCodeWatchCount, __ATOMIC_ACQUIRE) && !__atomic_load_n(&HandlingLostCodeWatches, __ATOMIC_ACQUIRE))) {
      return;
    }

    std::scoped_lock Lock(ThreadsMutex);
    __atomic_store_n(&HandlingLostCodeWatches, 1, __ATOMIC_SEQ_CST);
    void* Address;
    SIZE_T Size;
    while (WineGetLostCodeWatch(&Address, &Size) == 0) {
      HandleLostCodeWatch(reinterpret_cast<uint64_t>(Address), Size);
    }
    __atomic_store_n(&HandlingLostCodeWatches, 0, __ATOMIC_RELEASE);
  }

  // Whether HandleLostCodeWatches has something to do, or is at it.
  bool HasLostCodeWatches() const {
    // As above, the order matters.
    return LostCodeWatchCount &&
           (__atomic_load_n(LostCodeWatchCount, __ATOMIC_ACQUIRE) || __atomic_load_n(&HandlingLostCodeWatches, __ATOMIC_ACQUIRE));
  }

  // Points to a value that isn't 0 while there is something for HandleLostCodeWatches to do, or null if there never is.
  const LONG* GetLostCodeWatchCount() const {
    return LostCodeWatchCount;
  }

  // Returns true if writes to the interval aren't trapped any longer, and the code there must be checked each time it runs.
  // NOTE: CodeInvalidationMutex must be locked shared from this call until the code was added to the lookup cache.
  bool NeedsCodeValidation(uint64_t Address, uint64_t Size);

  // Returns the address that Windows reports for a failed instruction fetch at `RIP`: its first byte that isn't executable.
  uint64_t GetExecuteFaultAddress(uint64_t RIP);

  // Unprotects any RWX intervals in the input interval and invalidates code
  // NOTE: CodeInvalidationMutex must be locked when calling this, and if true is returned, kept locked until the write ends.
  bool BeginUntrackedWriteLocked(uint64_t Address, uint64_t Size);

  FEXCore::HLE::ExecutableRangeInfo QueryExecutableRange(uint64_t Address);

private:
  void DetectMonoBackpatcherBlock(FEXCore::Core::InternalThreadState* Thread, uint64_t HostPC);
  void DisableSMCDetection();
  void InvalidateIntervalInternal(uint64_t Address, uint64_t Size);
  // NOTE: This assumed CodeInvalidationMutex is locked by the caller
  void InvalidateIntervalInternalLocked(uint64_t Address, uint64_t Size);

  // NOTE: If ForWriteLocked is true then this assumes CodeInvalidationMutex is locked by the caller,
  // and any code in the range will be invalidated before protection as RWX, otherwise protects as RX if false.
  bool ProtectRWXIntervalsInternal(uint64_t Address, uint64_t Size, bool ForWriteLocked);

  // Makes writes to the interval fault through Wine's watch, except on the pages that need code validation.
  // NOTE: Must be called with IntervalsLock held.
  void WatchInterval(uint64_t Address, uint64_t Size);
  void HandleLostCodeWatch(uint64_t Address, uint64_t Size);
  void CountTrappedWrite(uint64_t Address);

  // Returns the correct protection for trapping (removing write) or untrapping (restoring write) an RWX interval.
  // For DEP-promoted regions (originally non-exec), uses PAGE_READONLY/PAGE_READWRITE instead of PAGE_EXECUTE_READ/PAGE_EXECUTE_READWRITE.
  // NOTE: Must be called with IntervalsLock held.
  ULONG GetTrapProt(uint64_t Address) const;
  ULONG GetUntrapProt(uint64_t Address) const;

  FEXCore::IntervalList<uint64_t> XIntervals;
  FEXCore::IntervalList<uint64_t> RWXIntervals;
  std::shared_mutex IntervalsLock;
  FEXCore::Context::Context& CTX;
  const std::unordered_map<DWORD, FEXCore::Core::InternalThreadState*>& Threads;
  bool SMCDetectionDisabled {false};                    // Protected by IntervalsLock
  bool DEPDisabled {false};                             // Protected by IntervalsLock
  FEXCore::IntervalList<uint64_t> DEPPromotedIntervals; // Protected by IntervalsLock

  // Paneport's Wine can watch code for writes. Where the host's pages are larger than the guest's, as on Apple silicon, a
  // host page stays writable while any of the guest's pages in it is, so taking the write permission from the guest's page
  // with the code doesn't trap every write to it. The watch does, whatever the guest's other pages there are, and leaves
  // the protections that the guest sees as they are. Null with any other Wine.
  NTSTATUS (*WineWatchCode)(void** Address, SIZE_T* Size) {};
  NTSTATUS (*WineUnwatchCode)(void* Address, SIZE_T Size) {};
  NTSTATUS (*WineGetLostCodeWatch)(void** Address, SIZE_T* Size) {};
  const LONG* LostCodeWatchCount {};
  uint64_t TrapSize; // The unit in which writes are trapped: a page of the guest, or one of the host with Wine's watch

  // Each trapped write drops all the code of its host page, so a guest that keeps data beside code that runs all the time
  // would only translate. A host page with this many trapped writes isn't watched any longer: its code checks itself.
  static constexpr uint32_t MaxTrappedWrites = 1024;
  std::unordered_map<uint64_t, uint32_t> TrappedWrites; // By host page, protected by IntervalsLock

  bool MonoBackpatcherDetectionPending {false};
  uint64_t MonoBase {0};
  uint64_t MonoEnd {0};
};
} // namespace FEX::Windows
