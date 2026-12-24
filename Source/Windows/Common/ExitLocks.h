// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/Utils/WritePriorityMutex.h>

#include <windef.h>
#include <winbase.h>
#include <winternl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <thread>

namespace FEX::Windows {
/**
 * @brief A recursive mutex that the thread that ends the process can get within a given time, before all others.
 */
class ExitPriorityMutex final {
public:
  void lock() {
    // The thread that ends the process can only try, and a mutex with a queue never looks free to it. So stay out of the queue.
    while (Exiting && Owner != GetCurrentThreadId()) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    Mutex.lock();
    SetOwned();
  }

  void unlock() {
    if (--Depth == 0) {
      Owner = 0;
    }
    Mutex.unlock();
  }

  // Returns true if the mutex was acquired. It keeps the other threads out until UnlockAfterExit then.
  bool LockForExit(uint32_t Milliseconds) {
    Exiting = true;
    while (!Mutex.try_lock()) {
      if (Milliseconds-- == 0) {
        Exiting = false;
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    SetOwned();
    return true;
  }

  void UnlockAfterExit() {
    Exiting = false;
    unlock();
  }

private:
  void SetOwned() {
    Owner = GetCurrentThreadId();
    ++Depth;
  }

  std::recursive_mutex Mutex;
  std::atomic<bool> Exiting {};
  // The thread that has the mutex, and how often. Only that thread changes them.
  std::atomic<DWORD> Owner {};
  uint32_t Depth {};
};

/**
 * @brief Holds FEX's outer locks while a process that exits ends its other threads.
 *
 * Those threads end wherever they are. One that ends with a lock never gives it back, and the last thread still runs the
 * detach code of the DLLs, which frees memory and compiles blocks, so it would wait for good. If the last thread has these
 * locks when the others end, none of them has one, and none is in the middle of a change to what they protect. The locks of
 * the lookup caches and of the tracked intervals are taken under one of the first two.
 */
template<typename ThreadMutexType>
class ExitLocks final {
  using PriorityMutex = FEXCore::Utils::WritePriorityMutex::Mutex;

public:
  // The caller can hold the loader lock, which the owner of one of the locks may wait for. So this gives up after a while.
  void Lock(ThreadMutexType& ThreadMutex, PriorityMutex& CodeMutex, PriorityMutex& OvercommitMutex) {
    HasThreadMutex = ThreadMutex.LockForExit(MaxWaitMs);
    HasCodeMutex = CodeMutex.try_lock_for(MaxWaitMs);
    // Last, as a thread that compiles can need it.
    HasOvercommitMutex = OvercommitMutex.try_lock_for(MaxWaitMs);
  }

  // The other threads are gone. Those that waited for a priority mutex are still counted in it, so it can't just be unlocked.
  void Unlock(ThreadMutexType& ThreadMutex, PriorityMutex& CodeMutex, PriorityMutex& OvercommitMutex) {
    EndSuspension();
    if (HasOvercommitMutex) {
      HasOvercommitMutex = false;
      OvercommitMutex.StealAndDropActiveLocks();
    }
    if (HasCodeMutex) {
      HasCodeMutex = false;
      CodeMutex.StealAndDropActiveLocks();
    }
    if (HasThreadMutex) {
      HasThreadMutex = false;
      ThreadMutex.UnlockAfterExit();
    }
  }

private:
  // Another thread may have suspended this one since it began to end the process. That was held back until now, and the thread
  // that would have resumed this one is gone, so this one would stop for good as soon as it can.
  static void EndSuspension() {
    ULONG Count {};
    while (NtResumeThread(GetCurrentThread(), &Count) == 0 && Count > 1) {}
  }

  // For each of the locks.
  static constexpr uint32_t MaxWaitMs {500};

  bool HasThreadMutex {};
  bool HasCodeMutex {};
  bool HasOvercommitMutex {};
};
} // namespace FEX::Windows
