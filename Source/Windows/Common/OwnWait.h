// SPDX-License-Identifier: MIT
#pragma once

#include <windef.h>
#include <winternl.h>

namespace FEX::Windows {
#ifndef ARCHITECTURE_arm64ec
// A thread has one alert, which ends its wait in ntdll. In a 32-bit process two ntdlls wait with it: the 32-bit one for the
// program, and the 64-bit one for FEX's locks. The first puts the thread on a list and then makes the system call that waits. If
// FEX waits for a lock in between, to find or compile the next block, it can take the alert that was meant for the program. The
// thread is off the list by then, so nobody wakes it again, and a wait without a limit never ends.
//
// So a thread notes that it waited for FEX, and alerts itself before its next system call. At worst a wait of the program then
// ends early, which all users of these waits expect. 64-bit programs don't need this, as FEX doesn't run in the middle of
// ntdll's waits: that ntdll is ARM64EC code.
inline PVOID& OwnWaitSlot() {
  // The slots above it are the WOW64 module's, see TLS::Slot.
  return NtCurrentTeb()->TlsSlots[WOW64_TLS_MAX_NUMBER - 5];
}

inline void NoteOwnWait() {
  OwnWaitSlot() = reinterpret_cast<PVOID>(1);
}

inline void GiveAlertBack() {
  if (OwnWaitSlot()) {
    OwnWaitSlot() = nullptr;
    NtAlertThreadByThreadId(ULongToHandle(GetCurrentThreadId()));
  }
}
#else
inline void NoteOwnWait() {}
#endif
} // namespace FEX::Windows
