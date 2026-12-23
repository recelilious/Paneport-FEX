// SPDX-License-Identifier: MIT
#include <iterator>
#include <fmt/format.h>
#include <windef.h>
#include <libloaderapi.h>
#include <processthreadsapi.h>
#include <winternl.h>
#include <wine/debug.h>
#include <rpmalloc/rpmalloc.h>
#include <FEXCore/Utils/CompilerDefs.h>
#include "CRT.h"

extern "C" {
__attribute__((section(".CRT$FEXA"))) void (*FEXA)() = nullptr;
__attribute__((section(".CRT$FEXZ"))) void (*FEXZ)() = nullptr;
__attribute__((section(".CRT$XIA"))) void (*XIA)() = nullptr;
__attribute__((section(".CRT$XIZ"))) void (*XIZ)() = nullptr;
__attribute__((section(".CRT$XCA"))) void (*XCA)() = nullptr;
__attribute__((section(".CRT$XCZ"))) void (*XCZ)() = nullptr;
__attribute__((section(".CRT$XDA"))) void (*XDA)() = nullptr;
__attribute__((section(".CRT$XDZ"))) void (*XDZ)() = nullptr;
__attribute__((section(".CRT$XLA"))) void (*XLA)(HINSTANCE, DWORD, LPVOID*) = nullptr;
__attribute__((section(".CRT$XZA"))) void (*XLZ)(HINSTANCE, DWORD, LPVOID*) = nullptr;

uint64_t _tls_index;
extern void (*__CTOR_LIST__[])();
extern void (*__DTOR_LIST__[])();

BOOL DllMainCRTStartup(HMODULE Handle, DWORD Reason, LPVOID Reserved) {
  LdrDisableThreadCalloutsForDll(Handle);
  return true;
}
}
namespace {
template<typename TFuncIt, typename... TArgs>
void RunFuncArray(TFuncIt Begin, TFuncIt End, TArgs... Args) {
  for (auto It = Begin; It != End; It++) {
    if (*It) {
      (**It)(Args...);
    }
  }
}

// Paneport: looked up before the allocator maps anything. The lookup takes the loader's lock, which another thread may
// hold for as long as it waits for this one.
int(__cdecl* WineDbgOutput)(const char*) {};

// Paneport: rpmalloc's own function reserves the alignment besides the size, which doubles what each heap takes, and
// returns null when there is no room, at which FEX faults somewhere else. The logger formats its messages in memory of
// this allocator, so this one is made on the stack.
void* MapForAllocator(size_t Size, size_t Alignment, size_t* Offset, size_t* MappedSize) {
  void* const Ptr = FEX::Windows::ReserveAligned(Size, Alignment);
  if (!Ptr) {
    char Message[160] {};
    fmt::format_to_n(Message, sizeof(Message) - 1, "A Couldn't reserve {} bytes of addresses for FEX's allocator on thread {:X}\n", Size,
                     GetCurrentThreadId());
    if (WineDbgOutput) {
      WineDbgOutput(Message);
    }
    FEX_TRAP_EXECUTION;
  }
  *Offset = 0;
  *MappedSize = Size;
  return Ptr;
}
} // namespace

// rpmalloc calls it for each span and each heap. Its header doesn't declare it.
extern "C" void* (*rp_mmap_hook)(size_t Size, size_t Alignment, size_t* Offset, size_t* MappedSize);

namespace FEX::Windows {
void InitCRTProcess() {
  WineDbgOutput = reinterpret_cast<decltype(WineDbgOutput)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "__wine_dbg_output"));
  rp_mmap_hook = MapForAllocator;
  rpmalloc_initialize(nullptr);

  auto GNUCtorBegin = &__CTOR_LIST__[1];
  auto GNUCtorEnd = GNUCtorBegin;
  while (*GNUCtorEnd != nullptr) {
    GNUCtorEnd++;
  }

  RunFuncArray(&FEXA, &FEXZ);
  RunFuncArray(std::reverse_iterator(GNUCtorEnd), std::reverse_iterator(GNUCtorBegin));
  RunFuncArray(&XIA, &XIZ);
  RunFuncArray(&XCA, &XCZ);
  RunFuncArray(&XLA, &XLZ, nullptr, DLL_PROCESS_ATTACH, nullptr);
}

void InitCRTThread() {
  rpmalloc_thread_initialize();
  RunFuncArray(&XLA, &XLZ, nullptr, DLL_THREAD_ATTACH, nullptr);
}

void DeinitCRTThread() {
  RunFuncArray(&XLA, &XLZ, nullptr, DLL_THREAD_DETACH, nullptr);
  rpmalloc_thread_finalize();
}
} // namespace FEX::Windows
