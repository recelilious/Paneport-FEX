// SPDX-License-Identifier: MIT
#pragma once

#include <cstddef>

namespace FEX::Windows {
// Reserves addresses at a multiple of Alignment, from the top down and, for a 32-bit guest, outside of its address
// space. Returns null when there is no room.
void* ReserveAligned(size_t Size, size_t Alignment);

void InitCRTProcess();
void InitCRTThread();
void DeinitCRTThread();
} // namespace FEX::Windows
