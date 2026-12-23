// SPDX-License-Identifier: MIT
/*
$info$
tags: glue|log-manager
$end_info$
*/

#include <FEXCore/Utils/CompilerDefs.h>
#include <FEXCore/Utils/LogManager.h>
#include <FEXCore/fextl/fmt.h>

namespace LogMan {

namespace Throw {
  ThrowHandler Handler {};
  void InstallHandler(ThrowHandler _Handler) {
    Handler = _Handler;
  }
  void UnInstallHandler() {
    Handler = nullptr;
  }

  void MFmt(const char* fmt, const fmt::format_args& args) {
    if (Handler) {
      auto msg = fextl::fmt::vformat(fmt, args);
      Handler(msg.c_str());
    }

    FEX_TRAP_EXECUTION;
  }
} // namespace Throw

namespace Msg {
  MsgHandler Handler {};
  void InstallHandler(MsgHandler _Handler) {
    Handler = _Handler;
  }
  void UnInstallHandler() {
    Handler = nullptr;
  }

  // Paneport: takes the messages of ERROR_AND_DIE_FMT while there is no other handler. A process that ends on purpose
  // says why, also when its log is off.
  static MsgHandler FatalHandler {};
  void InstallFatalHandler(MsgHandler _Handler) {
    FatalHandler = _Handler;
  }

  void MFmtImpl(DebugLevels level, const char* fmt, const fmt::format_args& args) {
    const auto Receiver = Handler || level != ASSERT ? Handler : FatalHandler;
    if (Receiver) {
      const auto msg = fextl::fmt::vformat(fmt, args);
      Receiver(level, msg.c_str());
    }
  }

} // namespace Msg
} // namespace LogMan
