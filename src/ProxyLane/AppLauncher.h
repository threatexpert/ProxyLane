#pragma once
#include <windows.h>
// Returns true only for the private command mode, including malformed invocations.
bool RunInternalAppLauncher(LPCWSTR commandLine, DWORD& exitCode);
struct AutomationOptions;
void LogShellHelperFailure(const AutomationOptions& options, LPCWSTR stage, DWORD error, LPCWSTR reason = NULL);
void LogShellHelperMessage(LPCWSTR pipeName, LPCWSTR message);
