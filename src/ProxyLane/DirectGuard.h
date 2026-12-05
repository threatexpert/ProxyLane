#pragma once

namespace DirectGuard
{
struct Status
{
    bool configured = false, enabled = false, running = false, monitoring = false, problem = false, checking = false;
    DWORD active = 0, failed = 0;
};
bool Supported();
bool Dispatch(LPCWSTR commandLine, int &exitCode);
bool Join();
void Leave();
void SetRunning(bool running);
bool RetryPending(bool &edit);
Status Read();
void Open(HWND owner, bool startup);
void SuggestLogon(HWND owner, const CString &runningProfile);
} // namespace DirectGuard
