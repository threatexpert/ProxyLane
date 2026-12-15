#pragma once
#include <windows.h>
#include <atomic>
#include <memory>
#include <string>
#include <vector>

// A process lifetime detected by the store observation. Hooking and proxy
// policy belong to the caller; the worker only reports the process identity.
struct StoreLaunchTarget
{
	DWORD pid = 0;
	ULONGLONG creationTime = 0;
	DWORD observedTick = 0;
	bool child = false;
	std::wstring name;
	std::wstring path;
};

// Read-only diagnostics and target discovery for interactive and CLI Store
// activations. Log text and process identities are the only outputs; process
// handles and observations never leave the logger.
class StoreLaunchLog
{
public:
	StoreLaunchLog();
	~StoreLaunchLog();
	bool Observe(LPCWSTR aumid, DWORD pid, ULONGLONG created);
	void SetNotifyWindow(HWND window, UINT message);
	void ClearNotifyWindow();
	void Drain(std::vector<std::wstring>& lines);
	// Keep a young target at the front until it is old enough for attachment.
	// retryMs is nonzero only when the UI should wake up to process that target.
	bool TakeNext(StoreLaunchTarget& target, bool& more, DWORD& retryMs);
	void Stop();
private:
	struct Worker;
	std::atomic<HWND> notifyWindow{ nullptr };
	std::atomic<UINT> notifyMessage{ 0 };
	std::atomic<bool> notifyQueued{ false };
	std::unique_ptr<Worker> worker;
};
