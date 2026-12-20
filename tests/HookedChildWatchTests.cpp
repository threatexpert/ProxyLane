#include <windows.h>
#include <iostream>
#include "../src/ProxyLane/HookedChildWatch.h"

namespace
{
	int Fail(const char* message)
	{
		std::cerr << "HookedChildWatchTests failed: " << message << std::endl;
		return 1;
	}

	ProxyProcessIdentity::Process MakeProcess(
		DWORD pid,
		DWORD parentPid,
		ULONGLONG creationTime,
		LPCWSTR name,
		DWORD sessionId = 1)
	{
		ProxyProcessIdentity::Process p = { pid, parentPid, creationTime, name ? name : L"", sessionId };
		return p;
	}

	void AddToSnapshot(ProxyProcessIdentity::Snapshot& snap, const ProxyProcessIdentity::Process& p)
	{
		snap.processes.push_back(p);
		snap.creationTimes[p.pid] = p.creationTime;
	}

	HookProcessIdentityInfo MakeHooked(DWORD pid, ULONGLONG creationTime)
	{
		HookProcessIdentityInfo info = {};
		info.dwProcessId = pid;
		info.processCreateTime = creationTime;
		info.hookState = PROCESS_HOOK_STATE_SUCCEEDED;
		return info;
	}
}

int HookedChildWatchTestsMain()
{
	using namespace HookedChildWatch;

	// 1. System helper exclusions
	if (!IsIgnoredSystemHelper(L"conhost.exe") ||
		!IsIgnoredSystemHelper(L"C:\\Windows\\System32\\CONHOST.EXE") ||
		!IsIgnoredSystemHelper(L"C:\\Windows\\System32\\consent.exe") ||
		!IsIgnoredSystemHelper(L"WerFault.exe") ||
		!IsIgnoredSystemHelper(L"WerFaultSecure.exe") ||
		!IsIgnoredSystemHelper(L"dwm.exe"))
		return Fail("expected OS subsystem helpers to be ignored");

	if (IsIgnoredSystemHelper(L"C:\\Program Files\\WindowsApps\\OpenAI\\openai-skydive-taskbar.exe") ||
		IsIgnoredSystemHelper(L"openai-skydive-taskbar.exe") ||
		IsIgnoredSystemHelper(L"cmd.exe"))
		return Fail("real application child should not be ignored");

	// 2. Reparented child discovery and filtering
	ProxyProcessIdentity::Snapshot snap;
	snap.complete = TRUE;
	const DWORD selfPid = 900;
	const ULONGLONG minStart = 5000;

	AddToSnapshot(snap, MakeProcess(selfPid, 100, 1000, L"ProxyLane64.exe", 1));
	AddToSnapshot(snap, MakeProcess(1000, 100, 4000, L"ChatGPT.exe", 1));
	AddToSnapshot(snap, MakeProcess(1001, 1000, 6000, L"openai-skydive-taskbar.exe", 1)); // valid reparented child
	AddToSnapshot(snap, MakeProcess(1002, 1000, 5500, L"service-worker.exe", 1));         // valid, older -> sorted first
	AddToSnapshot(snap, MakeProcess(1003, 1000, 4500, L"old-preexisting.exe", 1));        // older than minStart -> skip
	AddToSnapshot(snap, MakeProcess(1004, 1000, 6100, L"conhost.exe", 1));                // OS helper -> skip
	AddToSnapshot(snap, MakeProcess(1005, 1000, 6200, L"svc-session0.exe", 0));           // other session -> skip
	AddToSnapshot(snap, MakeProcess(1006, 1000, 6300, L"already-hooked.exe", 1));         // already hooked -> skip
	AddToSnapshot(snap, MakeProcess(1007, 1000, 6400, L"already-attempted.exe", 1));      // already attempted -> skip
	AddToSnapshot(snap, MakeProcess(1008, 1000, 3500, L"older-than-parent.exe", 1));      // parent PID reuse -> skip
	AddToSnapshot(snap, MakeProcess(2000, 100, 7000, L"reused-parent.exe", 1));           // PID 2000 reused with new time
	AddToSnapshot(snap, MakeProcess(2001, 2000, 7500, L"child-of-reused.exe", 1));        // hooked parent was old lifetime

	std::vector<HookProcessIdentityInfo> hooked;
	hooked.push_back(MakeHooked(1000, 4000));
	hooked.push_back(MakeHooked(1006, 6300));
	hooked.push_back(MakeHooked(2000, 3000)); // stale lifetime for PID 2000

	std::set<std::pair<DWORD, ULONGLONG> > attempted;
	attempted.insert(std::make_pair(1007, 6400ULL));

	const std::vector<Candidate> found = FindReparentedChildren(
		snap, hooked, 1, selfPid, minStart, attempted);
	if (found.size() != 2 ||
		found[0].pid != 1002 || found[0].parentPid != 1000 ||
		found[1].pid != 1001 || found[1].parentPid != 1000)
		return Fail("unexpected reparented child discovery result");

	// 3. Per-session UAC cancel debounce
	ElevationDebounce debounce;
	const std::wstring skydivePath = L"C:\\Program Files\\WindowsApps\\OpenAI\\openai-skydive-taskbar.exe";
	const std::wstring skydivePathUpper = L"C:\\PROGRAM FILES\\WINDOWSAPPS\\OPENAI\\OPENAI-SKYDIVE-TASKBAR.EXE";
	if (debounce.IsDeclined(skydivePath, L"openai-skydive-taskbar.exe"))
		return Fail("fresh debounce should not decline");
	debounce.MarkDeclined(skydivePath, L"openai-skydive-taskbar.exe");
	if (!debounce.IsDeclined(skydivePathUpper, L"openai-skydive-taskbar.exe"))
		return Fail("debounce should match image path case-insensitively");
	if (debounce.IsDeclined(L"C:\\Tools\\other.exe", L"other.exe"))
		return Fail("debounce should not suppress unrelated image");
	debounce.MarkDeclined(L"", L"ElevatedHelper.exe");
	if (!debounce.IsDeclined(L"", L"elevatedhelper.exe"))
		return Fail("debounce should fall back to process name when path is empty");
	debounce.Reset();
	if (debounce.IsDeclined(skydivePath, L"openai-skydive-taskbar.exe"))
		return Fail("debounce Reset should clear declined images for new proxy session");

	// 4. PruneObserved handles exit and PID reuse
	std::map<std::pair<DWORD, ULONGLONG>, DWORD> observed;
	observed[std::make_pair(1001, 6000ULL)] = 100; // alive
	observed[std::make_pair(9999, 6000ULL)] = 100; // exited
	observed[std::make_pair(2000, 3000ULL)] = 100; // PID reused (live creationTime is 7000)
	PruneObserved(observed, snap);
	if (observed.size() != 1 || observed.count(std::make_pair(1001, 6000ULL)) != 1)
		return Fail("PruneObserved did not prune exited/reused lifetimes accurately");

	// 5. Burst and adaptive timer interval (including GetTickCount wraparound)
	if (!IsBurstActive(0xFFFFFF00U, 0x00000100U))
		return Fail("IsBurstActive should handle DWORD tick wraparound");
	if (IsBurstActive(0x00000200U, 0x00000100U))
		return Fail("IsBurstActive should expire after burst window");
	if (NextIntervalMs(1000, 0, 0) != 0)
		return Fail("idle watch should return 0 so timer is killed");
	if (NextIntervalMs(1000, 5000, 0) != BurstScanIntervalMs)
		return Fail("burst interval mismatch");
	if (NextIntervalMs(1000, 0, 120) != 120)
		return Fail("pending delay should schedule one-shot wakeup even after burst ends");
	if (NextIntervalMs(1000, 5000, 120) != 120)
		return Fail("pending delay shorter than burst should shorten next interval");
	if (NextIntervalMs(1000, 5000, 400) != BurstScanIntervalMs)
		return Fail("burst interval should cap longer pending delay");
	if (NextIntervalMs(1000, 0, 10) != MinimumRetryIntervalMs)
		return Fail("very small pending delay should clamp to MinimumRetryIntervalMs");

	std::cout << "Hooked child watch tests passed" << std::endl;
	return 0;
}
