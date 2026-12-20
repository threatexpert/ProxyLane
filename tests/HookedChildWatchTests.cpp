#include <windows.h>
#include <iostream>
#include "../src/ProxyLane/HookedChildWatch.h"
#include "../src/ProxyLaneHook/ProcessRegistry.h"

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
		DWORD sessionId = 1,
		DWORD threadCount = 1,
		bool hasThreadInfo = true,
		bool allThreadsSuspended = false)
	{
		ProxyProcessIdentity::Process p = {
			pid, parentPid, creationTime, name ? name : L"", sessionId,
			threadCount, hasThreadInfo, allThreadsSuspended
		};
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
	AddToSnapshot(snap, MakeProcess(1009, 1000, 6500, L"codex.exe", 1, 1, true, true));   // CREATE_SUSPENDED child -> skip
	AddToSnapshot(snap, MakeProcess(1010, 1000, 6600, L"starting.exe", 1, 0, true, true));// 0-thread child -> skip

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
	if (NextIntervalMs(1000, 5000, 700) != BurstScanIntervalMs)
		return Fail("burst interval should cap longer pending delay");
	if (NextIntervalMs(1000, 0, 10) != MinimumRetryIntervalMs)
		return Fail("very small pending delay should clamp to MinimumRetryIntervalMs");

	// 6. Running-state stability gate
	if (RunningStabilityDelayMs(0) != StoreLaunchHistory::MinimumProcessAgeMs ||
		RunningStabilityDelayMs(300) != 200 ||
		RunningStabilityDelayMs(StoreLaunchHistory::MinimumProcessAgeMs) != 0 ||
		RunningStabilityDelayMs(900) != 0)
		return Fail("RunningStabilityDelayMs calculation mismatch");

	// 7. ReadSnapshot thread suspension/init parsing (Initialized, Terminated, Waiting/Suspended, WrSuspended, 0 threads, unscheduled, running)
	{
		using namespace ProxyProcessIdentity;
		const size_t slot1 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		const size_t slot2 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		const size_t slot3 = SystemProcessThreadsOffset;
		const size_t slot4 = SystemProcessThreadsOffset + 2 * sizeof(SystemThreadInfo);
		const size_t slot5 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		const size_t slot6 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		const size_t slot7 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		const size_t slot8 = SystemProcessThreadsOffset + sizeof(SystemThreadInfo);
		std::vector<BYTE> raw(slot1 + slot2 + slot3 + slot4 + slot5 + slot6 + slot7 + slot8, 0);

		auto initEntry = [&](size_t off, size_t nextOff, DWORD pid, ULONGLONG ct, ULONG nThreads) {
			SystemProcessPrefix hdr = {};
			hdr.nextEntryOffset = static_cast<ULONG>(nextOff);
			hdr.numberOfThreads = nThreads;
			hdr.createTime.QuadPart = static_cast<LONGLONG>(ct);
			hdr.processId = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(pid));
			hdr.sessionId = 1;
			CopyMemory(&raw[off], &hdr, sizeof(hdr));
		};
		auto setThread = [&](size_t entryOff, size_t idx, ULONG state, ULONG reason, ULONG ctxSwitches) {
			SystemThreadInfo ti = {};
			ti.contextSwitches = ctxSwitches;
			ti.threadState = state;
			ti.waitReason = reason;
			CopyMemory(&raw[entryOff + SystemProcessThreadsOffset + idx * sizeof(SystemThreadInfo)], &ti, sizeof(ti));
		};

		size_t off = 0;
		initEntry(off, slot1, 3001, 1000, 1); setThread(off, 0, 5, 5, 3); // Waiting/Suspended
		off += slot1;
		initEntry(off, slot2, 3002, 1001, 1); setThread(off, 0, 5, 12, 3); // Waiting/WrSuspended
		off += slot2;
		initEntry(off, slot3, 3003, 1002, 0); // 0 threads
		off += slot3;
		initEntry(off, slot4, 3004, 1003, 2); setThread(off, 0, 5, 5, 3); setThread(off, 1, 2, 0, 1); // 1 suspended + 1 running
		off += slot4;
		initEntry(off, slot5, 3005, 1004, 1); setThread(off, 0, 0, 0, 0); // Initialized (inside NtCreateUserProcess)
		off += slot5;
		initEntry(off, slot6, 3006, 1005, 1); setThread(off, 0, 4, 0, 10); // Terminated
		off += slot6;
		initEntry(off, slot7, 3007, 1006, 1); setThread(off, 0, 5, 6, 0); // Never scheduled yet (ctx=0)
		off += slot7;
		initEntry(off, 0, 3008, 1007, 1); setThread(off, 0, 5, 6, 12); // Scheduled waiting on UserRequest (active)

		Snapshot parsed;
		if (!ReadSnapshot(&raw[0], raw.size(), parsed) || parsed.processes.size() != 8)
			return Fail("ReadSnapshot failed on thread-bearing buffer");
		if (!IsSuspendedNewProcess(parsed.processes[0]) ||
			!IsSuspendedNewProcess(parsed.processes[1]) ||
			!IsSuspendedNewProcess(parsed.processes[2]) ||
			IsSuspendedNewProcess(parsed.processes[3]) ||
			!IsSuspendedNewProcess(parsed.processes[4]) ||
			!IsSuspendedNewProcess(parsed.processes[5]) ||
			!IsSuspendedNewProcess(parsed.processes[6]) ||
			IsSuspendedNewProcess(parsed.processes[7]))
			return Fail("thread suspension classification mismatch");
	}

	// 8. Shared child lifecycle mutex in CProcessRegistry
	{
		CProcessRegistry registry;
		registry.MarkParentManagedChild(5001, 10000ULL);
		if (registry.TryClaimAutoAttachChild(5001, 10000ULL))
			return Fail("parent-managed child must not be claimed by auto-attach");
		if (!registry.TryClaimAutoAttachChild(5002, 10000ULL))
			return Fail("unclaimed service child should be claimable once");
		if (registry.TryClaimAutoAttachChild(5002, 10000ULL))
			return Fail("already auto-claimed child must not be claimed twice");
		if (!registry.TryClaimAutoAttachChild(5001, 20000ULL))
			return Fail("reused PID with newer creationTime should be claimable");
		HookProcessIdentityInfo existing = {};
		existing.dwProcessId = 5003;
		existing.processCreateTime = 30000ULL;
		wcscpy_s(existing.szAppPath, L"C:\\App\\child.exe");
		registry.Register(&existing);
		if (registry.TryClaimAutoAttachChild(5003, 30000ULL))
			return Fail("already registered process must not be claimed by auto-attach");
	}

	// 9. UAC pre-check token filter (skip low-integrity/AppContainer/restricted sandbox)
	if (!ShouldPromptUacForAccessDenied(false, ERROR_ACCESS_DENIED, false, false, false, 0))
		return Fail("MIC/ACL-blocked token query should allow UAC prompt");
	if (ShouldPromptUacForAccessDenied(false, ERROR_INVALID_PARAMETER, false, false, false, 0))
		return Fail("non-access-denied token open failure should not prompt UAC");
	if (!ShouldPromptUacForAccessDenied(true, ERROR_SUCCESS, true, false, false, SECURITY_MANDATORY_HIGH_RID))
		return Fail("elevated target should prompt UAC");
	if (!ShouldPromptUacForAccessDenied(true, ERROR_SUCCESS, false, true, false, SECURITY_MANDATORY_MEDIUM_RID + 0x10))
		return Fail("UIAccess target should prompt UAC");
	if (ShouldPromptUacForAccessDenied(true, ERROR_SUCCESS, false, false, true, SECURITY_MANDATORY_LOW_RID))
		return Fail("AppContainer low-integrity sandbox child must not prompt UAC");
	if (ShouldPromptUacForAccessDenied(true, ERROR_SUCCESS, false, false, false, SECURITY_MANDATORY_UNTRUSTED_RID))
		return Fail("untrusted sandbox child must not prompt UAC");
	if (ShouldPromptUacForAccessDenied(true, ERROR_SUCCESS, false, false, false, SECURITY_MANDATORY_MEDIUM_RID))
		return Fail("medium non-elevated non-UIAccess child must not prompt UAC");

	std::cout << "Hooked child watch tests passed" << std::endl;
	return 0;
}
