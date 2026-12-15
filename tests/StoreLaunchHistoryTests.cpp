#include "StoreLaunchHistory.h"
#include <iostream>

#define CHECK_STORE(x) do { if (!(x)) { std::cerr << "Store history failed at " << __LINE__ << std::endl; return 1; } } while (0)

int StoreLaunchHistoryTestsMain()
{
	using namespace StoreLaunchHistory;
	const ULONGLONG created = 10000000;
	CHECK_STORE(HookDelayMs(created, created, 0) == 500);
	CHECK_STORE(HookDelayMs(created, created + 4999999, 0) == 1);
	CHECK_STORE(HookDelayMs(created, created + 5000000, 0) == 0);
	CHECK_STORE(HookDelayMs(created, created + 5010000, 0) == 0);
	CHECK_STORE(HookDelayMs(created, created - 1, 12) == 488);
	CHECK_STORE(HookDelayMs(created, created - 1, 500) == 0);
	// A failed scan or unknown creation time must not discard live records.
	std::set<std::pair<DWORD, ULONGLONG>> attempts = {
		{10, 100}, {20, 200}, {30, 300}, {40, 400}
	};
	Snapshot live;
	live.creationTimes = { {10, 100}, {20, 250}, {30, 0} };
	PruneExited(attempts, live);
	CHECK_STORE(attempts.size() == 4);
	live.complete = TRUE;
	PruneExited(attempts, live);
	CHECK_STORE(attempts.size() == 2 && attempts.count({10, 100}) && attempts.count({30, 300}));
	live.creationTimes.clear();
	PruneExited(attempts, live);
	CHECK_STORE(attempts.empty());

	CHECK_STORE(SliceHasRoom(7, 7));
	CHECK_STORE(!SliceHasRoom(8, 0));
	CHECK_STORE(!SliceHasRoom(1, 8));
	CHECK_STORE(!SliceHasRoom(1, 0x00000004u - 0xfffffffcu));

	History launcher;
	CHECK_STORE(launcher.Exit(100, false));
	CHECK_STORE(launcher.Exit(4900, false) && !launcher.Exit(5100, false));
	CHECK_STORE(launcher.recent.empty());

	History chain;
	CHECK_STORE(chain.Exit(100, true));
	CHECK_STORE(chain.Exit(20099, false) && !chain.Expired(20099) && chain.Expired(20100));
	CHECK_STORE(chain.Exit(70000, true) && !chain.Expired(89999) && chain.Expired(90000));
	CHECK_STORE(chain.Exit(150000, true) && !chain.Exit(220000, true));
	CHECK_STORE(chain.Exit(600100, true));
	History wrap;
	CHECK_STORE(wrap.Exit(0xfffffff0u, true) && !wrap.Expired(19983) && wrap.Expired(19984));

	ULONGLONG before = 0, after = 0;
	CHECK_STORE(Version(L"Example.App_1.9.0.100_x64__publisher", before));
	CHECK_STORE(Version(L"Example.App_1.10.0.0_x64__publisher", after) && after > before);
	CHECK_STORE(!Version(L"Example.App_1.10.2_x64__publisher", after));
	CHECK_STORE(!Version(L"Example.App_1.10.65536.1_x64__publisher", after));
	CHECK_STORE(!Version(L"Example.App_1..0.1_x64__publisher", after));

	const Process previous = { 10, 1, 1, L"App.exe", 1 };
	const Process root = { 20, 1, 101, L"app.exe", 1 };
	const Process renderer = { 30, 20, 102, L"app.exe", 1 };
	const Process helper = { 40, 30, 103, L"Helper.exe", 1 };
	const Process other = { 50, 20, 104, L"app.exe", 2 };
	const Process stale = { 60, 30, 101, L"app.exe", 1 };
	Snapshot snapshot;
	snapshot.processes = { helper, other, stale, renderer, root };
	for (const auto& row : snapshot.processes) snapshot.creationTimes[row.pid] = row.creationTime;
	CHECK_STORE(!MainCandidate(root, previous, 100, snapshot));
	snapshot.complete = TRUE;
	CHECK_STORE(MainCandidate(root, previous, 100, snapshot));
	CHECK_STORE(!MainCandidate(renderer, previous, 100, snapshot));
	CHECK_STORE(!MainCandidate(renderer, previous, 102, snapshot));
	CHECK_STORE(!MainCandidate(other, previous, 100, snapshot));
	CHECK_STORE(!MainCandidate(root, previous, 102, snapshot));
	CHECK_STORE(!MainCandidate(helper, previous, 100, snapshot));
	Children children;
	std::vector<DWORD> reports;
	auto emit = [&](const Process& p) { reports.push_back(p.pid); };
	children.Record(root, snapshot, emit);
	children.Record(root, snapshot, emit);
	CHECK_STORE(reports.size() == 2 && reports[0] == 30 && reports[1] == 40);
	snapshot.complete = FALSE;
	children.Record(root, snapshot, emit);
	snapshot.complete = TRUE;
	snapshot.processes.front().creationTime = snapshot.creationTimes[40] = 200;
	children.Record(root, snapshot, emit);
	CHECK_STORE(reports.size() == 3 && reports.back() == 40);
	snapshot.creationTimes[20] = 201;
	snapshot.processes.front().creationTime = snapshot.creationTimes[40] = 202;
	children.Record(root, snapshot, emit);
	CHECK_STORE(reports.size() == 3);
	std::cout << "Store launch history tests passed" << std::endl;
	return 0;
}
