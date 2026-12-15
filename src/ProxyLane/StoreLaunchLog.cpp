#include "StoreLaunchLog.h"
#include "StoreLaunchHistory.h"
#include <atomic>
#include <mutex>
#include <thread>

namespace
{
	using namespace StoreLaunchHistory;
	using Text = std::wstring;
	struct Close { void operator()(HANDLE h) const { CloseHandle(h); } };
	using Handle = std::unique_ptr<void, Close>;
	using PackageQuery = LONG (WINAPI *)(HANDLE, UINT32*, PWSTR);
	using ImageQuery = BOOL (WINAPI *)(HANDLE, DWORD, PWSTR, DWORD*);

	ULONGLONG Time(FILETIME ft)
	{
		return (ULONGLONG(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
	}

	bool SameUser(HANDLE process)
	{
		HANDLE token = NULL;
		alignas(TOKEN_USER) BYTE first[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE], second[sizeof(first)];
		DWORD bytes = 0;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
		Handle self(token);
		if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return false;
		Handle other(token);
		return GetTokenInformation(self.get(), TokenUser, first, sizeof(first), &bytes) &&
			GetTokenInformation(other.get(), TokenUser, second, sizeof(second), &bytes) &&
			EqualSid(reinterpret_cast<TOKEN_USER*>(first)->User.Sid, reinterpret_cast<TOKEN_USER*>(second)->User.Sid);
	}

	struct Instance
	{
		Handle wait;
		Process row = {};
		Text app, package, path;
		ULONGLONG version = 0;

		bool Read(const Text& expectedApp, DWORD pid, ULONGLONG expectedTime)
		{
			const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
			const auto appId = reinterpret_cast<PackageQuery>(GetProcAddress(kernel, "GetApplicationUserModelId"));
			const auto fullName = reinterpret_cast<PackageQuery>(GetProcAddress(kernel, "GetPackageFullName"));
			const auto image = reinterpret_cast<ImageQuery>(GetProcAddress(kernel, "QueryFullProcessImageNameW"));
			if (!appId || !fullName || !image || !expectedTime) return false;
			wait.reset(OpenProcess(SYNCHRONIZE | 0x1000 /* QUERY_LIMITED_INFORMATION */, FALSE, pid));
			FILETIME created, exited, k, u;
			DWORD session;
			if (!wait || !GetProcessTimes(wait.get(), &created, &exited, &k, &u) || Time(created) != expectedTime ||
				!ProcessIdToSessionId(pid, &row.sessionId) || !ProcessIdToSessionId(GetCurrentProcessId(), &session) ||
				row.sessionId != session) return false;
			WCHAR id[256], full[256];
			UINT32 a = _countof(id), b = _countof(full);
			if (appId(wait.get(), &a, id) || _wcsicmp(id, expectedApp.c_str()) ||
				fullName(wait.get(), &b, full) || !SameUser(wait.get())) return false;
			app = id;
			package = full;
			if (!Version(package, version)) return false;
			DWORD size = 32768;
			path.resize(size);
			if (!image(wait.get(), 0, &path[0], &size) || !size) return false;
			path.resize(size);
			row.name = path.substr(path.find_last_of(L"\\/") + 1);
			row.pid = pid;
			row.creationTime = expectedTime;
			return true;
		}
	};

	struct Watch
	{
		Instance main;
		History history;
		Children children;
		ULONGLONG exited = 0, previousVersion = 0;
		Text previousPath;
		DWORD sample = 0;
		bool restarted = false;
		int restartChecks = 0;
	};

	Text Label(const Process& p)
	{
		return p.name + L" (" + std::to_wstring(p.pid) + L")";
	}

	bool ReadImagePath(DWORD pid, ULONGLONG expectedTime, Text& path)
	{
		path.clear();
		const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
		const auto image = reinterpret_cast<ImageQuery>(GetProcAddress(kernel, "QueryFullProcessImageNameW"));
		if (!image || !pid || !expectedTime) return false;
		Handle process(OpenProcess(SYNCHRONIZE | 0x1000 /* QUERY_LIMITED_INFORMATION */, FALSE, pid));
		if (!process) return false;
		FILETIME created, exited, k, u;
		if (!GetProcessTimes(process.get(), &created, &exited, &k, &u) || Time(created) != expectedTime) return false;
		DWORD size = 32768;
		Text buffer(size, L'\0');
		if (!image(process.get(), 0, &buffer[0], &size) || !size) return false;
		path.assign(buffer.c_str());
		return !path.empty();
	}
}

// The worker owns the process waits and posts a notification to the UI window.
// The UI reads log lines and process identities from the queues under the lock.
struct StoreLaunchLog::Worker
{
	StoreLaunchLog* owner = nullptr;
	Handle wake{ CreateEventW(NULL, FALSE, FALSE, NULL) };
	std::mutex lock;
	std::vector<Instance> pending;
	std::vector<Text> output;
	std::deque<StoreLaunchTarget> targets;
	std::atomic<bool> stopping{ false };
	std::map<Text, Watch> watches;
	std::thread thread;

	~Worker()
	{
		stopping = true;
		if (thread.joinable()) {
			SetEvent(wake.get());
			thread.join();
		}
	}
	// Coalesce worker notifications until the UI begins draining the log.
	// The UI may process the queued events over several message dispatches.
	void Notify()
	{
		if (!owner || owner->notifyQueued.exchange(true)) return;
		HWND window = owner->notifyWindow.load();
		const UINT message = owner->notifyMessage.load();
		if (!window || !message || !PostMessageW(window, message, 0, 0))
			owner->notifyQueued.store(false);
	}
	void Log(const Text& line)
	{
		{
			std::lock_guard<std::mutex> guard(lock);
			if (output.size() < 512) output.push_back(L"[Store] " + line + L"\r\n");
			else if (output.size() == 512) output.push_back(L"[Store] Further events omitted until log drain.\r\n");
		}
		Notify();
	}
	void Emit(StoreLaunchTarget target)
	{
		target.observedTick = GetTickCount();
		{
			std::lock_guard<std::mutex> guard(lock);
			if (targets.size() < 1024) targets.push_back(std::move(target));
		}
		Notify();
	}
	void Receive()
	{
		std::vector<Instance> items;
		{ std::lock_guard<std::mutex> guard(lock); items.swap(pending); }
		for (auto& item : items) {
			const Text key = item.app;
			auto found = watches.find(key);
			if (found != watches.end()) {
				const Process& old = found->second.main.row;
				if (old.pid == item.row.pid && old.creationTime == item.row.creationTime) continue;
				watches.erase(found);
			}
			if (watches.size() >= MAXIMUM_WAIT_OBJECTS - 1) {
				Log(key + L" · observation limit reached");
				continue;
			}
			Log(Label(item.row) + L" · observing · " + item.package);
			watches[key].main = std::move(item);
		}
	}
	bool OnExit(Watch& w, DWORD now)
	{
		FILETIME created, exited, k, u;
		if (!GetProcessTimes(w.main.wait.get(), &created, &exited, &k, &u) || !Time(exited)) {
			Log(Label(w.main.row) + L" · exit time unavailable");
			return false;
		}
		w.main.wait.reset();
		w.exited = Time(exited);
		const bool stable = w.exited >= w.main.row.creationTime + StableMs * 10000ULL;
		if (stable) {
			w.previousVersion = w.main.version;
			w.previousPath = w.main.path;
		}
		if (!w.history.Exit(now, stable)) {
			Log(Label(w.main.row) + L" · exited · observation stopped (limit reached)");
			return false;
		}
		Log(Label(w.main.row) + (stable ? L" · exited · watching for update (" + std::to_wstring(WindowMs / 1000) + L"s)" :
			L" · short-lived instance exited · no new update window"));
		return true;
	}
	void ObserveSnapshot(Watch& w, const Snapshot& snap, DWORD now)
	{
		if (!w.main.wait) {
			// A launcher may hand off to a direct child of the same version.
			// Otherwise require a newer package, not just a different file.
			Instance first;
			bool handoff = false;
			for (const Process& p : snap.processes) {
				if (stopping || w.history.Expired(GetTickCount())) return;
				if (!p.pid || p.sessionId != w.main.row.sessionId || p.creationTime <= w.main.row.creationTime) continue;
				const bool child = p.parentPid == w.main.row.pid && p.creationTime <= w.exited &&
					w.exited < w.main.row.creationTime + StableMs * 10000ULL;
				if (!child && (w.history.duration != WindowMs || !MainCandidate(p, w.main.row, w.exited, snap))) continue;
				if (first.wait && p.creationTime >= first.row.creationTime) continue;
				Instance next;
				if (!next.Read(w.main.app, p.pid, p.creationTime) || WaitForSingleObject(next.wait.get(), 0) != WAIT_TIMEOUT) continue;
				if (child) {
					if (next.package != w.main.package) continue;
				} else if (next.version <= w.previousVersion || !_wcsicmp(next.path.c_str(), w.previousPath.c_str())) continue;
				first = std::move(next);
				handoff = child;
			}
			if (!first.wait || w.history.Expired(GetTickCount())) return;
			// A same-package handoff can happen inside an existing update window.
			// A restarted app gets two follow-up child scans (5s and 10s).
			w.restarted = w.history.duration == WindowMs;
			w.restartChecks = 0;
			Log(Label(first.row) + (handoff ? L" · launcher handoff · " : L" · newer package observed · ") +
				L"previous=" + std::to_wstring(w.main.row.pid) + L" · " + first.path);
			StoreLaunchTarget target;
			target.pid = first.row.pid;
			target.creationTime = first.row.creationTime;
			target.name = first.row.name;
			target.path = first.path;
			Emit(std::move(target));
			w.main = std::move(first);
			w.children.seen.clear();
		}
		w.sample = now;
		w.children.Record(w.main.row, snap, [&](const Process& p) {
			Log(Label(p) + L" · child observed · parent=" + std::to_wstring(p.parentPid) +
				L" · root=" + std::to_wstring(w.main.row.pid));
			StoreLaunchTarget target;
			target.pid = p.pid;
			target.creationTime = p.creationTime;
			target.name = p.name;
			target.child = true;
			ReadImagePath(p.pid, p.creationTime, target.path);
			Emit(std::move(target));
		});
	}
	void Run()
	{
		SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
		while (!stopping) {
			Receive();
			HANDLE handles[MAXIMUM_WAIT_OBJECTS] = { wake.get() };
			DWORD count = 1, delay = INFINITE;
			const DWORD now = GetTickCount();
			Snapshot snap;
			bool attempted = false;
			for (auto it = watches.begin(); it != watches.end() && !stopping; ) {
				Watch& w = it->second;
				if (w.main.wait && WaitForSingleObject(w.main.wait.get(), 0) == WAIT_OBJECT_0 && !OnExit(w, now)) {
					it = watches.erase(it);
					continue;
				}
				if (!w.main.wait && w.history.Expired(now)) {
					Log(Label(w.main.row) + L" · observation ended · no matching restart");
					it = watches.erase(it);
					continue;
				}
				// Original stable apps need only a wait handle. During an exit
				// window share one snapshot for the startup burst. After a
				// restart scan children at 5s and 10s, then only wait for exit.
				const bool burst = !w.main.wait && w.history.duration && !w.history.Expired(now);
				const bool due = w.restarted && w.restartChecks < 2 && w.main.wait &&
					now - w.sample >= 5000;
				if (!w.main.wait || burst || due) {
					if (!attempted) {
						attempted = true;
						ProxyProcessIdentity::QuerySnapshot(snap);
					}
					if (snap.complete) {
						ObserveSnapshot(w, snap, now);
						if (due && w.restarted) ++w.restartChecks;
					}
				}
				if (w.main.wait) handles[count++] = w.main.wait.get();
				DWORD wait = INFINITE;
				if (!w.main.wait || burst)
					wait = ScanIntervalMs;
				else if (w.restarted && w.restartChecks < 2) {
					const DWORD elapsed = now - w.sample;
					wait = elapsed >= 5000 ? 500 : 5000 - elapsed;
				}
				if (wait < delay) delay = wait;
				++it;
			}
			if (!stopping && WaitForMultipleObjects(count, handles, FALSE, delay) == WAIT_FAILED) {
				Log(L"Process observation wait failed");
				watches.clear();
			}
		}
	}
};

StoreLaunchLog::StoreLaunchLog() = default;
StoreLaunchLog::~StoreLaunchLog() = default;
void StoreLaunchLog::Stop() { worker.reset(); }

bool StoreLaunchLog::Observe(LPCWSTR aumid, DWORD pid, ULONGLONG created)
{
	if (!aumid || !*aumid || !pid || !created) return false;
	try {
		Instance item;
		if (!item.Read(aumid, pid, created)) return false;
		if (!worker) {
			std::unique_ptr<Worker> start(new Worker);
			if (!start->wake) return false;
			start->owner = this;
			start->thread = std::thread([p = start.get()] {
				try { p->Run(); } catch (...) {
					p->stopping = true;
					p->watches.clear();
					OutputDebugStringW(L"Store observation stopped.\n");
				}
			});
			worker = std::move(start);
		}
		if (worker->stopping) return false;
		{ std::lock_guard<std::mutex> guard(worker->lock); worker->pending.push_back(std::move(item)); }
		return SetEvent(worker->wake.get()) != FALSE;
	} catch (...) { return false; }
}

void StoreLaunchLog::SetNotifyWindow(HWND window, UINT message)
{
	notifyMessage.store(message);
	notifyWindow.store(window);
	notifyQueued.store(false);
}

void StoreLaunchLog::ClearNotifyWindow()
{
	// A worker that already read the window handle may still post once.
	// The page calls Stop() to join the worker before OnDestroy returns.
	notifyWindow.store(nullptr);
	notifyMessage.store(0);
	notifyQueued.store(false);
}

void StoreLaunchLog::Drain(std::vector<std::wstring>& lines)
{
	lines.clear();
	notifyQueued.store(false);
	if (!worker) return;
	std::lock_guard<std::mutex> guard(worker->lock);
	lines.swap(worker->output);
}

bool StoreLaunchLog::TakeNext(StoreLaunchTarget& target, bool& more, DWORD& retryMs)
{
	more = false;
	retryMs = 0;
	if (!worker) return false;
	std::lock_guard<std::mutex> guard(worker->lock);
	if (worker->targets.empty()) return false;
	auto& next = worker->targets.front();
	FILETIME now;
	GetSystemTimeAsFileTime(&now);
	retryMs = HookDelayMs(next.creationTime, Time(now), GetTickCount() - next.observedTick);
	if (retryMs) return false;
	target = std::move(next);
	worker->targets.pop_front();
	more = !worker->targets.empty();
	return true;
}
