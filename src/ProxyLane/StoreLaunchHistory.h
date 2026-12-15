#pragma once
#include "../ProxyLaneHook/ProcessIdentity.h"
#include <deque>
#include <set>

namespace StoreLaunchHistory
{
	using ProxyProcessIdentity::Process;
	using ProxyProcessIdentity::Snapshot;
	const DWORD StableMs = 5000, WindowMs = 20000, BudgetMs = 600000;
	const DWORD ScanIntervalMs = 500, MinimumProcessAgeMs = 500;

	inline DWORD HookDelayMs(ULONGLONG created, ULONGLONG now, DWORD observedForMs)
	{
		if (observedForMs >= MinimumProcessAgeMs) return 0;
		const ULONGLONG ticksPerMs = 10000ULL;
		const ULONGLONG age = now >= created ? now - created : 0;
		DWORD ms = MinimumProcessAgeMs - observedForMs;
		// The observer saw this lifetime alive. Its monotonic observation age
		// also bounds the delay if the system clock moves backward.
		if (created)
		{
			const ULONGLONG required = MinimumProcessAgeMs * ticksPerMs;
			if (age >= required) return 0;
			const DWORD remaining = static_cast<DWORD>((required - age + ticksPerMs - 1) / ticksPerMs);
			if (remaining < ms) ms = remaining;
		}
		return ms;
	}

	// Only a complete snapshot can prove that a particular lifetime is gone.
	inline void PruneExited(std::set<std::pair<DWORD, ULONGLONG>>& history, const Snapshot& snap)
	{
		if (!snap.complete) return;
		HookProcessIdentityInfo identity = {};
		for (auto it = history.begin(); it != history.end(); ) {
			identity.dwProcessId = it->first;
			identity.processCreateTime = it->second;
			if (snap.HasExited(identity)) it = history.erase(it);
			else ++it;
		}
	}

	// Yield between items. The count also bounds work on coarse system clocks.
	inline bool SliceHasRoom(size_t completed, DWORD elapsedMs)
	{
		return completed < 8 && elapsedMs < 8;
	}

	// Only a stable lifetime earns another window. A transient launcher or
	// failed restart cannot keep a window alive by resetting its clock.
	struct History
	{
		DWORD began = 0, duration = 0;
		std::deque<DWORD> recent;
		bool Expired(DWORD now) const { return duration && now - began >= duration; }
		bool Exit(DWORD now, bool stable)
		{
			if (!stable && duration) return !Expired(now);
			if (stable) {
				while (!recent.empty() && now - recent.front() >= BudgetMs) recent.pop_front();
				if (recent.size() >= 3) return false;
				recent.push_back(now);
			}
			began = now;
			duration = stable ? WindowMs : StableMs;
			return true;
		}
	};

	// Package full names have a four-part numeric version between the first
	// two underscores. Compare numbers, not strings (e.g. 9 -> 10).
	inline bool Version(const std::wstring& full, ULONGLONG& version)
	{
		const size_t sep = full.find(L'_');
		if (!sep || sep == std::wstring::npos) return false;
		size_t i = sep + 1;
		ULONGLONG result = 0;
		for (int n = 0; n < 4; ++n) {
			unsigned part = 0;
			const size_t first = i;
			while (i < full.size() && full[i] >= L'0' && full[i] <= L'9') {
				part = part * 10 + full[i++] - L'0';
				if (part > 65535) return false;
			}
			if (i == first || i == full.size() || full[i++] != (n == 3 ? L'_' : L'.')) return false;
			result = (result << 16) | part;
		}
		version = result;
		return true;
	}

	inline bool MainCandidate(const Process& p, const Process& previous, ULONGLONG exited,
		const Snapshot& snap)
	{
		if (!snap.complete || !p.pid || !p.creationTime || p.creationTime < exited ||
			p.sessionId != previous.sessionId || _wcsicmp(p.name.c_str(), previous.name.c_str())) return false;
		// Electron children may report exactly the same AUMID and executable.
		// Another live instance can predate the exit that opened this window.
		for (const auto& parent : snap.processes)
			if (parent.pid == p.parentPid && parent.sessionId == p.sessionId &&
				parent.creationTime <= p.creationTime &&
				!_wcsicmp(parent.name.c_str(), p.name.c_str())) return false;
		return true;
	}

	// Walk the complete snapshot in parent-first order, even if the system
	// enumeration returned children first. Never join different PID lifetimes.
	struct Children
	{
		std::map<DWORD, ULONGLONG> seen;
		template<class Emit> void Record(const Process& root, const Snapshot& snap, Emit emit)
		{
			if (!snap.complete || !root.creationTime) return;
			const auto live = snap.creationTimes.find(root.pid);
			if (live == snap.creationTimes.end() || live->second != root.creationTime) return;
			std::multimap<DWORD, const Process*> byParent;
			for (const auto& p : snap.processes)
				if (p.sessionId == root.sessionId && p.creationTime >= root.creationTime && p.pid != root.pid)
					byParent.emplace(p.parentPid, &p);
			std::vector<const Process*> queue(1, &root);
			std::map<DWORD, ULONGLONG> current;
			for (size_t i = 0; i < queue.size(); ++i) {
				const auto range = byParent.equal_range(queue[i]->pid);
				for (auto it = range.first; it != range.second; ++it) {
					const Process& p = *it->second;
					if (p.creationTime < queue[i]->creationTime || !current.emplace(p.pid, p.creationTime).second) continue;
					queue.push_back(&p);
					const auto old = seen.find(p.pid);
					if (old == seen.end() || old->second != p.creationTime) emit(p);
				}
			}
			seen.swap(current);
		}
	};
}
