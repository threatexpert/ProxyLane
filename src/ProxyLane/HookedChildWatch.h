#pragma once
#include "../ProxyLaneHook/ProcessIdentity.h"
#include "StoreLaunchHistory.h"
#include <algorithm>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace HookedChildWatch
{
	const DWORD BurstScanIntervalMs = 500;
	const DWORD BurstDurationMs = 15000;
	const DWORD MinimumRetryIntervalMs = 50;
	const ULONGLONG StartupMarginTicks = 20000000ULL; // 2s in 100ns FILETIME ticks

	struct Candidate
	{
		DWORD pid = 0;
		DWORD parentPid = 0;
		ULONGLONG creationTime = 0;
		std::wstring name;
	};

	inline std::wstring FileNamePart(const std::wstring& imageOrName)
	{
		const size_t sep = imageOrName.find_last_of(L"\\/");
		return sep == std::wstring::npos ? imageOrName : imageOrName.substr(sep + 1);
	}

	// OS non-networking subsystem helpers frequently reparented to an app process
	// (for example conhost.exe spawned by csrss.exe or consent.exe by AppInfo).
	inline bool IsIgnoredSystemHelper(const std::wstring& imageOrName)
	{
		const std::wstring file = FileNamePart(imageOrName);
		if (file.empty()) return false;
		static const wchar_t* const kIgnored[] = {
			L"conhost.exe",
			L"consent.exe",
			L"werfault.exe",
			L"werfaultsecure.exe",
			L"csrss.exe",
			L"dwm.exe",
			L"fontdrvhost.exe"
		};
		for (size_t i = 0; i < _countof(kIgnored); ++i)
		{
			if (_wcsicmp(file.c_str(), kIgnored[i]) == 0)
				return true;
		}
		return false;
	}

	inline std::wstring NormalizeDebounceKey(const std::wstring& path, const std::wstring& name)
	{
		const std::wstring& source = !path.empty() ? path : name;
		if (source.empty()) return std::wstring();
		const int len = LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE,
			source.c_str(), static_cast<int>(source.size()), NULL, 0);
		if (len <= 0)
		{
			std::wstring fallback = source;
			for (size_t i = 0; i < fallback.size(); ++i)
			{
				if (fallback[i] >= L'A' && fallback[i] <= L'Z')
					fallback[i] = static_cast<wchar_t>(fallback[i] - L'A' + L'a');
			}
			return fallback;
		}
		std::wstring normalized(static_cast<size_t>(len), L'\0');
		if (!LCMapStringW(LOCALE_INVARIANT, LCMAP_LOWERCASE,
			source.c_str(), static_cast<int>(source.size()), &normalized[0], len))
		{
			return source;
		}
		return normalized;
	}

	// Suppresses repeated UAC prompts for the same executable image during one
	// proxy session after the user cancels UAC (or elevated attach is denied).
	struct ElevationDebounce
	{
		std::set<std::wstring> declinedKeys;

		void Reset()
		{
			declinedKeys.clear();
		}

		bool IsDeclined(const std::wstring& path, const std::wstring& name) const
		{
			const std::wstring key = NormalizeDebounceKey(path, name);
			return !key.empty() && declinedKeys.count(key) != 0;
		}

		void MarkDeclined(const std::wstring& path, const std::wstring& name)
		{
			const std::wstring key = NormalizeDebounceKey(path, name);
			if (!key.empty())
				declinedKeys.insert(key);
		}
	};

	inline DWORD RunningStabilityDelayMs(DWORD observedRunningForMs)
	{
		return observedRunningForMs >= StoreLaunchHistory::MinimumProcessAgeMs
			? 0
			: StoreLaunchHistory::MinimumProcessAgeMs - observedRunningForMs;
	}

	inline bool IsSuspendedNewProcess(const ProxyProcessIdentity::Process& proc)
	{
		return proc.hasThreadInfo && (proc.threadCount == 0 || proc.allThreadsSuspended);
	}

	// Only prompt UAC for targets that actually require elevation (elevated,
	// UIAccess, integrity above Medium, or token query blocked by MIC/ACL).
	// Low-integrity, AppContainer, and restricted sandbox children must not
	// trigger UAC prompts.
	inline bool ShouldPromptUacForAccessDenied(
		bool tokenOpened,
		DWORD tokenOpenError,
		bool elevated,
		bool uiAccess,
		bool isAppContainer,
		DWORD integrityRid)
	{
		if (!tokenOpened)
			return tokenOpenError == ERROR_ACCESS_DENIED;
		if (elevated || uiAccess)
			return true;
		if (integrityRid > SECURITY_MANDATORY_MEDIUM_RID)
			return true;
		if (isAppContainer)
			return false;
		return false;
	}

	// Find unattempted live child processes in the current session whose parent
	// is a live hooked process (including service-spawned reparented children).
	inline std::vector<Candidate> FindReparentedChildren(
		const ProxyProcessIdentity::Snapshot& snap,
		const std::vector<HookProcessIdentityInfo>& hookedParents,
		DWORD currentSessionId,
		DWORD currentPid,
		ULONGLONG minCreationTime,
		const std::set<std::pair<DWORD, ULONGLONG> >& attempted)
	{
		std::vector<Candidate> results;
		if (!snap.complete || hookedParents.empty())
			return results;

		std::map<DWORD, ULONGLONG> liveHooked;
		for (size_t i = 0; i < hookedParents.size(); ++i)
		{
			const HookProcessIdentityInfo& entry = hookedParents[i];
			if (!entry.dwProcessId || !entry.processCreateTime)
				continue;
			const auto live = snap.creationTimes.find(entry.dwProcessId);
			if (live != snap.creationTimes.end() && live->second == entry.processCreateTime)
				liveHooked[entry.dwProcessId] = entry.processCreateTime;
		}
		if (liveHooked.empty())
			return results;

		for (size_t i = 0; i < snap.processes.size(); ++i)
		{
			const ProxyProcessIdentity::Process& proc = snap.processes[i];
			if (proc.pid <= 4 || proc.pid == currentPid || !proc.creationTime)
				continue;
			if (proc.sessionId != currentSessionId)
				continue;
			if (minCreationTime && proc.creationTime < minCreationTime)
				continue;
			if (liveHooked.count(proc.pid) != 0)
				continue;
			if (attempted.count(std::make_pair(proc.pid, proc.creationTime)) != 0)
				continue;
			if (IsSuspendedNewProcess(proc))
				continue;

			const auto parent = liveHooked.find(proc.parentPid);
			if (parent == liveHooked.end() || proc.creationTime < parent->second)
				continue;
			if (IsIgnoredSystemHelper(proc.name))
				continue;

			Candidate candidate;
			candidate.pid = proc.pid;
			candidate.parentPid = proc.parentPid;
			candidate.creationTime = proc.creationTime;
			candidate.name = proc.name;
			results.push_back(candidate);
		}

		std::sort(results.begin(), results.end(),
			[](const Candidate& a, const Candidate& b)
			{
				if (a.creationTime != b.creationTime)
					return a.creationTime < b.creationTime;
				return a.pid < b.pid;
			});
		return results;
	}

	inline void PruneObserved(
		std::map<std::pair<DWORD, ULONGLONG>, DWORD>& observed,
		const ProxyProcessIdentity::Snapshot& snap)
	{
		if (!snap.complete) return;
		HookProcessIdentityInfo identity = {};
		for (auto it = observed.begin(); it != observed.end(); )
		{
			identity.dwProcessId = it->first.first;
			identity.processCreateTime = it->first.second;
			if (snap.HasExited(identity))
				it = observed.erase(it);
			else
				++it;
		}
	}

	inline bool IsBurstActive(DWORD nowTick, DWORD burstUntilTick)
	{
		return burstUntilTick != 0 && static_cast<LONG>(burstUntilTick - nowTick) > 0;
	}

	// Returns 0 when no burst window is active and no young candidate is waiting
	// for its safe attach age, allowing the caller to kill the short-lived timer.
	inline DWORD NextIntervalMs(DWORD nowTick, DWORD burstUntilTick, DWORD pendingDelayMs)
	{
		DWORD interval = IsBurstActive(nowTick, burstUntilTick)
			? BurstScanIntervalMs
			: 0;
		if (pendingDelayMs > 0)
		{
			const DWORD clamped = pendingDelayMs < MinimumRetryIntervalMs
				? MinimumRetryIntervalMs
				: pendingDelayMs;
			if (!interval || clamped < interval)
				interval = clamped;
		}
		return interval;
	}
}
