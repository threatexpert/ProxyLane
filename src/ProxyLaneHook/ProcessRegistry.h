#pragma once
#include "ProcessIdentity.h"
#include <map>
#include <wchar.h>

class CProcessRegistry : public IProxyProcessRegistry
{
public:
	CProcessRegistry() { InitializeCriticalSection(&m_lock); }
	~CProcessRegistry() { DeleteCriticalSection(&m_lock); }

	BOOL Register(const HookProcessIdentityInfo* identity) override
	{
		if (!identity || !identity->dwProcessId || !identity->processCreateTime ||
			!identity->szAppPath[0]) return FALSE;
		ScopedLock lock(m_lock);
		HookProcessIdentityInfo& entry = m_processes[identity->dwProcessId];
		if (entry.processCreateTime > identity->processCreateTime) return FALSE;
		if (entry.processCreateTime != identity->processCreateTime)
		{
			ZeroMemory(&entry, sizeof(entry));
			entry.dwProcessId = identity->dwProcessId;
			entry.processCreateTime = identity->processCreateTime;
		}
		// A late path report must not erase a final Hook result.
		wcsncpy_s(entry.szAppPath, MAX_PATH, identity->szAppPath, MAX_PATH - 1);
		entry.szAppPath[MAX_PATH - 1] = L'\0';
		return TRUE;
	}

	BOOL Update(DWORD pid, ULONGLONG creationTime, DWORD error) override
	{
		if (!pid || !creationTime) return FALSE;
		ScopedLock lock(m_lock);
		HookProcessIdentityInfo& entry = m_processes[pid];
		if (entry.processCreateTime > creationTime) return FALSE;
		if (entry.processCreateTime != creationTime)
		{
			ZeroMemory(&entry, sizeof(entry));
			entry.dwProcessId = pid;
			entry.processCreateTime = creationTime;
		}
		// A failed retry does not remove an already installed remote Hook.
		if (entry.hookState != PROCESS_HOOK_STATE_SUCCEEDED)
		{
			entry.hookState = error ? PROCESS_HOOK_STATE_FAILED : PROCESS_HOOK_STATE_SUCCEEDED;
			entry.hookError = error;
		}
		return TRUE;
	}

	BOOL Get(DWORD pid, ULONGLONG creationTime, HookProcessIdentityInfo* identity) override
	{
		if (!pid || !identity) return FALSE;
		ScopedLock lock(m_lock);
		Records::const_iterator it = m_processes.find(pid);
		if (it == m_processes.end() ||
			(creationTime && it->second.processCreateTime != creationTime)) return FALSE;
		*identity = it->second;
		return TRUE;
	}

	void PruneExited() override
	{
		Records snapshot;
		LateAttached lateSnapshot;
		ChildOwnershipMap childSnapshot;
		{
			ScopedLock lock(m_lock);
			snapshot = m_processes;
			lateSnapshot = m_lateAttached;
			childSnapshot = m_childOwnership;
		}
		if (snapshot.empty() && lateSnapshot.empty() && childSnapshot.empty()) return;
		ProxyProcessIdentity::Snapshot processes;
		if (!ProxyProcessIdentity::QuerySnapshot(processes)) return;
		for (Records::const_iterator it = snapshot.begin(); it != snapshot.end(); ++it)
		{
			if (!processes.HasExited(it->second)) continue;
			ScopedLock lock(m_lock);
			Records::iterator current = m_processes.find(it->first);
			// A concurrent registration of a reused PID must survive this scan.
			if (current != m_processes.end() &&
				current->second.processCreateTime == it->second.processCreateTime)
				m_processes.erase(current);
		}
		for (LateAttached::const_iterator it = lateSnapshot.begin(); it != lateSnapshot.end(); ++it)
		{
			HookProcessIdentityInfo id = {};
			id.dwProcessId = it->first;
			id.processCreateTime = it->second;
			if (!processes.HasExited(id)) continue;
			ScopedLock lock(m_lock);
			LateAttached::iterator current = m_lateAttached.find(it->first);
			if (current != m_lateAttached.end() && current->second == it->second)
				m_lateAttached.erase(current);
		}
		for (ChildOwnershipMap::const_iterator it = childSnapshot.begin(); it != childSnapshot.end(); ++it)
		{
			HookProcessIdentityInfo id = {};
			id.dwProcessId = it->first;
			id.processCreateTime = it->second.creationTime;
			if (!processes.HasExited(id)) continue;
			ScopedLock lock(m_lock);
			ChildOwnershipMap::iterator current = m_childOwnership.find(it->first);
			if (current != m_childOwnership.end() &&
				current->second.creationTime == it->second.creationTime)
				m_childOwnership.erase(current);
		}
	}

	DWORD SnapshotHooked(HookProcessIdentityInfo* identities, DWORD capacity) override
	{
		ScopedLock lock(m_lock);
		DWORD count = 0;
		for (Records::const_iterator it = m_processes.begin(); it != m_processes.end(); ++it)
			if (it->second.hookState == PROCESS_HOOK_STATE_SUCCEEDED) ++count;
		if (!identities || capacity < count) return count;
		DWORD index = 0;
		for (Records::const_iterator it = m_processes.begin(); it != m_processes.end(); ++it)
			if (it->second.hookState == PROCESS_HOOK_STATE_SUCCEEDED)
				identities[index++] = it->second;
		return count;
	}

	void MarkLateAttached(DWORD pid, ULONGLONG creationTime) override
	{
		if (!pid || !creationTime) return;
		ScopedLock lock(m_lock);
		ULONGLONG& existing = m_lateAttached[pid];
		if (existing <= creationTime)
			existing = creationTime;
	}

	BOOL IsLateAttached(DWORD pid, ULONGLONG creationTime) override
	{
		if (!pid) return FALSE;
		ScopedLock lock(m_lock);
		LateAttached::const_iterator it = m_lateAttached.find(pid);
		if (it == m_lateAttached.end()) return FALSE;
		if (creationTime)
			return it->second == creationTime;
		Records::const_iterator rec = m_processes.find(pid);
		return rec != m_processes.end() && rec->second.processCreateTime == it->second;
	}

	void MarkParentManagedChild(DWORD pid, ULONGLONG creationTime) override
	{
		if (!pid || !creationTime) return;
		ScopedLock lock(m_lock);
		ChildOwnership& entry = m_childOwnership[pid];
		if (entry.creationTime > creationTime) return;
		entry.creationTime = creationTime;
		entry.state = PROCESS_CHILD_STATE_PARENT_MANAGED;
	}

	BOOL TryClaimAutoAttachChild(DWORD pid, ULONGLONG creationTime) override
	{
		if (!pid || !creationTime) return FALSE;
		ScopedLock lock(m_lock);
		Records::const_iterator existingProc = m_processes.find(pid);
		if (existingProc != m_processes.end() &&
			existingProc->second.processCreateTime >= creationTime)
			return FALSE;
		ChildOwnershipMap::const_iterator existingOwner = m_childOwnership.find(pid);
		if (existingOwner != m_childOwnership.end() &&
			existingOwner->second.creationTime >= creationTime &&
			existingOwner->second.state != PROCESS_CHILD_STATE_NONE)
			return FALSE;
		ChildOwnership& entry = m_childOwnership[pid];
		entry.creationTime = creationTime;
		entry.state = PROCESS_CHILD_STATE_AUTO_CLAIMED;
		return TRUE;
	}

private:
	struct ChildOwnership
	{
		ULONGLONG creationTime;
		DWORD state;
	};
	typedef std::map<DWORD, HookProcessIdentityInfo> Records;
	typedef std::map<DWORD, ULONGLONG> LateAttached;
	typedef std::map<DWORD, ChildOwnership> ChildOwnershipMap;
	class ScopedLock
	{
	public:
		explicit ScopedLock(CRITICAL_SECTION& lock) : m_lock(lock) { EnterCriticalSection(&m_lock); }
		~ScopedLock() { LeaveCriticalSection(&m_lock); }
	private:
		CRITICAL_SECTION& m_lock;
	};
	CProcessRegistry(const CProcessRegistry&);
	CProcessRegistry& operator=(const CProcessRegistry&);
	CRITICAL_SECTION m_lock;
	Records m_processes;
	LateAttached m_lateAttached;
	ChildOwnershipMap m_childOwnership;
};
