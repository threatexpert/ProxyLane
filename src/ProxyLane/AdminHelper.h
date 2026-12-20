#pragma once

#include <windows.h>
#include <memory>
#include <string>
#include "AdminHelperProtocol.h"

namespace Guard
{
	class Group;
}

namespace AdminHelper
{
	// User-selected preference persisted in ProxyLane.ini ([options] AdminHelperEnabled).
	bool UserEnabled();
	bool SetUserEnabled(bool enabled);

	// Effective auto-start decision: true when PL is non-elevated and either
	// the user enabled Admin Helper or DirectGuard is enabled.
	bool ShouldAutoStart(bool directGuardEnabled);

	// Client API used by the non-elevated GUI host.
	// Returns true when the helper handled the request (win32Error holds the result:
	// ERROR_SUCCESS if attached, ERROR_ACCESS_DENIED if rejected by UIAccess policy).
	// Returns false when the helper is unavailable/disconnected (caller should fall back).
	bool TryAttachUiAccess(DWORD targetPid, ULONGLONG targetCreationTime, LPCSTR prcPipeName, DWORD& win32Error,
		char* detail = nullptr, size_t detailCapacity = 0);

	// Returns a process-lifetime Npcap relay backed by the elevated helper.
	INpcapUdpRelay* NpcapRelay();

	// Closes any active client pipe connection (e.g. on shutdown or config switch).
	void DisconnectClient();

	// Elevated server hosted inside Guard::ServeGroup. Stops cleanly on destruction
	// or when doneEvent is signaled.
	class Server
	{
	public:
		Server(const Guard::Group& group, HANDLE ownerProcess, DWORD ownerPid, ULONGLONG ownerCreationTime, HANDLE doneEvent);
		~Server();
		Server(const Server&) = delete;
		Server& operator=(const Server&) = delete;
	private:
		struct Impl;
		std::unique_ptr<Impl> impl;
	};
}
