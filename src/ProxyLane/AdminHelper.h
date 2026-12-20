#pragma once

#include <windows.h>
#include <memory>
#include <string>
#include "AdminHelperProtocol.h"

namespace AdminHelperIo { class AttachReply; }

namespace Guard
{
	class Group;
}

namespace AdminHelper
{
	// User-selected preference persisted in ProxyLane.ini ([options] AdminHelperEnabled).
	bool UserEnabled();
	bool Available();
	bool SetUserEnabled(bool enabled);

	// Effective auto-start decision: true when PL is non-elevated and either
	// the user enabled Admin Helper or DirectGuard is enabled.
	bool ShouldAutoStart(bool directGuardEnabled);

	// False means the request was never submitted. After submission only
	// an explicit failure reply permits fallback to the usual UAC path.
	bool TryAttachUiAccess(DWORD targetPid, ULONGLONG targetCreationTime, LPCSTR prcPipeName,
		AdminHelperIo::AttachReply& reply);

	// Returns a process-lifetime Npcap relay backed by the elevated helper.
	INpcapUdpRelay* NpcapRelay();
	bool RelayRetryDue();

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
