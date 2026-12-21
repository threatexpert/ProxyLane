#include <winsock2.h>
#include <windows.h>
#include "../src/ProxyLane/AdminHelperProtocol.h"
#include <iostream>
#include "../src/ProxyLane/AdminHelperIo.h"

namespace
{
	int Fail(const char* message)
	{
		std::cerr << "AdminHelperTests failed: " << message << std::endl;
		return 1;
	}
}

struct TestPipe
{
	HANDLE server = INVALID_HANDLE_VALUE, client = INVALID_HANDLE_VALUE, event = nullptr;
	char name[128] = {};
	TestPipe(bool connect = true)
	{
		static DWORD serial = 0;
		sprintf_s(name, "\\\\.\\pipe\\PL-Test-Reply-%lu-%lu", GetCurrentProcessId(), ++serial);
		server = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
			PIPE_TYPE_BYTE | PIPE_WAIT, 1, 1024, 1024, 0, nullptr);
		if (server == INVALID_HANDLE_VALUE || !connect) return;
		client = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
			OPEN_EXISTING, FILE_FLAG_OVERLAPPED | AdminHelperIo::ClientSecurity, nullptr);
		event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
	}
	~TestPipe()
	{
		if (event) CloseHandle(event);
		if (client != INVALID_HANDLE_VALUE) CloseHandle(client);
		if (server != INVALID_HANDLE_VALUE) CloseHandle(server);
	}
	bool Connected() const { return client != INVALID_HANDLE_VALUE && event; }
	void HandOff(AdminHelperIo::AttachReply& reply)
	{
		reply.Take(client, event);
		client = INVALID_HANDLE_VALUE;
		event = nullptr;
	}
	bool Send(const void* bytes, DWORD size)
	{
		DWORD sent = 0;
		return WriteFile(server, bytes, size, &sent, nullptr) && sent == size;
	}
};

static bool CheckOwnerProbe()
{
	static_assert(AdminHelperIo::ClientSecurity == (SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION),
		"the metadata probe must limit impersonation");
	TestPipe pipe(false);
	if (pipe.server == INVALID_HANDLE_VALUE) return false;
	HANDLE client = AdminHelperIo::OpenForOwnerCheck(pipe.name);
	if (client == INVALID_HANDLE_VALUE) return false;
	ULONG pid = 0;
	auto query = reinterpret_cast<BOOL(WINAPI*)(HANDLE, PULONG)>(
		GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetNamedPipeServerProcessId"));
	bool ok = query && query(client, &pid) && pid == GetCurrentProcessId();
	CloseHandle(client);
	return ok;
}

static VOID CALLBACK SignalReply(PVOID context, BOOLEAN)
{
	SetEvent(static_cast<HANDLE>(context));
}

static bool CheckAttachReply()
{
	using namespace AdminHelperIo;
	// No elevation or process manipulation. Delay and split a reply across
	// the old synchronous deadline, then check an explicit denial and EOF.
	for (DWORD status : {DWORD(ERROR_SUCCESS), DWORD(ERROR_ACCESS_DENIED)})
	{
		TestPipe pipe;
		if (!pipe.Connected()) return false;
		AttachReply reply;
		pipe.HandOff(reply);
		if (reply.Poll() != AttachReply::Pending) return false;
		AdminHelperProtocol::AttachUiAccessReply message = {};
		message.win32Error = status;
		if (!pipe.Send(&message, 1) || reply.Poll(500) != AttachReply::Pending) return false;
		if (status == ERROR_SUCCESS) Sleep(1550);
		HANDLE notification = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!notification) return false;
		const bool ok = reply.Poll() == AttachReply::Pending &&
			reply.Watch(SignalReply, notification) &&
			pipe.Send(reinterpret_cast<const BYTE*>(&message) + 1, sizeof(message) - 1) &&
			WaitForSingleObject(notification, 2000) == WAIT_OBJECT_0 &&
			reply.Poll() == AttachReply::Complete && reply.value.win32Error == status;
		CloseHandle(notification);
		if (!ok) return false;
	}
	for (bool disconnect : {true, false})
	{
		TestPipe pipe;
		if (!pipe.Connected()) return false;
		AttachReply reply;
		pipe.HandOff(reply);
		if (reply.Poll() != AttachReply::Pending) return false;
		if (disconnect && (!DisconnectNamedPipe(pipe.server) || reply.Poll(500) != AttachReply::Lost))
			return false;
		// Otherwise profile stop destroys the reply while a read is pending.
	}
	{
		// A stalled helper that keeps the pipe open must time out and wake its waiter.
		TestPipe pipe;
		if (!pipe.Connected()) return false;
		AttachReply reply;
		reply.Take(pipe.client, pipe.event, 80);
		pipe.client = INVALID_HANDLE_VALUE;
		pipe.event = nullptr;
		HANDLE notification = CreateEventW(nullptr, TRUE, FALSE, nullptr);
		if (!notification) return false;
		const bool ok = reply.Poll() == AttachReply::Pending &&
			reply.Watch(SignalReply, notification) &&
			WaitForSingleObject(notification, 1000) == WAIT_OBJECT_0 &&
			reply.Poll() == AttachReply::Lost;
		CloseHandle(notification);
		if (!ok) return false;
	}
	return true;
}

static bool CheckDatagramRecovery()
{
	using namespace AdminHelperIo;
	using namespace AdminHelperProtocol;
	RelayRecovery recovery;
	if (recovery.ConfigurationFailed() != NpcapStatus::NeedsAuthorization || recovery.Pending()) return false;
	recovery.Reset(true);
	NpcapDeliverHeader header = {};
	header.dataBytes = 1;
	NpcapDeliverReply ack = {};
	{
		TestPipe pipe;
		if (!pipe.Connected()) return false;
		Exchange io(pipe.client, pipe.event, 50);
		bool submitted = io.Submit(OpNpcapDeliver, &header, sizeof(header), "a", 1);
		if (!submitted || io.Read(&ack, sizeof(ack)) ||
			recovery.Lost(submitted) != NpcapDelivery::Unconfirmed) return false;
		DWORD bytes = 0;
		if (!PeekNamedPipe(pipe.server, nullptr, 0, nullptr, &bytes, nullptr) ||
			bytes != sizeof(RequestHeader) + sizeof(header) + 1) return false;
	}
	// A later retry must use a fresh pipe. No per-packet retries, including
	// when the tick counter wraps or the first reconnect fails.
	const DWORD now = 0xfffffe00;
	if (!recovery.Due(now) || recovery.ConfigurationFailed() != NpcapStatus::RelayUnavailable ||
		recovery.Due(now + 1000) || !recovery.Due(now + 2000) ||
		recovery.ConfigurationFailed() != NpcapStatus::RelayUnavailable || recovery.Due(now + 4000))
		return false;
	TestPipe replacement;
	if (!replacement.Connected()) return false;
	recovery.Reset(true);
	if (recovery.Due(now + 10000)) return false;
	Exchange next(replacement.client, replacement.event, 500);
	ack.delivered = 1;
	ack.status = static_cast<DWORD>(NpcapStatus::Ready);
	if (!replacement.Send(&ack, sizeof(ack))) return false;
	ack = {};
	if (!next.Submit(OpNpcapDeliver, &header, sizeof(header), "b", 1) ||
		!next.Read(&ack, sizeof(ack)) || ack.Result() != NpcapDelivery::Delivered) return false;
	ack.status = static_cast<DWORD>(NpcapStatus::Failed);
	if (ack.Result() != NpcapDelivery::Unconfirmed) return false;
	ack.delivered = 0;
	if (ack.Result() != NpcapDelivery::Fallback) return false;
	Exchange expired(replacement.client, replacement.event, 0);
	const bool sent = expired.Submit(OpNpcapDeliver, &header, sizeof(header), nullptr, 0);
	return !sent && recovery.Lost(sent) == NpcapDelivery::Fallback && recovery.Pending();
}

static bool CheckPipeDeadline()
{
	// A client must recover when a helper sends a short reply and then stalls.
	TestPipe pipe;
	if (!pipe.Connected()) return false;
	DWORD sent = 0, value = 0, expected = 123;
	AdminHelperIo::Exchange io(pipe.client, pipe.event, 80);
	DWORD start = GetTickCount();
	if (!pipe.Send(&expected, 1) || io.Read(&value, sizeof(value)) || GetTickCount() - start >= 2000)
		return false;
	// A cancelled operation must not consume the next message.
	AdminHelperIo::Exchange next(pipe.client, pipe.event, 500);
	return pipe.Send(&expected, sizeof(expected)) &&
		next.Read(&value, sizeof(value)) && value == expected &&
		next.Write(&value, sizeof(value)) && ReadFile(pipe.server, &value, sizeof(value), &sent, nullptr) &&
		value == expected;
}

int AdminHelperTestsMain()
{
	using namespace AdminHelperProtocol;

	// 1. UIAccess eligibility security boundary (hardest mode: signed non-elevated UIAccess only)
	const DWORD kUiAccessRid = SECURITY_MANDATORY_MEDIUM_RID + 0x10;
	if (!IsEligibleUiAccessTarget(true, true, true, true, false, false, kUiAccessRid))
		return Fail("same-session same-user classic signed asInvoker+UIAccess target must be allowed");
	if (!IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_HIGH_RID))
		return Fail("Windows 11 MSIX non-elevated UIAccess target (elev=0, rid=0x3000) must be allowed");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, SECURITY_MANDATORY_HIGH_RID))
		return Fail("elevated UIAccess admin target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, SECURITY_MANDATORY_HIGH_RID + 0x10))
		return Fail("elevated High+0x10 UIAccess admin target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, kUiAccessRid))
		return Fail("elevated target must always be rejected even with medium+0x10 RID");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_HIGH_RID + 0x10))
		return Fail("integrity above High (0x3010) must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_SYSTEM_RID))
		return Fail("SYSTEM integrity target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, false, false, false, SECURITY_MANDATORY_MEDIUM_RID))
		return Fail("non-UIAccess medium target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, true, kUiAccessRid))
		return Fail("AppContainer target must be rejected");
	if (IsEligibleUiAccessTarget(false, true, true, true, false, false, kUiAccessRid))
		return Fail("cross-session target must be rejected");
	if (IsEligibleUiAccessTarget(true, false, true, true, false, false, kUiAccessRid))
		return Fail("different-user target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, false, true, false, false, kUiAccessRid))
		return Fail("unopened token must fail closed");

	// 2. PRC pipe name allowlist validation
	if (!IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName{12345678-1234-1234-1234-1234567890AB}"))
		return Fail("valid PRC pipe name rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName"))
		return Fail("bare prefix without instance suffix must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\OtherPipe123"))
		return Fail("non-PRC pipe prefix must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName bad space"))
		return Fail("pipe name with whitespace must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName\nnewline"))
		return Fail("pipe name with control char must be rejected");
	{
		char unterminated[32];
		std::memset(unterminated, 'A', sizeof(unterminated));
		std::memcpy(unterminated, "\\\\.\\pipe\\PRCPipeName", 20);
		if (IsValidPrcPipeName(unterminated, sizeof(unterminated)))
			return Fail("unterminated pipe buffer must be rejected");
	}

	// 3. Auto-start linkage with DirectGuard & already-elevated host
	if (!ShouldAutoStartHelper(true, false, false))
		return Fail("user-enabled helper should auto-start when non-elevated");
	if (!ShouldAutoStartHelper(false, true, false))
		return Fail("DirectGuard-enabled should auto-start helper when non-elevated");
	if (ShouldAutoStartHelper(false, false, false))
		return Fail("helper must not auto-start when both preferences are off");
	if (ShouldAutoStartHelper(true, true, true))
		return Fail("already-elevated host must not spawn separate helper");

	if (!ShouldStartBackend(ShouldAutoStartHelper(false, true, true), true, false, false, false))
		return Fail("elevated DirectGuard still needs the monitor");
	if (ShouldStartBackend(false, false, false, false, false) ||
		ShouldStartBackend(true, true, true, false, true))
		return Fail("disabled or already running backend must not start");
	for (bool guard : {false, true})
	{
		if (ShouldStartBackend(true, guard, false, true, false) ||
			!ShouldStartBackend(true, guard, false, true, true))
			return Fail("only an explicit retry can re-prompt after cancellation");
	}
	if (!CheckOwnerProbe()) return Fail("identification-only PRC pipe owner query");
	if (!CheckAttachReply()) return Fail("delayed, fragmented, disconnected or cancelled reply");
	if (!CheckDatagramRecovery()) return Fail("lost UDP acknowledgement, fallback and recovery");
	if (!CheckPipeDeadline()) return Fail("bounded partial reply and cancellation");

	// 4. Npcap relay action allowlist (never trigger interactive UAC inside elevated helper)
	if (!IsAllowedNpcapRelayAction(NpcapAction::Check) ||
		!IsAllowedNpcapRelayAction(NpcapAction::EnableIfAuthorized) ||
		!IsAllowedNpcapRelayAction(NpcapAction::Disable))
		return Fail("non-interactive Npcap relay actions should be allowed");
	if (IsAllowedNpcapRelayAction(NpcapAction::AuthorizeAndEnable) ||
		IsAllowedNpcapRelayAction(NpcapAction::AuthorizeAndCheck) ||
		IsAllowedNpcapRelayAction(NpcapAction::Inspect))
		return Fail("interactive/inspect Npcap actions should not be relayed");

	// 5. Group-scoped pipe name derivation
	if (PipeNameFromGroupName(L"Global\\ABC123.AdminHelper") != L"\\\\.\\pipe\\ProxyLane.AdminHelper.ABC123.AdminHelper")
		return Fail("Global\\ prefix was not stripped cleanly");
	if (PipeNameFromGroupName(L"LOCAL_ID.AdminHelper") != L"\\\\.\\pipe\\ProxyLane.AdminHelper.LOCAL_ID.AdminHelper")
		return Fail("unprefixed group name mismatch");

	std::cout << "Admin helper tests passed" << std::endl;
	return 0;
}
