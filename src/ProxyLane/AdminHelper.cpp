#include "stdafx.h"
#include "AdminHelper.h"
#include "AdminHelperIo.h"
#include "ConfigStorage.h"
#include "DirectGuard.h"
#include "GuardGroup.h"
#include "../ProxyLaneHook/ElevatedLauncher.h"
#include "../ProxyLaneHook/ElevatedLaunchProtocol.h"
#include "../ProxyLaneHook/ProxyModule.h"
#include <atlbase.h>
#include <sddl.h>
#include <atomic>
#include <thread>
#include <vector>

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

namespace AdminHelper
{
namespace
{
	typedef BOOL(WINAPI* GetNamedPipeClientProcessIdFn)(HANDLE, PULONG);
	typedef BOOL(WINAPI* GetNamedPipeServerProcessIdFn)(HANDLE, PULONG);
	typedef BOOL(WINAPI* QueryFullProcessImageNameWFn)(HANDLE, DWORD, LPWSTR, PDWORD);

	struct FileIdentity
	{
		DWORD volumeSerial = 0;
		DWORD indexHigh = 0;
		DWORD indexLow = 0;
		bool valid = false;

		bool operator==(const FileIdentity& other) const
		{
			return valid && other.valid &&
				volumeSerial == other.volumeSerial &&
				indexHigh == other.indexHigh &&
				indexLow == other.indexLow;
		}
	};

	bool QueryFileIdentity(const std::wstring& path, FileIdentity& out)
	{
		out = FileIdentity();
		if (path.empty())
			return false;
		HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
			FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			nullptr, OPEN_EXISTING, 0, nullptr);
		if (file == INVALID_HANDLE_VALUE)
			return false;
		BY_HANDLE_FILE_INFORMATION info = {};
		const BOOL ok = GetFileInformationByHandle(file, &info);
		CloseHandle(file);
		if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
			return false;
		out.volumeSerial = info.dwVolumeSerialNumber;
		out.indexHigh = info.nFileIndexHigh;
		out.indexLow = info.nFileIndexLow;
		out.valid = (out.volumeSerial != 0 || out.indexHigh != 0 || out.indexLow != 0);
		return out.valid;
	}

	bool QueryProcessCreationTime(HANDLE process, ULONGLONG& out)
	{
		out = 0;
		if (!process)
			return false;
		FILETIME created = {}, exited = {}, kernel = {}, user = {};
		if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
			return false;
		out = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
		return out != 0;
	}

	bool QueryProcessImagePath(HANDLE process, std::wstring& out)
	{
		out.clear();
		HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
		auto query = k32 ? reinterpret_cast<QueryFullProcessImageNameWFn>(
			GetProcAddress(k32, "QueryFullProcessImageNameW")) : nullptr;
		if (!query)
			return false;
		std::vector<WCHAR> buf(32768);
		DWORD len = static_cast<DWORD>(buf.size());
		if (!query(process, 0, &buf[0], &len) || !len)
			return false;
		out.assign(&buf[0], len);
		return true;
	}

	bool QueryTokenUserSidString(HANDLE token, std::wstring& outSid)
	{
		outSid.clear();
		DWORD needed = 0;
		GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
		if (!needed)
			return false;
		std::vector<BYTE> buf(needed);
		if (!GetTokenInformation(token, TokenUser, &buf[0], needed, &needed))
			return false;
		LPWSTR sidText = nullptr;
		if (!ConvertSidToStringSidW(reinterpret_cast<const TOKEN_USER*>(&buf[0])->User.Sid, &sidText) || !sidText)
			return false;
		outSid = sidText;
		LocalFree(sidText);
		return !outSid.empty();
	}

	bool EnableDebugPrivilege()
	{
		HANDLE token = nullptr;
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
			return false;
		LUID luid = {};
		bool ok = false;
		if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid))
		{
			TOKEN_PRIVILEGES tp = {};
			tp.PrivilegeCount = 1;
			tp.Privileges[0].Luid = luid;
			tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
			ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE &&
				GetLastError() == ERROR_SUCCESS;
		}
		CloseHandle(token);
		return ok;
	}

	bool VerifyPrcPipeOwnedByClient(const char* pipeName, DWORD expectedClientPid)
	{
		if (!expectedClientPid || !AdminHelperProtocol::IsValidPrcPipeName(pipeName))
			return false;
		HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
		auto getServerPid = k32 ? reinterpret_cast<GetNamedPipeServerProcessIdFn>(
			GetProcAddress(k32, "GetNamedPipeServerProcessId")) : nullptr;
		if (!getServerPid)
			return false;

		HANDLE pipe = AdminHelperIo::OpenForOwnerCheck(pipeName);
		if (pipe == INVALID_HANDLE_VALUE)
			return false;
		ULONG serverPid = 0;
		const BOOL ok = getServerPid(pipe, &serverPid);
		CloseHandle(pipe);
		return ok && serverPid == expectedClientPid;
	}

	bool ReadExactOverlapped(HANDLE pipe, void* buffer, DWORD bytes, HANDLE ioEvent, HANDLE stopEvent, HANDLE doneEvent)
	{
		BYTE* out = static_cast<BYTE*>(buffer);
		DWORD remaining = bytes;
		while (remaining > 0)
		{
			ResetEvent(ioEvent);
			OVERLAPPED ov = {};
			ov.hEvent = ioEvent;
			DWORD chunk = 0;
			if (!ReadFile(pipe, out, remaining, &chunk, &ov))
			{
				const DWORD err = GetLastError();
				if (err != ERROR_IO_PENDING)
					return false;
				HANDLE waits[3];
				DWORD count = 0;
				waits[count++] = stopEvent;
				if (doneEvent) waits[count++] = doneEvent;
				const DWORD ioIndex = count;
				waits[count++] = ioEvent;
				const DWORD w = WaitForMultipleObjects(count, waits, FALSE, INFINITE);
				if (w != WAIT_OBJECT_0 + ioIndex)
				{
					CancelIo(pipe);
					GetOverlappedResult(pipe, &ov, &chunk, TRUE);
					return false;
				}
				if (!GetOverlappedResult(pipe, &ov, &chunk, FALSE))
					return false;
			}
			if (chunk == 0)
				return false;
			out += chunk;
			remaining -= chunk;
		}
		return true;
	}

	bool WriteExactOverlapped(HANDLE pipe, const void* buffer, DWORD bytes, HANDLE ioEvent, HANDLE stopEvent, HANDLE doneEvent)
	{
		const BYTE* in = static_cast<const BYTE*>(buffer);
		DWORD remaining = bytes;
		while (remaining > 0)
		{
			ResetEvent(ioEvent);
			OVERLAPPED ov = {};
			ov.hEvent = ioEvent;
			DWORD chunk = 0;
			if (!WriteFile(pipe, in, remaining, &chunk, &ov))
			{
				const DWORD err = GetLastError();
				if (err != ERROR_IO_PENDING)
					return false;
				HANDLE waits[3];
				DWORD count = 0;
				waits[count++] = stopEvent;
				if (doneEvent) waits[count++] = doneEvent;
				const DWORD ioIndex = count;
				waits[count++] = ioEvent;
				const DWORD w = WaitForMultipleObjects(count, waits, FALSE, INFINITE);
				if (w != WAIT_OBJECT_0 + ioIndex)
				{
					CancelIo(pipe);
					GetOverlappedResult(pipe, &ov, &chunk, TRUE);
					return false;
				}
				if (!GetOverlappedResult(pipe, &ov, &chunk, FALSE))
					return false;
			}
			if (chunk == 0)
				return false;
			in += chunk;
			remaining -= chunk;
		}
		return true;
	}

	class ClientState
	{
	public:
		ClientState() { InitializeCriticalSection(&m_lock); }
		~ClientState()
		{
			Disconnect();
			DeleteCriticalSection(&m_lock);
		}

		bool RetryDue() { return m_recovery.Due(GetTickCount()); }

		void Disconnect()
		{
			EnterCriticalSection(&m_lock);
			ClosePipeLocked();
			m_recovery.Reset();
			LeaveCriticalSection(&m_lock);
		}

		bool Probe()
		{
			DWORD reply = 0;
			return RoundTrip(AdminHelperProtocol::OpPing, nullptr, 0, nullptr, 0,
				&reply, sizeof(reply)) && reply == AdminHelperProtocol::Magic;
		}

		bool CallAttachUiAccess(DWORD targetPid, ULONGLONG targetCreationTime, LPCSTR prcPipeName,
			AdminHelperIo::AttachReply& reply)
		{
			if (targetPid <= 4 || !targetCreationTime || !AdminHelperProtocol::IsValidPrcPipeName(prcPipeName))
				return false;

			AdminHelperProtocol::AttachUiAccessRequest body = {};
			body.targetPid = targetPid;
			body.targetCreationTime = targetCreationTime;
			strncpy_s(body.pipeName, sizeof(body.pipeName), prcPipeName, _TRUNCATE);
			return RoundTrip(AdminHelperProtocol::OpAttachUiAccess, &body, sizeof(body),
				nullptr, 0, nullptr, 0, nullptr, &reply);
		}

		NpcapStatus CallNpcapConfigure(NpcapAction action, char* detail, size_t capacity)
		{
			if (detail && capacity) detail[0] = '\0';
			if (!AdminHelperProtocol::IsAllowedNpcapRelayAction(action))
				return NpcapStatus::NeedsAuthorization;

			AdminHelperProtocol::NpcapConfigureRequest body = {};
			body.action = static_cast<DWORD>(action);
			AdminHelperProtocol::NpcapConfigureReply reply = {};
			if (!RoundTrip(AdminHelperProtocol::OpNpcapConfigure, &body, sizeof(body), nullptr, 0, &reply, sizeof(reply)))
				return m_recovery.ConfigurationFailed();

			// A real status (including a denial) supersedes a transport error.
			m_recovery.Reset(action == NpcapAction::EnableIfAuthorized &&
				reply.status == static_cast<DWORD>(NpcapStatus::Ready));

			reply.detail[sizeof(reply.detail) - 1] = '\0';
			if (detail && capacity)
				strncpy_s(detail, capacity, reply.detail, _TRUNCATE);
			if (reply.status > static_cast<DWORD>(NpcapStatus::Failed))
				return NpcapStatus::Failed;
			return static_cast<NpcapStatus>(reply.status);
		}

		NpcapDelivery CallNpcapDeliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length,
			NpcapStatus* outStatus, char* detail, size_t capacity)
		{
			if (detail && capacity) detail[0] = '\0';
			if (length < 0 || static_cast<DWORD>(length) > AdminHelperProtocol::MaxUdpPayloadBytes)
			{
				if (outStatus) *outStatus = NpcapStatus::Ready;
				return NpcapDelivery::Fallback;
			}

			AdminHelperProtocol::NpcapDeliverHeader hdr = {};
			hdr.source = source;
			hdr.application = application;
			hdr.dataBytes = static_cast<DWORD>(length);

			AdminHelperProtocol::NpcapDeliverReply reply = {};
			bool submitted = false;
			if (!RoundTrip(AdminHelperProtocol::OpNpcapDeliver, &hdr, sizeof(hdr),
				length ? data : nullptr, static_cast<DWORD>(length), &reply, sizeof(reply), &submitted))
			{
				if (outStatus) *outStatus = NpcapStatus::RelayUnavailable;
				return m_recovery.Lost(submitted);
			}

			reply.detail[sizeof(reply.detail) - 1] = '\0';
			if (detail && capacity)
				strncpy_s(detail, capacity, reply.detail, _TRUNCATE);
			if (outStatus)
			{
				*outStatus = reply.status <= static_cast<DWORD>(NpcapStatus::Failed)
					? static_cast<NpcapStatus>(reply.status)
					: NpcapStatus::Failed;
			}
			return reply.Result();
		}

	private:
		void ClosePipeLocked()
		{
			if (m_pipe != INVALID_HANDLE_VALUE)
			{
				CloseHandle(m_pipe);
				m_pipe = INVALID_HANDLE_VALUE;
			}
			m_pipeName.clear();
		}

		bool EnsureConnectedLocked()
		{
			const DirectGuard::Status guard = DirectGuard::Read();
			if (!ShouldAutoStart(guard.enabled))
			{
				// Turning the helper off is a deliberate policy change.
				m_recovery.Reset();
				ClosePipeLocked();
				return false;
			}
			std::wstring targetPipe;
			if (!DirectGuard::HelperPipeName(targetPipe) || targetPipe.empty())
			{
				ClosePipeLocked();
				return false;
			}
			if (m_pipe != INVALID_HANDLE_VALUE && m_pipeName == targetPipe)
				return true;
			ClosePipeLocked();

			HANDLE pipe = CreateFileW(targetPipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
				nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | AdminHelperIo::ClientSecurity, nullptr);
			if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY)
			{
				if (WaitNamedPipeW(targetPipe.c_str(), 150))
				{
					pipe = CreateFileW(targetPipe.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
						nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | AdminHelperIo::ClientSecurity, nullptr);
				}
			}
			if (pipe == INVALID_HANDLE_VALUE)
				return false;

			m_pipe = pipe;
			m_pipeName = targetPipe;
			return true;
		}

		bool RoundTrip(AdminHelperProtocol::OpCode op,
			const void* head, DWORD headBytes,
			const void* extra, DWORD extraBytes,
			void* reply, DWORD replyBytes, bool* submitted = nullptr,
			AdminHelperIo::AttachReply* attach = nullptr)
		{
			struct Lock {
				CRITICAL_SECTION& cs;
				explicit Lock(CRITICAL_SECTION& value) : cs(value) { EnterCriticalSection(&cs); }
				~Lock() { LeaveCriticalSection(&cs); }
			} lock(m_lock);
			// Deliver uses only the channel established by Configure. Never
			// consult GUI settings or reopen a pipe on the UDP event thread.
			const bool datagram = op == AdminHelperProtocol::OpNpcapDeliver;
			if (datagram ? m_pipe == INVALID_HANDLE_VALUE : !EnsureConnectedLocked())
				return false;
			if (!m_io) m_io.Attach(CreateEventW(nullptr, TRUE, FALSE, nullptr));
			if (!m_io) return false;
			const DWORD timeout = datagram ? 50 : (op == AdminHelperProtocol::OpPing ? 150 : 1500);
			AdminHelperIo::Exchange io(m_pipe, m_io, timeout);
			if (op == AdminHelperProtocol::OpAttachUiAccess)
			{
				// A shared Guard can reject this instance before reading any
				// request. Confirm acceptance on this pipe before submission.
				DWORD pong = 0;
				if (!io.Submit(AdminHelperProtocol::OpPing, nullptr, 0, nullptr, 0) ||
					!io.Read(&pong, sizeof(pong)) || pong != AdminHelperProtocol::Magic)
				{
					ClosePipeLocked();
					return false;
				}
			}
			if (io.Submit(op, head, headBytes, extra, extraBytes))
			{
				if (attach)
				{
					// The submission deadline does not cover the helper's work.
					attach->Take(m_pipe, m_io.Detach());
					m_pipe = INVALID_HANDLE_VALUE;
					m_pipeName.clear();
					return true;
				}
				if (submitted) *submitted = true;
				if (io.Read(reply, replyBytes)) return true;
			}
			// Never replay a potentially delivered datagram or attach request.
			ClosePipeLocked();
			return false;
		}

		AdminHelperIo::RelayRecovery m_recovery;
		CHandle m_io;
		CRITICAL_SECTION m_lock;
		HANDLE m_pipe = INVALID_HANDLE_VALUE;
		std::wstring m_pipeName;
	};

	class HelperNpcapRelay : public INpcapUdpRelay
	{
	public:
		explicit HelperNpcapRelay(ClientState& client) : m_client(client) {}

		NpcapStatus Configure(NpcapAction action, char* detail, size_t capacity) override
		{
			return m_client.CallNpcapConfigure(action, detail, capacity);
		}

		NpcapDelivery Deliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length,
			NpcapStatus* outStatus, char* detail, size_t capacity) override
		{
			return m_client.CallNpcapDeliver(source, application, data, length, outStatus, detail, capacity);
		}

	private:
		ClientState& m_client;
	};

	ClientState& SharedClient()
	{
		static ClientState instance;
		return instance;
	}

	// A slow control request must not hold the UDP transport lock.
	ClientState& RelayClient()
	{
		static ClientState relay;
		return relay;
	}
} // namespace

bool RelayRetryDue()
{
	return RelayClient().RetryDue();
}

bool Available()
{
	return SharedClient().Probe();
}

bool UserEnabled()
{
	const CString path = ConfigStorage::Path();
	if (path.IsEmpty())
		return false;
	return GetPrivateProfileIntW(L"options", L"AdminHelperEnabled", 0, path) != 0;
}

bool SetUserEnabled(bool enabled)
{
	const CString path = ConfigStorage::Path();
	if (path.IsEmpty())
		return false;
	return ConfigStorage::WriteValue(L"options", L"AdminHelperEnabled",
		enabled ? L"1" : L"0", path) != FALSE;
}

bool ShouldAutoStart(bool directGuardEnabled)
{
	return AdminHelperProtocol::ShouldAutoStartHelper(
		UserEnabled(), directGuardEnabled, ProxyLaneIsCurrentProcessElevated() != FALSE);
}

bool TryAttachUiAccess(DWORD targetPid, ULONGLONG targetCreationTime, LPCSTR prcPipeName,
	AdminHelperIo::AttachReply& reply)
{
	return SharedClient().CallAttachUiAccess(targetPid, targetCreationTime, prcPipeName, reply);
}

INpcapUdpRelay* NpcapRelay()
{
	static HelperNpcapRelay relay(RelayClient());
	return &relay;
}

void DisconnectClient()
{
	SharedClient().Disconnect();
	RelayClient().Disconnect();
}

struct Server::Impl
{
	struct ClientWorker
	{
		std::thread thread;
		std::atomic<bool> finished{ false };
	};

	std::wstring pipeName;
	std::wstring ownerSid;
	DWORD helperSessionId = 0;
	FileIdentity ownFile;
	CHandle stopEvent;
	CHandle acceptEvent;
	HANDLE doneEvent = nullptr;
	CRITICAL_SECTION hostLock;
	CRITICAL_SECTION workersLock;
	IGlobalProxy* npcapHost = nullptr;
	std::vector<std::unique_ptr<ClientWorker> > workers;
	std::thread thread;

	Impl(const Guard::Group& group, HANDLE, DWORD, ULONGLONG, HANDLE externalDone)
		: pipeName(AdminHelperProtocol::PipeNameFromGroupName(group.Name(L"AdminHelper")))
		, ownerSid(group.Sid())
		, doneEvent(externalDone)
	{
		InitializeCriticalSection(&hostLock);
		InitializeCriticalSection(&workersLock);
		ProcessIdToSessionId(GetCurrentProcessId(), &helperSessionId);
		WCHAR selfPath[32768] = {};
		const DWORD len = GetModuleFileNameW(nullptr, selfPath, _countof(selfPath));
		if (len > 0 && len < _countof(selfPath))
			QueryFileIdentity(std::wstring(selfPath, len), ownFile);

		stopEvent.Attach(CreateEventW(nullptr, TRUE, FALSE, nullptr));
		acceptEvent.Attach(CreateEventW(nullptr, TRUE, FALSE, nullptr));
		if (!stopEvent || !acceptEvent || !ownFile.valid || ownerSid.empty())
			return;

		EnableDebugPrivilege();
		thread = std::thread([this] { Run(); });
	}

	~Impl()
	{
		if (stopEvent)
			SetEvent(stopEvent);
		if (thread.joinable())
			thread.join();
		std::vector<std::unique_ptr<ClientWorker> > remaining;
		EnterCriticalSection(&workersLock);
		remaining.swap(workers);
		LeaveCriticalSection(&workersLock);
		for (size_t i = 0; i < remaining.size(); ++i)
		{
			if (remaining[i] && remaining[i]->thread.joinable())
				remaining[i]->thread.join();
		}
		EnterCriticalSection(&hostLock);
		if (npcapHost)
		{
			char unused[8] = {};
			npcapHost->ConfigureNpcap(NpcapAction::Disable, unused, sizeof(unused));
			ReleaseGlobalProxyInstance();
			npcapHost = nullptr;
		}
		LeaveCriticalSection(&hostLock);
		DeleteCriticalSection(&workersLock);
		DeleteCriticalSection(&hostLock);
	}

	void ReapFinishedWorkers()
	{
		std::vector<std::unique_ptr<ClientWorker> > done;
		EnterCriticalSection(&workersLock);
		for (auto it = workers.begin(); it != workers.end(); )
		{
			if (*it && (*it)->finished.load())
			{
				done.push_back(std::move(*it));
				it = workers.erase(it);
			}
			else
			{
				++it;
			}
		}
		LeaveCriticalSection(&workersLock);
		for (size_t i = 0; i < done.size(); ++i)
		{
			if (done[i] && done[i]->thread.joinable())
				done[i]->thread.join();
		}
	}

	bool Stopping() const
	{
		if (stopEvent && WaitForSingleObject(stopEvent, 0) == WAIT_OBJECT_0)
			return true;
		if (doneEvent && WaitForSingleObject(doneEvent, 0) == WAIT_OBJECT_0)
			return true;
		return false;
	}

	HANDLE CreatePipeInstance() const
	{
		const std::wstring sddl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;" + ownerSid + L")S:(ML;;NW;;;ME)";
		PSECURITY_DESCRIPTOR sd = nullptr;
		if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
			return INVALID_HANDLE_VALUE;
		SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
		const DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
		DWORD pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
		const DWORD kMaxInstances = 16;
		HANDLE pipe = CreateNamedPipeW(pipeName.c_str(), openMode, pipeMode,
			kMaxInstances, 128 * 1024, 128 * 1024, 0, &sa);
		if (pipe == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER)
		{
			pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT;
			pipe = CreateNamedPipeW(pipeName.c_str(), openMode, pipeMode, kMaxInstances, 128 * 1024, 128 * 1024, 0, &sa);
		}
		LocalFree(sd);
		return pipe;
	}

	bool AuthenticateClient(HANDLE pipe, DWORD& clientPidOut)
	{
		clientPidOut = 0;
		HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
		auto getClientPid = k32 ? reinterpret_cast<GetNamedPipeClientProcessIdFn>(
			GetProcAddress(k32, "GetNamedPipeClientProcessId")) : nullptr;
		if (!getClientPid)
			return false;

		ULONG clientPid = 0;
		if (!getClientPid(pipe, &clientPid) || clientPid <= 4)
			return false;

		DWORD clientSession = 0;
		if (!ProcessIdToSessionId(clientPid, &clientSession) || clientSession != helperSessionId)
			return false;

		HANDLE proc = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */ | SYNCHRONIZE, FALSE, clientPid);
		if (!proc)
			return false;
		CHandle guardProc(proc);

		ULONGLONG clientCreation = 0;
		if (!QueryProcessCreationTime(proc, clientCreation))
			return false;

		HANDLE token = nullptr;
		if (!OpenProcessToken(proc, TOKEN_QUERY, &token))
			return false;
		std::wstring clientSid;
		const bool gotSid = QueryTokenUserSidString(token, clientSid);
		CloseHandle(token);
		if (!gotSid || _wcsicmp(clientSid.c_str(), ownerSid.c_str()) != 0)
			return false;

		std::wstring clientImage;
		FileIdentity clientFile;
		if (!QueryProcessImagePath(proc, clientImage) || !QueryFileIdentity(clientImage, clientFile))
			return false;
		if (!(clientFile == ownFile))
			return false;

		clientPidOut = clientPid;
		return true;
	}

	DWORD HandleAttachUiAccess(DWORD authenticatedClientPid, const AdminHelperProtocol::AttachUiAccessRequest& req,
		char* detail, size_t detailCapacity)
	{
		if (detail && detailCapacity) detail[0] = '\0';
		auto setDetail = [&](const char* text) {
			if (detail && detailCapacity) strncpy_s(detail, detailCapacity, text, _TRUNCATE);
		};
		if (req.targetPid <= 4 || !req.targetCreationTime ||
			!AdminHelperProtocol::IsValidPrcPipeName(req.pipeName, sizeof(req.pipeName)))
		{
			setDetail("invalid-param");
			return ERROR_INVALID_PARAMETER;
		}

		// Verify the requested PRC pipe is actually served by the authenticated PL client.
		if (!VerifyPrcPipeOwnedByClient(req.pipeName, authenticatedClientPid))
		{
			setDetail("prc-pipe-owner-mismatch");
			return ERROR_ACCESS_DENIED;
		}

		DWORD targetSession = 0;
		const bool sameSession = ProcessIdToSessionId(req.targetPid, &targetSession) &&
			targetSession == helperSessionId;

		HANDLE queryProc = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */ | SYNCHRONIZE,
			FALSE, req.targetPid);
		if (!queryProc)
		{
			setDetail("open-query-failed");
			return GetLastError() ? GetLastError() : ERROR_ACCESS_DENIED;
		}
		CHandle guardQuery(queryProc);

		ULONGLONG actualCreation = 0;
		if (!QueryProcessCreationTime(queryProc, actualCreation) ||
			actualCreation != req.targetCreationTime ||
			WaitForSingleObject(queryProc, 0) != WAIT_TIMEOUT)
		{
			setDetail("target-exited");
			return ERROR_NOT_FOUND;
		}

		HANDLE token = nullptr;
		const bool tokenOpened = OpenProcessToken(queryProc, TOKEN_QUERY, &token) != FALSE;
		bool sameUserSid = false;
		bool uiAccess = false;
		bool elevated = false;
		bool isAppContainer = false;
		DWORD integrityRid = SECURITY_MANDATORY_SYSTEM_RID;

		if (tokenOpened)
		{
			std::wstring targetSid;
			sameUserSid = QueryTokenUserSidString(token, targetSid) &&
				_wcsicmp(targetSid.c_str(), ownerSid.c_str()) == 0;

			DWORD returned = 0;
			DWORD uiAccessVal = 0;
			if (GetTokenInformation(token, TokenUIAccess, &uiAccessVal, sizeof(uiAccessVal), &returned))
				uiAccess = uiAccessVal != 0;

			TOKEN_ELEVATION elev = {};
			if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &returned))
				elevated = elev.TokenIsElevated != 0;

			DWORD appContainerVal = 0;
			if (GetTokenInformation(token, static_cast<TOKEN_INFORMATION_CLASS>(29 /* TokenIsAppContainer */),
				&appContainerVal, sizeof(appContainerVal), &returned))
			{
				isAppContainer = appContainerVal != 0;
			}

			DWORD labelBytes = 0;
			GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &labelBytes);
			if (labelBytes > 0)
			{
				std::vector<BYTE> labelBuf(labelBytes);
				if (GetTokenInformation(token, TokenIntegrityLevel, &labelBuf[0], labelBytes, &labelBytes))
				{
					const TOKEN_MANDATORY_LABEL* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(&labelBuf[0]);
					if (label->Label.Sid)
					{
						const PUCHAR subCount = GetSidSubAuthorityCount(label->Label.Sid);
						if (subCount && *subCount > 0)
							integrityRid = *GetSidSubAuthority(label->Label.Sid, static_cast<DWORD>(*subCount - 1));
					}
				}
			}
			CloseHandle(token);
		}

		if (!AdminHelperProtocol::IsEligibleUiAccessTarget(
			sameSession, sameUserSid, tokenOpened, uiAccess, elevated, isAppContainer, integrityRid))
		{
			if (detail && detailCapacity)
			{
				_snprintf_s(detail, detailCapacity, _TRUNCATE,
					"policy-denied(sess=%d,sid=%d,tok=%d,uia=%d,elev=%d,ac=%d,rid=0x%lX)",
					sameSession ? 1 : 0, sameUserSid ? 1 : 0, tokenOpened ? 1 : 0,
					uiAccess ? 1 : 0, elevated ? 1 : 0, isAppContainer ? 1 : 0, integrityRid);
			}
			return ERROR_ACCESS_DENIED;
		}

#if defined(_M_ARM64) && !defined(_M_ARM64EC)
		const DWORD attachAccess = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
			PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | SYNCHRONIZE;
#else
		const DWORD attachAccess = PROCESS_ALL_ACCESS;
#endif
		HANDLE attachProc = OpenProcess(attachAccess, FALSE, req.targetPid);
		if (!attachProc)
		{
			setDetail("open-attach-failed");
			return GetLastError() ? GetLastError() : ERROR_ACCESS_DENIED;
		}
		CHandle guardAttach(attachProc);

		ULONGLONG confirmCreation = 0;
		if (!QueryProcessCreationTime(attachProc, confirmCreation) ||
			confirmCreation != req.targetCreationTime ||
			WaitForSingleObject(attachProc, 0) != WAIT_TIMEOUT)
		{
			setDetail("target-exited-before-inject");
			return ERROR_NOT_FOUND;
		}

		if (!gp_InjectRunningProcess(attachProc, req.targetPid, req.pipeName))
		{
			const DWORD err = GetLastError();
			setDetail("inject-failed");
			return err ? err : ERROR_DLL_INIT_FAILED;
		}
		setDetail("ok");
		return ERROR_SUCCESS;
	}

	IGlobalProxy* EnsureNpcapHost()
	{
		EnterCriticalSection(&hostLock);
		if (!npcapHost)
			npcapHost = GetGlobalProxyInstance();
		IGlobalProxy* host = npcapHost;
		LeaveCriticalSection(&hostLock);
		return host;
	}

	void ServeClient(HANDLE pipe, DWORD clientPid, HANDLE workerIoEvent)
	{
		std::vector<BYTE> payload;
		while (!Stopping())
		{
			AdminHelperProtocol::RequestHeader hdr = {};
			if (!ReadExactOverlapped(pipe, &hdr, sizeof(hdr), workerIoEvent, stopEvent, doneEvent))
				break;
			if (hdr.magic != AdminHelperProtocol::Magic || hdr.version != AdminHelperProtocol::Version)
				break;

			if (hdr.op == AdminHelperProtocol::OpPing)
			{
				if (hdr.payloadBytes) break;
				const DWORD reply = AdminHelperProtocol::Magic;
				if (!WriteExactOverlapped(pipe, &reply, sizeof(reply), workerIoEvent, stopEvent, doneEvent))
					break;
			}
			else if (hdr.op == AdminHelperProtocol::OpAttachUiAccess)
			{
				if (hdr.payloadBytes != sizeof(AdminHelperProtocol::AttachUiAccessRequest))
					break;
				AdminHelperProtocol::AttachUiAccessRequest req = {};
				if (!ReadExactOverlapped(pipe, &req, sizeof(req), workerIoEvent, stopEvent, doneEvent))
					break;
				AdminHelperProtocol::AttachUiAccessReply reply = {};
				reply.win32Error = HandleAttachUiAccess(clientPid, req, reply.detail, sizeof(reply.detail));
				if (!WriteExactOverlapped(pipe, &reply, sizeof(reply), workerIoEvent, stopEvent, doneEvent))
					break;
			}
			else if (hdr.op == AdminHelperProtocol::OpNpcapConfigure)
			{
				if (hdr.payloadBytes != sizeof(AdminHelperProtocol::NpcapConfigureRequest))
					break;
				AdminHelperProtocol::NpcapConfigureRequest req = {};
				if (!ReadExactOverlapped(pipe, &req, sizeof(req), workerIoEvent, stopEvent, doneEvent))
					break;
				AdminHelperProtocol::NpcapConfigureReply reply = {};
				const NpcapAction action = static_cast<NpcapAction>(req.action);
				if (!AdminHelperProtocol::IsAllowedNpcapRelayAction(action))
				{
					reply.status = static_cast<DWORD>(NpcapStatus::Denied);
				}
				else if (IGlobalProxy* host = EnsureNpcapHost())
				{
					reply.status = static_cast<DWORD>(
						host->ConfigureNpcap(action, reply.detail, sizeof(reply.detail)));
				}
				else
				{
					reply.status = static_cast<DWORD>(NpcapStatus::Failed);
				}
				if (!WriteExactOverlapped(pipe, &reply, sizeof(reply), workerIoEvent, stopEvent, doneEvent))
					break;
			}
			else if (hdr.op == AdminHelperProtocol::OpNpcapDeliver)
			{
				if (hdr.payloadBytes < sizeof(AdminHelperProtocol::NpcapDeliverHeader) ||
					hdr.payloadBytes > sizeof(AdminHelperProtocol::NpcapDeliverHeader) + AdminHelperProtocol::MaxUdpPayloadBytes)
				{
					break;
				}
				AdminHelperProtocol::NpcapDeliverHeader reqHdr = {};
				if (!ReadExactOverlapped(pipe, &reqHdr, sizeof(reqHdr), workerIoEvent, stopEvent, doneEvent))
					break;
				if (reqHdr.dataBytes != hdr.payloadBytes - sizeof(reqHdr) ||
					reqHdr.dataBytes > AdminHelperProtocol::MaxUdpPayloadBytes)
				{
					break;
				}
				if (reqHdr.dataBytes > 0)
				{
					payload.resize(reqHdr.dataBytes);
					if (!ReadExactOverlapped(pipe, &payload[0], reqHdr.dataBytes, workerIoEvent, stopEvent, doneEvent))
						break;
				}
				AdminHelperProtocol::NpcapDeliverReply reply = {};
				NpcapStatus status = NpcapStatus::Failed;
				if (IGlobalProxy* host = EnsureNpcapHost())
				{
					const BOOL ok = host->DeliverNpcapUdp(
						&reqHdr.source, &reqHdr.application,
						reqHdr.dataBytes ? reinterpret_cast<const char*>(&payload[0]) : "",
						static_cast<int>(reqHdr.dataBytes),
						&status, reply.detail, sizeof(reply.detail));
					reply.delivered = ok ? 1 : 0;
					reply.status = static_cast<DWORD>(status);
				}
				else
				{
					reply.delivered = 0;
					reply.status = static_cast<DWORD>(NpcapStatus::Failed);
				}
				if (!WriteExactOverlapped(pipe, &reply, sizeof(reply), workerIoEvent, stopEvent, doneEvent))
					break;
			}
			else
			{
				break;
			}
		}
	}

	void Run()
	{
		while (!Stopping())
		{
			ReapFinishedWorkers();

			HANDLE pipe = CreatePipeInstance();
			if (pipe == INVALID_HANDLE_VALUE)
			{
				HANDLE waits[2];
				DWORD waitCount = 0;
				waits[waitCount++] = stopEvent;
				if (doneEvent) waits[waitCount++] = doneEvent;
				WaitForMultipleObjects(waitCount, waits, FALSE, 100);
				continue;
			}

			ResetEvent(acceptEvent);
			OVERLAPPED ov = {};
			ov.hEvent = acceptEvent;
			BOOL connected = ConnectNamedPipe(pipe, &ov);
			if (!connected)
			{
				const DWORD err = GetLastError();
				if (err == ERROR_PIPE_CONNECTED)
				{
					connected = TRUE;
				}
				else if (err == ERROR_IO_PENDING)
				{
					HANDLE waits[3];
					DWORD waitCount = 0;
					waits[waitCount++] = stopEvent;
					if (doneEvent) waits[waitCount++] = doneEvent;
					const DWORD ioIndex = waitCount;
					waits[waitCount++] = acceptEvent;
					const DWORD w = WaitForMultipleObjects(waitCount, waits, FALSE, INFINITE);
					if (w != WAIT_OBJECT_0 + ioIndex)
					{
						CancelIo(pipe);
						DWORD ignored = 0;
						GetOverlappedResult(pipe, &ov, &ignored, TRUE);
						CloseHandle(pipe);
						break;
					}
					DWORD ignored = 0;
					connected = GetOverlappedResult(pipe, &ov, &ignored, FALSE);
				}
			}
			if (!connected || Stopping())
			{
				CloseHandle(pipe);
				if (Stopping())
					break;
				continue;
			}

			DWORD clientPid = 0;
			if (!AuthenticateClient(pipe, clientPid))
			{
				DisconnectNamedPipe(pipe);
				CloseHandle(pipe);
				continue;
			}

			std::unique_ptr<ClientWorker> worker(new ClientWorker());
			ClientWorker* rawWorker = worker.get();
			try
			{
				rawWorker->thread = std::thread([this, pipe, clientPid, rawWorker] {
					CHandle workerIo(CreateEventW(nullptr, TRUE, FALSE, nullptr));
					if (workerIo)
						ServeClient(pipe, clientPid, workerIo);
					DisconnectNamedPipe(pipe);
					CloseHandle(pipe);
					rawWorker->finished.store(true);
				});
				EnterCriticalSection(&workersLock);
				workers.push_back(std::move(worker));
				LeaveCriticalSection(&workersLock);
			}
			catch (...)
			{
				DisconnectNamedPipe(pipe);
				CloseHandle(pipe);
			}
		}
	}
};

Server::Server(const Guard::Group& group, HANDLE ownerProcess, DWORD ownerPid, ULONGLONG ownerCreationTime, HANDLE doneEvent)
	: impl(new Impl(group, ownerProcess, ownerPid, ownerCreationTime, doneEvent))
{
}

Server::~Server() = default;

} // namespace AdminHelper
