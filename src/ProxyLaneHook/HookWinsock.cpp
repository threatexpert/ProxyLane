/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/

#include "stdafx.h"
#include "ShellLaunchHooks.h"
#include "ShellLaunchDiagnostics.h"
#include "ShellTarget.h"
#include "ShellUiAccess.h"
#include "BrowserQuicPolicy.h"
#include "HookWinsock.h"
#include "LibraryLoaderHook.h"
#include "ProcessArchitecture.h"
#include <psapi.h>
#include <ipexport.h>
#include "GlobalProxy.h"
#include "token.h"
#include "ElevatedLauncher.h"
#include "UdpPayloadPolicy.h"
#include "UdpAssociationPolicy.h"
#include "Ipv6BlockPolicy.h"
#include "DnsAddressFamilyPolicy.h"
#include "DnsNamePolicy.h"
#include "DnsQueryPolicy.h"
#include "DeferredMitigationPolicy.h"
#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#pragma comment(lib,"psapi.lib")
#pragma comment(lib,"ws2_32.lib")

CHookWinsock *g_pHookWinsock = NULL;

static BOOL IsWSABufferPayloadAllowed(LPWSABUF buffers, DWORD bufferCount,
	size_t maxPayload)
{
	if (!buffers && bufferCount)
		return TRUE; // Let Winsock report the invalid pointer.
	size_t total = 0;
	for (DWORD i = 0; i < bufferCount; ++i)
	{
		if (buffers[i].len > maxPayload - min(total, maxPayload))
			return FALSE;
		total += buffers[i].len;
	}
	return total <= maxPayload;
}

static DWORD GetWSABufferPayloadLength(LPWSABUF buffers, DWORD bufferCount)
{
	DWORD total = 0;
	for (DWORD i = 0; i < bufferCount; ++i)
		total += buffers[i].len;
	return total;
}

static BOOL NormalizeSocketAddress(const SOCKADDR *address, int addressLength,
	_SockAddr *normalized)
{
	if (!address || !normalized)
		return FALSE;
	ZeroMemory(normalized, sizeof(*normalized));
	if (address->sa_family == AF_INET &&
		addressLength >= (int)sizeof(SOCKADDR_IN))
	{
		*normalized = *address;
		return TRUE;
	}
	if (address->sa_family != AF_INET6 ||
		addressLength < (int)sizeof(SOCKADDR_IN6))
		return FALSE;
	const SOCKADDR_IN6 *address6 = reinterpret_cast<const SOCKADDR_IN6 *>(address);
	if (!IN6_IS_ADDR_V4MAPPED(&address6->sin6_addr))
		return normalized->Set(address, addressLength);
	normalized->sa_family = AF_INET;
	DWORD ipv4 = 0;
	memcpy(&ipv4, &address6->sin6_addr.u.Byte[12], sizeof(ipv4));
	normalized->SetIPLong(ipv4);
	normalized->SetPort(ntohs(address6->sin6_port));
	return TRUE;
}

BOOL CHookWinsock::ShouldHandleUdpDestination(const SOCKADDR* destination, int length)
{
	if (m_psi.bHookUDP)
		return TRUE;
	_SockAddr address;
	return NormalizeSocketAddress(destination, length, &address) &&
		(IsDohDnsDestination(address) || IsFakeIpDnsDestination(address));
}

BOOL CHookWinsock::IsUdpLoopbackDestination(SOCKET socketHandle,
	const SOCKADDR *destination, int destinationLength)
{
	_SockAddr normalized;
	if (destination)
		return NormalizeSocketAddress(destination, destinationLength,
			&normalized) && IsUnreservedLoopback(normalized);

	SOCKADDR_STORAGE peer;
	ZeroMemory(&peer, sizeof(peer));
	int peerLength = sizeof(peer);
	if (::getpeername(socketHandle, reinterpret_cast<SOCKADDR *>(&peer),
		&peerLength) == SOCKET_ERROR)
		return FALSE;
	return NormalizeSocketAddress(reinterpret_cast<SOCKADDR *>(&peer),
		peerLength, &normalized) && IsUnreservedLoopback(normalized);
}

static BOOL GetSocketDestination(SOCKET socketHandle,
	const SOCKADDR *destination, int destinationLength, _SockAddr *normalized)
{
	if (!normalized)
		return FALSE;
	if (destination)
	{
		if (!NormalizeSocketAddress(destination, destinationLength, normalized))
			return FALSE;
	}
	else
	{
		SOCKADDR_STORAGE peer;
		ZeroMemory(&peer, sizeof(peer));
		int peerLength = sizeof(peer);
		if (::getpeername(socketHandle, reinterpret_cast<SOCKADDR *>(&peer),
			&peerLength) == SOCKET_ERROR ||
			!NormalizeSocketAddress(reinterpret_cast<SOCKADDR *>(&peer),
				peerLength, normalized))
		{
			return FALSE;
		}
	}
	return TRUE;
}

static BOOL IsBlockedIPv6Destination(SOCKET socketHandle,
	const SOCKADDR *destination, int destinationLength,
	_SockAddr *blockedDestination = NULL)
{
	_SockAddr normalized;
	if (!GetSocketDestination(socketHandle, destination, destinationLength,
		&normalized))
	{
		return FALSE;
	}
	// IPv4-mapped IPv6 addresses are normalized to AF_INET above and remain
	// usable. Local IPv6 IPC must also keep working when external IPv6 is
	// disabled for an injected process.
	if (!Ipv6BlockPolicy::ShouldBlock(normalized))
		return FALSE;
	if (blockedDestination)
		*blockedDestination = normalized;
	return TRUE;
}

static BOOL IsMdnsDestination(const SOCKADDR *destination,
	int destinationLength)
{
	_SockAddr normalized;
	if (!NormalizeSocketAddress(destination, destinationLength, &normalized))
		return FALSE;
	return UdpAssociationPolicy::IsMdnsDestination(
		normalized.sa_family,
		normalized.GetdwIP(),
		normalized.IsIPv6() && normalized.GetAddr6()
			? normalized.GetAddr6()->u.Byte : NULL,
		normalized.GetPort());
}

static BOOL GetSocketEndpoint(SOCKET socketHandle, int destinationFamily,
	_SockAddr *endpoint)
{
	if (!endpoint)
		return FALSE;
	SOCKADDR_STORAGE storage;
	ZeroMemory(&storage, sizeof(storage));
	int storageLength = sizeof(storage);
	if (getsockname(socketHandle, reinterpret_cast<SOCKADDR *>(&storage),
		&storageLength) == SOCKET_ERROR)
		return FALSE;
	if (storage.ss_family == AF_INET)
		return NormalizeSocketAddress(reinterpret_cast<SOCKADDR *>(&storage),
			storageLength, endpoint);
	if (storage.ss_family != AF_INET6)
		return FALSE;
	const SOCKADDR_IN6 *endpoint6 = reinterpret_cast<const SOCKADDR_IN6 *>(&storage);
	if (destinationFamily == AF_INET6 &&
		!IN6_IS_ADDR_V4MAPPED(&endpoint6->sin6_addr))
		return endpoint->Set(reinterpret_cast<const SOCKADDR *>(&storage),
			storageLength);
	if (!IN6_IS_ADDR_UNSPECIFIED(&endpoint6->sin6_addr) &&
		!IN6_IS_ADDR_V4MAPPED(&endpoint6->sin6_addr))
		return FALSE;
	ZeroMemory(endpoint, sizeof(*endpoint));
	endpoint->sa_family = AF_INET;
	if (IN6_IS_ADDR_V4MAPPED(&endpoint6->sin6_addr))
	{
		DWORD ipv4 = 0;
		memcpy(&ipv4, &endpoint6->sin6_addr.u.Byte[12], sizeof(ipv4));
		endpoint->SetIPLong(ipv4);
	}
	endpoint->SetPort(ntohs(endpoint6->sin6_port));
	return TRUE;
}

static BOOL EnsureSocketBound(SOCKET socketHandle, const SOCKADDR *address)
{
	SOCKADDR_STORAGE storage;
	int storageLength = sizeof(storage);
	if (getsockname(socketHandle, reinterpret_cast<SOCKADDR *>(&storage),
		&storageLength) == 0)
		return TRUE;
	if (WSAGetLastError() != WSAEINVAL || !address)
		return FALSE;
	ZeroMemory(&storage, sizeof(storage));
	if (address->sa_family == AF_INET6)
	{
		SOCKADDR_IN6 *local6 = reinterpret_cast<SOCKADDR_IN6 *>(&storage);
		local6->sin6_family = AF_INET6;
		return bind(socketHandle, reinterpret_cast<SOCKADDR *>(local6),
			sizeof(*local6)) == 0;
	}
	SOCKADDR_IN *local4 = reinterpret_cast<SOCKADDR_IN *>(&storage);
	local4->sin_family = AF_INET;
	return bind(socketHandle, reinterpret_cast<SOCKADDR *>(local4),
		sizeof(*local4)) == 0;
}

static const SOCKADDR *MakeSocketAddress(const SOCKADDR *original,
	_SockAddr &redirectedAddress, SOCKADDR_STORAGE *storage, int *addressLength)
{
	if (!original || original->sa_family == redirectedAddress.sa_family)
	{
		*addressLength = redirectedAddress.Size();
		return &redirectedAddress;
	}
	if (original->sa_family != AF_INET6 || !redirectedAddress.IsIPv4())
		return NULL;
	ZeroMemory(storage, sizeof(*storage));
	SOCKADDR_IN6 *mapped = reinterpret_cast<SOCKADDR_IN6 *>(storage);
	mapped->sin6_family = AF_INET6;
	mapped->sin6_port = htons(redirectedAddress.GetPort());
	mapped->sin6_addr.u.Byte[10] = 0xff;
	mapped->sin6_addr.u.Byte[11] = 0xff;
	DWORD address = redirectedAddress.GetdwIP();
	memcpy(&mapped->sin6_addr.u.Byte[12], &address, sizeof(address));
	*addressLength = sizeof(*mapped);
	return reinterpret_cast<SOCKADDR *>(mapped);
}

static void SetLoopbackAddress(_SockAddr *address, int family)
{
	if (!address)
		return;
	address->Clear();
	address->sa_family = (ADDRESS_FAMILY)family;
	if (family == AF_INET6)
		reinterpret_cast<SOCKADDR_IN6 *>(address)->sin6_addr = in6addr_loopback;
	else
		address->SetIP("127.0.0.1");
}

static ULONGLONG GetCurrentProcessCreateTimeValue()
{
	static ULONGLONG value = 0;
	if (!value)
	{
		FILETIME created, exited, kernel, user;
		if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
			value = ((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime;
	}
	return value;
}

class CScopedCriticalSection
{
public:
	explicit CScopedCriticalSection(CRITICAL_SECTION *lock) : m_lock(lock)
	{
		EnterCriticalSection(m_lock);
	}
	~CScopedCriticalSection() { LeaveCriticalSection(m_lock); }
private:
	CRITICAL_SECTION *m_lock;
};

static BOOL RegisterCurrentProcessIdentity(CPRCPipeClient& pipeClient)
{
	HookProcessIdentityInfo identity = { 0 };
	identity.dwProcessId = GetCurrentProcessId();
	identity.processCreateTime = GetCurrentProcessCreateTimeValue();
	const DWORD pathLength = GetModuleFileNameW(
		NULL,
		identity.szAppPath,
		_countof(identity.szAppPath));
	identity.szAppPath[_countof(identity.szAppPath) - 1] = L'\0';
	if (pathLength > 0 && identity.szAppPath[0])
		return pipeClient.PRCRegisterProcessIdentity(&identity);
	return FALSE;
}


static BOOL IsWin8OrLater()
{
	OSVERSIONINFO osvi;
	BOOL bLater;

	ZeroMemory(&osvi, sizeof(OSVERSIONINFO));
	osvi.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);

	GetVersionEx(&osvi);

	bLater =
		((osvi.dwMajorVersion > 6) ||
		((osvi.dwMajorVersion == 6) && (osvi.dwMinorVersion >= 2)));

	return bLater;
}

CHookWinsock::CHookWinsock(void)
: m_HackedSocket(this)
{
	InitializeCriticalSection(&m_RequestPipeLock);
	InitializeCriticalSection(&m_PRCPipeNameLock);
	m_ProcessCreationTls = TlsAlloc();
	m_tlsError = m_ProcessCreationTls == TLS_OUT_OF_INDEXES ? ::GetLastError() : 0;
	m_hookFailure.Set(0, NULL, NULL, NULL);
	ZeroMemory(m_HookModules, sizeof(m_HookModules));
	ZeroMemory(m_HookApis, sizeof(m_HookApis));
	ZeroMemory(m_HookedInfo, sizeof(m_HookedInfo));
	ZeroMemory(&m_psi, sizeof(m_psi));
	ZeroMemory(&m_appLauncherHost, sizeof(m_appLauncherHost));
	ZeroMemory(m_LocalDnsHostName, sizeof(m_LocalDnsHostName));
	ZeroMemory(m_ChildGuardName, sizeof(m_ChildGuardName));
	m_ChildGuardInstalled = FALSE;

	m_bHookEnabled = FALSE;
	//
	ATLASSERT(g_pHookWinsock == NULL);

	g_pHookWinsock = this;

	m_ModuleName[HOOKMODULE_WS2_32] = "Ws2_32.dll";
	m_ModuleName[HOOKMODULE_ADVAPI32] = "Advapi32.dll";
	m_ModuleName[HOOKMODULE_LIBRARYLOADER] = LibraryLoaderHook::ModuleName();
	m_ModuleName[HOOKMODULE_IPHLPAPI] = "iphlpapi.dll";

	if (IsWin8OrLater())
		m_ModuleName[HOOKMODULE_KERNEL32] = "KernelBase.dll";
	else
		m_ModuleName[HOOKMODULE_KERNEL32] = "Kernel32.dll";

	m_szPRCPipeName = PRC_PIPESERVER_NAME;
}

CHookWinsock::~CHookWinsock(void)
{
	if (!m_bHookEnabled) ShellLaunchHooks::Shutdown();
	m_RequestPipe.Disconnect();
	DeleteCriticalSection(&m_RequestPipeLock);
	DeleteCriticalSection(&m_PRCPipeNameLock);
	if (m_ProcessCreationTls != TLS_OUT_OF_INDEXES)
		TlsFree(m_ProcessCreationTls);
	g_pHookWinsock = NULL;
}

BOOL CHookWinsock::EnsureRequestPipe()
{
	if (m_RequestPipe.IsConnected())
		return TRUE;
	return m_RequestPipe.Connect(GetPRCPipeName());
}

void CHookWinsock::LogBlockedIPv6(SOCKET socketHandle,
	const _SockAddr& destination)
{
	if (!destination.IsIPv6() || !destination.GetAddr6())
		return;

	WCHAR processPath[MAX_PATH] = L"";
	GetModuleFileNameW(NULL, processPath, _countof(processPath));
	processPath[_countof(processPath) - 1] = L'\0';
	LPCWSTR processName = wcsrchr(processPath, L'\\');
	processName = processName ? processName + 1 : processPath;
	if (!processName[0])
		processName = L"Unknown";

	HookBlockedIPv6Info info = { 0 };
	info.processId = GetCurrentProcessId();
	int socketTypeLength = sizeof(info.socketType);
	getsockopt(socketHandle, SOL_SOCKET, SO_TYPE,
		reinterpret_cast<char *>(&info.socketType), &socketTypeLength);
	info.destination = destination;
	if (m_DummyDNS.IsDummyIPv6(destination.GetAddr6()))
		m_DummyDNS.GetHostByIPv6(destination.GetAddr6(), info.domain,
			sizeof(info.domain));
	wcscpy_s(info.processName, processName);

	CScopedCriticalSection pipeLock(&m_RequestPipeLock);
	if (EnsureRequestPipe() && !m_RequestPipe.PRCLogBlockedIPv6(info))
		m_RequestPipe.Disconnect();
}

void CHookWinsock::LogBlockedUDP(SOCKET socketHandle, const SOCKADDR* destination, int length)
{
	HookBlockedUdpInfo info = { 0 };
	GetSocketDestination(socketHandle, destination, length, &info.destination);
	if (!m_udpBlockLogLimiter.Allow(info.destination)) return;
	info.processId = GetCurrentProcessId();
	info.socketType = SOCK_DGRAM;
	WCHAR processPath[MAX_PATH] = L"";
	GetModuleFileNameW(NULL, processPath, _countof(processPath));
	processPath[_countof(processPath) - 1] = L'\0';
	const WCHAR* name = wcsrchr(processPath, L'\\');
	name = name ? name + 1 : processPath;
	wcscpy_s(info.processName, name[0] ? name : L"Unknown");
	if (info.destination.IsIPv4() && m_DummyDNS.IsDummyIP(info.destination.GetdwIP()))
		m_DummyDNS.GetHostByIP(info.destination.GetdwIP(), info.domain, sizeof(info.domain) - 1);
	else if (info.destination.IsIPv6() && m_DummyDNS.IsDummyIPv6(info.destination.GetAddr6()))
		m_DummyDNS.GetHostByIPv6(info.destination.GetAddr6(), info.domain, sizeof(info.domain));
	CScopedCriticalSection pipeLock(&m_RequestPipeLock);
	if (EnsureRequestPipe() && !m_RequestPipe.PRCLogBlockedUDP(info)) m_RequestPipe.Disconnect();
}

CString CHookWinsock::GetLastError()
{
	return m_szLastError;
}

BOOL CHookWinsock::IsHookEnabled()
{
	return m_bHookEnabled;
}

BOOL CHookWinsock::EnableHook()
{
	CPRCPipeClient PRCPipeClient;

	if (!PRCPipeClient.Connect(m_szPRCPipeName))
	{
		SetHookFailure(::GetLastError(), "connect-control-pipe", "kernel32.dll", "CreateFile/WaitNamedPipe");
		return ReportHookFailure(NULL);
	}

	if (!PRCPipeClient.PRCGetProxySettingsInfo(&m_psi))
	{
		SetHookFailure(::GetLastError(), "read-proxy-settings", "PRC", "PRCGetProxySettingsInfo");
		// A failed exchange can leave unread bytes. Report on a fresh connection.
		PRCPipeClient.Disconnect();
		PRCPipeClient.Connect(m_szPRCPipeName);
		return ReportHookFailure(&PRCPipeClient);
	}
	FakeIp::IPv4Pool fakeIpPool = m_psi.fakeIpPool;
	if (!fakeIpPool.network && !fakeIpPool.hostMask)
		fakeIpPool = m_psi.bLoopbackFakeIP ? FakeIp::LoopbackPool : FakeIp::DefaultPool;
	if (!fakeIpPool.IsValid())
	{
		SetHookFailure(ERROR_INVALID_DATA, "read-fake-ip-pool", "PRC", "PRCGetProxySettingsInfo");
		return ReportHookFailure(&PRCPipeClient);
	}
	m_DummyDNS.SetIPv4Pool(fakeIpPool);

	PRCINFO startupInfo;
	bool quicPolicy=false;
	AppLauncherHostInfo launcher = {};
	if (!PRCPipeClient.GetPRCStartupInfo(&startupInfo, &quicPolicy, &launcher))
	{
		SetHookFailure(::GetLastError(), "read-startup-info", "PRC", "GetPRCStartupInfo");
		PRCPipeClient.Disconnect();
		PRCPipeClient.Connect(m_szPRCPipeName);
		return ReportHookFailure(&PRCPipeClient);
	}
	{ CScopedCriticalSection lock(&m_PRCPipeNameLock); m_appLauncherHost=launcher; }

	DWORD localDnsHostNameLength = _countof(m_LocalDnsHostName);
	if (!GetComputerNameExA(ComputerNameDnsHostname, m_LocalDnsHostName,
		&localDnsHostNameLength))
	{
		m_LocalDnsHostName[0] = '\0';
	}
	m_LocalDnsHostName[_countof(m_LocalDnsHostName) - 1] = '\0';

	if (m_psi.bHookCreateProcess && startupInfo.childGuardName[0])
	{
		wcsncpy(m_ChildGuardName, startupInfo.childGuardName,
			_countof(m_ChildGuardName) - 1);
		m_ChildGuardName[_countof(m_ChildGuardName) - 1] = L'\0';
		m_ChildGuardInstalled = SetEnvironmentVariableW(
			m_ChildGuardName, L"1");
	}

	// 在安装网络 Hook 前登记身份，避免其他线程的首个连接早于路径缓存建立。
	RegisterCurrentProcessIdentity(PRCPipeClient);

	if (IsHookEnabled()) {
		PRCPipeClient.PRCNotifyHookWSockResult(
			0, GetCurrentProcessCreateTimeValue());
		PRCPipeClient.Disconnect();
		return TRUE;
	}

	//m_psi.bHookTCP = TRUE;
	//m_psi.bHookUDP = TRUE;
	//m_psi.nDNSOption = PSI_DNSOPT_LOCAL;
	//m_psi.bHookCreateProcess = TRUE;

	//hook API

	BrowserQuicPolicy::Initialize(m_szPRCPipeName,quicPolicy && m_psi.bHookUDP && !m_psi.bBlockUDP);
	BOOL bOK = HookWinsock();
	if (!bOK && m_ChildGuardInstalled)
	{
		SetEnvironmentVariableW(m_ChildGuardName, NULL);
		m_ChildGuardInstalled = FALSE;
	}

	if (!bOK)
		ReportHookFailure(&PRCPipeClient);
	else
		PRCPipeClient.PRCNotifyHookWSockResult(0, GetCurrentProcessCreateTimeValue());

	PRCPipeClient.Disconnect();

	if (!bOK) ::SetLastError(m_hookFailure.error);
	return bOK;
}

BOOL CHookWinsock::SetHookFailure(DWORD error, const char* stage, const char* module, const char* api)
{
	m_hookFailure.Set(error, stage, module, api);
	m_szLastError.Format(_T("%hs: %hs!%hs, error %lu"), stage,
		module ? module : "n/a", api ? api : "n/a", error);
	::SetLastError(error);
	return FALSE;
}

BOOL CHookWinsock::ReportHookFailure(CPRCPipeClient* client)
{
	WCHAR path[MAX_PATH] = {}, message[1536] = {};
	GetModuleFileNameW(NULL, path, _countof(path));
	path[_countof(path) - 1] = L'\0';
	m_hookFailure.Format(message, _countof(message), path, GetCurrentProcessId());
	// Still observable under a debugger if the control pipe itself is unavailable.
	OutputDebugStringW(message);
	if (client && client->IsConnected())
	{
		// Keep the original protocol, including compatibility with older PL hosts.
		client->PRCLogtext(message);
		client->PRCNotifyHookWSockResult(m_hookFailure.error ? m_hookFailure.error : ERROR_GEN_FAILURE,
			GetCurrentProcessCreateTimeValue());
	}
	if (client) client->Disconnect();
	::SetLastError(m_hookFailure.error);
	return FALSE;
}

BOOL CHookWinsock::SetPRCPipeName(LPCSTR lpszPipeName)
{
	CScopedCriticalSection nameLock(&m_PRCPipeNameLock);
	m_szPRCPipeName = lpszPipeName;
	return TRUE;
}

BOOL CHookWinsock::RebindPRC(LPCSTR lpszPipeName)
{
	// gp_HookWinsock serializes lifecycle requests. Do not call EnableHook here:
	// installed callbacks still read their original settings and hook bindings.
	// Rebinding is also supported when the service uses the same pipe name.
	CString nextPipe(lpszPipeName);
	CPRCPipeClient client;
	PRCINFO startupInfo;
	AppLauncherHostInfo launcher = {};
	if (!client.Connect(nextPipe) || !client.GetPRCStartupInfo(&startupInfo, NULL, &launcher) ||
		!RegisterCurrentProcessIdentity(client))
		return FALSE; // Keep the previous endpoint and cached connection on failure.
	{
		// Network requests already use this lock. Finish an in-flight request
		// before dropping its connection; never mutate a CString being read by
		// DNS/child creation callbacks. Those callbacks take a name snapshot.
		CScopedCriticalSection pipeLock(&m_RequestPipeLock);
		m_RequestPipe.Disconnect();
		CScopedCriticalSection nameLock(&m_PRCPipeNameLock);
		m_szPRCPipeName = nextPipe;
		m_appLauncherHost = launcher;
	}
	// Report the surviving host to the new GUI too. A failed notification does
	// not undo an already published binding; retrying the request is safe.
	return client.PRCNotifyHookWSockResult(0, GetCurrentProcessCreateTimeValue());
}

CString CHookWinsock::GetPRCPipeName()
{
	CScopedCriticalSection nameLock(&m_PRCPipeNameLock);
	return m_szPRCPipeName;
}

BOOL CHookWinsock::DisableHook()
{
	// Caller owns quiescence. Never destroy callback state if detach fails.
	if (!ShellLaunchHooks::RestoreInterfaces()) return FALSE;
	if (m_bHookEnabled && !ApplyHooks(false))
		return FALSE;
	ShellLaunchHooks::Shutdown();
	if (m_ChildGuardInstalled && m_ChildGuardName[0])
		SetEnvironmentVariableW(m_ChildGuardName, NULL);
	m_ChildGuardInstalled = FALSE;
	ZeroMemory(m_ChildGuardName, sizeof(m_ChildGuardName));
	ZeroMemory(m_HookedInfo, sizeof(m_HookedInfo));
	ZeroMemory(&m_psi, sizeof(m_psi));
	return TRUE;
}

BOOL CHookWinsock::ApplyHooks(bool attach)
{
	std::vector<DetourHookBinding> bindings;
	int indices[HOOKAPI_COUNT];
	size_t count = 0;
	for (int i = 0; i < HOOKAPI_COUNT; ++i)
		if (m_HookedInfo[i].original) { indices[count++] = i; bindings.push_back(m_HookedInfo[i]); }
	ShellLaunchHooks::AppendBindings(bindings);
	DetourHookFailure failure = {};
	LONG error = attach ? InstallDetourHooks(bindings.data(), bindings.size(), &failure)
	                    : RemoveDetourHooks(bindings.data(), bindings.size(), &failure);
	if (error != NO_ERROR)
	{
		const int index = failure.bindingIndex < count ? indices[failure.bindingIndex] : -1;
		return SetHookFailure(error, failure.stage,
			index >= 0 ? m_HookModules[index] : NULL,
			index >= 0 ? m_HookApis[index] : NULL);
	}
	m_bHookEnabled = attach ? TRUE : FALSE;
	return TRUE;
}

// Resolve every export before beginning the single attach transaction.
BOOL CHookWinsock::HookAPI(eHOOKMODUDLE ehm, eHOOKFUN ehf, char *exportfunc,
	LPVOID myfuncaddr, PVOID* original)
{
	const char* moduleName = m_ModuleName[ehm];
	HMODULE module = GetModuleHandleA(moduleName);
	if (!module)
		return SetHookFailure(::GetLastError(), "resolve-module", moduleName, exportfunc);
	PVOID target = module ? reinterpret_cast<PVOID>(GetProcAddress(module, exportfunc)) : NULL;
	if (!target)
	{
		return SetHookFailure(::GetLastError(), "GetProcAddress", moduleName, exportfunc);
	}
	*original = target;
	m_HookedInfo[ehf].original = original;
	m_HookedInfo[ehf].replacement = myfuncaddr;
	m_HookModules[ehf] = moduleName;
	m_HookApis[ehf] = exportfunc;
	return TRUE;
}

BOOL CHookWinsock::IsHostNameReserved(const char *name)
{
	// localhost must retain the operating system's loopback result.  A dummy
	// address here can later be used by bind/listen and make the local service
	// unreachable to clients that correctly resolve localhost to 127.0.0.1.
	if (DnsNamePolicy::IsLocalhost(name) ||
		DnsNamePolicy::EqualsDnsName(name, m_LocalDnsHostName))
		return TRUE;

	IN_ADDR address4;
	IN6_ADDR address6;
	if (name && (ProxyInetPtonA(AF_INET, name, &address4) == 1 ||
		ProxyInetPtonA(AF_INET6, name, &address6) == 1))
		return TRUE;

	CPRCPipeClient PRCPipeClient;

	//查询是否可以代理本进程, 连接pipe server 失败则返回值为 不保留
	if (!PRCPipeClient.Connect(GetPRCPipeName()))
		return TRUE;

	PRCClientInfo ci;
	ci.dwPid = GetCurrentProcessId();
	ci.dwTid = GetCurrentThreadId();

	BOOL bCan = PRCPipeClient.PRCCanProxyMe(&ci);

	PRCPipeClient.Disconnect();

	//能代理则不是保留的主机名
	return !bCan;
}

BOOL CHookWinsock::HackDNS(const char *name)
{
	if (m_psi.nDNSOption == PSI_DNSOPT_LOCAL)
	{
		return FALSE;
	}
	else if (m_psi.nDNSOption == PSI_DNSOPT_REMOTE || m_psi.nDNSOption == PSI_DNSOPT_DOH)
	{
		return !IsHostNameReserved(name);
	}
	else
	{
		return FALSE;
	}
}

MyDetourProc(has_Return, hostent*, WSAAPI, gethostbyname, (const char* name))
{
	return g_pHookWinsock->inhook_gethostbyname(name);
}

hostent* WSAAPI CHookWinsock::inhook_gethostbyname(const char* name)
{

	//判断解析的域名，如果是设置的代理服务器地址的域名则直接调用系统的解析函数

	if (name && HackDNS(name))
	{
		DWORD dummyIP = m_DummyDNS.GetDummyIP(name);
		if (!dummyIP)
		{
			WSASetLastError(WSAENOBUFS);
			return NULL;
		}

		return m_DummyDNS.GetHostent(dummyIP);
	}

	return CallTrampoline(gethostbyname)(name);
}

MyDetourProc(has_Return, HANDLE, WSAAPI, WSAAsyncGetHostByName, (HWND hWnd, unsigned int wMsg, const char* name, char* buf, int buflen))
{
	return g_pHookWinsock->inhook_WSAAsyncGetHostByName(hWnd, wMsg, name, buf, buflen);
}

HANDLE WSAAPI CHookWinsock::inhook_WSAAsyncGetHostByName(HWND hWnd, unsigned int wMsg, const char* name, char* buf, int buflen)
{
	if (name && HackDNS(name))
	{
		HANDLE hDummy = m_DummyDNS.GetDummyHandle(name, buf, buflen);
		if (!hDummy)
			return NULL;
		::PostMessage(hWnd, wMsg, (WPARAM)hDummy, 0);
		return hDummy;
	}

	return CallTrampoline(WSAAsyncGetHostByName)(hWnd, wMsg, name, buf, buflen);
}

MyDetourProc(has_Return, int, WSAAPI, getaddrinfo, (IN const char FAR * nodename, IN const char FAR * servname, IN const struct addrinfo FAR * hints, OUT struct addrinfo FAR * FAR * res))
{
	return g_pHookWinsock->inhook_getaddrinfo(nodename, servname, hints, res);
}

int WSAAPI CHookWinsock::inhook_getaddrinfo(IN const char FAR * nodename, IN const char FAR * servname, IN const struct addrinfo FAR * hints, OUT struct addrinfo FAR * FAR * res)
{
	int ret;

	if (!nodename)
		return CallTrampoline(getaddrinfo)(nodename, servname, hints, res);

	if (!DnsQueryPolicy::IsPassiveLookup(hints) && HackDNS(nodename))
	{
		ATLTRACE("inhook_getaddrinfo %s\r\n", nodename);
		const int requestedFamily = hints ? hints->ai_family : AF_UNSPEC;
		const DnsAddressFamilyPolicy::Decision familyDecision =
			DnsAddressFamilyPolicy::Decide(requestedFamily,
				m_psi.bBlockIPv6 != FALSE);
		if (familyDecision == DnsAddressFamilyPolicy::REJECT_IPV6)
		{
			if (res)
				*res = NULL;
			return WSAEAFNOSUPPORT;
		}

		IN6_ADDR dummyIPv6;
		DWORD dummyIP = m_DummyDNS.GetDummyIP(nodename, &dummyIPv6);
		if (!dummyIP)
		{
			if (res)
				*res = NULL;
			return WSAENOBUFS;
		}

		struct addrinfo ipv4Hints;
		const struct addrinfo *effectiveHints = hints;
		if (familyDecision == DnsAddressFamilyPolicy::FORCE_IPV4)
		{
			ZeroMemory(&ipv4Hints, sizeof(ipv4Hints));
			if (hints)
				ipv4Hints = *hints;
			ipv4Hints.ai_family = AF_INET;
			effectiveHints = &ipv4Hints;
		}
		ret = CallTrampoline(getaddrinfo)("localhost", servname,
			effectiveHints, res);
		struct addrinfo FAR *resls = (ret == 0 && res) ? *res : NULL;
		while (resls)
		{
			if (resls->ai_addr && resls->ai_family == AF_INET6 &&
				resls->ai_addrlen >= sizeof(SOCKADDR_IN6))
			{
				reinterpret_cast<SOCKADDR_IN6 *>(resls->ai_addr)->sin6_addr = dummyIPv6;
			}
			else if (resls->ai_addr && resls->ai_family == AF_INET &&
				resls->ai_addrlen >= sizeof(SOCKADDR_IN))
			{
				reinterpret_cast<SOCKADDR_IN *>(resls->ai_addr)->sin_addr.s_addr = dummyIP;
			}
			resls = resls->ai_next;
		}
	}
	else
	{
		ret = CallTrampoline(getaddrinfo)(nodename, servname, hints, res);
	}

	return ret;
}

MyDetourProc(has_Return, int, WSAAPI, GetAddrInfoExW, (PCWSTR          pName,
	PCWSTR          pServiceName,
	DWORD           dwNameSpace,
	LPGUID          lpNspId,
	const ADDRINFOEXW *hints,
	PADDRINFOEXW *  ppResult,
struct timeval *timeout,
	LPOVERLAPPED    lpOverlapped,
	LPLOOKUPSERVICE_COMPLETION_ROUTINE  lpCompletionRoutine,
	LPHANDLE        lpHandle))
{
	return g_pHookWinsock->inhook_GetAddrInfoExW(pName,
		pServiceName,
		dwNameSpace,
		lpNspId,
		hints,
		ppResult,
		timeout,
		lpOverlapped,
		lpCompletionRoutine,
		lpHandle);
}

INT
WSAAPI
CHookWinsock::inhook_GetAddrInfoExW(
PCWSTR          pName,
PCWSTR          pServiceName,
DWORD           dwNameSpace,
LPGUID          lpNspId,
const ADDRINFOEXW *hints,
PADDRINFOEXW *  ppResult,
struct timeval *timeout,
	LPOVERLAPPED    lpOverlapped,
	LPLOOKUPSERVICE_COMPLETION_ROUTINE  lpCompletionRoutine,
	LPHANDLE        lpHandle
	)
{
	int ret;

	char nodename[256];
	int iLen = 0;

	if (pName)
		iLen = WideCharToMultiByte(0, 0, pName, -1, nodename, sizeof(nodename), 0, 0);

	if (iLen > 0
		&& !DnsQueryPolicy::IsPassiveLookup(hints)
		&& HackDNS(nodename)
		)
	{
		ATLTRACE("inhook_GetAddrInfoEx %s\r\n", nodename);
		const int requestedFamily = hints ? hints->ai_family : AF_UNSPEC;
		const DnsAddressFamilyPolicy::Decision familyDecision =
			DnsAddressFamilyPolicy::Decide(requestedFamily,
				m_psi.bBlockIPv6 != FALSE);
		if (familyDecision == DnsAddressFamilyPolicy::REJECT_IPV6)
		{
			if (ppResult)
				*ppResult = NULL;
			if (lpHandle)
				*lpHandle = NULL;
			return WSAEAFNOSUPPORT;
		}

		if (lpOverlapped)
			ATLTRACE("inhook_GetAddrInfoEx Overlapped completed synchronously\r\n");

		IN6_ADDR dummyIPv6;
		DWORD dummyIP = m_DummyDNS.GetDummyIP(nodename, &dummyIPv6);
		if (!dummyIP)
		{
			if (ppResult)
				*ppResult = NULL;
			if (lpHandle)
				*lpHandle = NULL;
			return WSAENOBUFS;
		}

		// GetAddrInfoExW may complete synchronously even when the caller supplies
		// an OVERLAPPED. Returning 0 with ppResult populated is the documented
		// completion path; the caller must not wait for a callback in that case.
		ADDRINFOEXW ipv4Hints;
		const ADDRINFOEXW *effectiveHints = hints;
		if (familyDecision == DnsAddressFamilyPolicy::FORCE_IPV4)
		{
			ZeroMemory(&ipv4Hints, sizeof(ipv4Hints));
			if (hints)
				ipv4Hints = *hints;
			ipv4Hints.ai_family = AF_INET;
			effectiveHints = &ipv4Hints;
		}
		ret = CallTrampoline(GetAddrInfoExW)(L"localhost", // 127.0.0.1的话不知道为什么会引起堆破坏？？
			pServiceName,
			dwNameSpace,
			lpNspId,
			effectiveHints,
			ppResult,
			timeout,
			NULL,
			NULL,
			NULL);

		if (ret == 0 && ppResult && *ppResult)
		{
			PADDRINFOEX resls = *ppResult;
			while (resls)
			{
				if (resls->ai_addr && resls->ai_family == AF_INET6 &&
					resls->ai_addrlen >= sizeof(SOCKADDR_IN6))
				{
					reinterpret_cast<SOCKADDR_IN6 *>(resls->ai_addr)->sin6_addr = dummyIPv6;
				}
				else if (resls->ai_addr && resls->ai_family == AF_INET &&
					resls->ai_addrlen >= sizeof(SOCKADDR_IN))
				{
					reinterpret_cast<SOCKADDR_IN *>(resls->ai_addr)->sin_addr.s_addr = dummyIP;
				}
				resls = resls->ai_next;
			}
		}

	}
	else
	{
		ret = CallTrampoline(GetAddrInfoExW)(pName,
			pServiceName,
			dwNameSpace,
			lpNspId,
			hints,
			ppResult,
			timeout,
			lpOverlapped,
			lpCompletionRoutine,
			lpHandle);
	}

	return ret;
}

MyDetourProc(has_Return, 
	int, WSAAPI, GetAddrInfoW,(
	PCWSTR pNodeName,
	PCWSTR pServiceName,
	const ADDRINFOW *pHints,
	PADDRINFOW *ppResult
	)
	)
{
	return g_pHookWinsock->inhook_GetAddrInfoW(pNodeName, pServiceName, pHints, ppResult);
}

int WSAAPI CHookWinsock::inhook_GetAddrInfoW(
	PCWSTR pNodeName,
	PCWSTR pServiceName,
	const ADDRINFOW *pHints,
	PADDRINFOW *ppResult
	)
{
	int ret;

	char nodename[256];
	int iLen = 0;

	if (pNodeName)
		iLen = WideCharToMultiByte(0, 0, pNodeName, -1, nodename, sizeof(nodename), 0, 0);

	if (iLen > 0
		&& !DnsQueryPolicy::IsPassiveLookup(pHints)
		&& HackDNS(nodename)
		)
	{
		ATLTRACE("inhook_GetAddrInfoW %s\r\n", nodename);
		const int requestedFamily = pHints ? pHints->ai_family : AF_UNSPEC;
		const DnsAddressFamilyPolicy::Decision familyDecision =
			DnsAddressFamilyPolicy::Decide(requestedFamily,
				m_psi.bBlockIPv6 != FALSE);
		if (familyDecision == DnsAddressFamilyPolicy::REJECT_IPV6)
		{
			if (ppResult)
				*ppResult = NULL;
			return WSAEAFNOSUPPORT;
		}

		IN6_ADDR dummyIPv6;
		DWORD dummyIP = m_DummyDNS.GetDummyIP(nodename, &dummyIPv6);
		if (!dummyIP)
		{
			if (ppResult)
				*ppResult = NULL;
			return WSAENOBUFS;
		}

		ADDRINFOW ipv4Hints;
		const ADDRINFOW *effectiveHints = pHints;
		if (familyDecision == DnsAddressFamilyPolicy::FORCE_IPV4)
		{
			ZeroMemory(&ipv4Hints, sizeof(ipv4Hints));
			if (pHints)
				ipv4Hints = *pHints;
			ipv4Hints.ai_family = AF_INET;
			effectiveHints = &ipv4Hints;
		}
		ret = CallTrampoline(GetAddrInfoW)(L"localhost", 
			pServiceName,
			effectiveHints,
			ppResult);

		if (ret == 0 && ppResult && *ppResult)
		{
			PADDRINFOW resls = *ppResult;
			while (resls)
			{
				if (resls->ai_addr && resls->ai_family == AF_INET6 &&
					resls->ai_addrlen >= sizeof(SOCKADDR_IN6))
				{
					reinterpret_cast<SOCKADDR_IN6 *>(resls->ai_addr)->sin6_addr = dummyIPv6;
				}
				else if (resls->ai_addr && resls->ai_family == AF_INET &&
					resls->ai_addrlen >= sizeof(SOCKADDR_IN))
				{
					reinterpret_cast<SOCKADDR_IN *>(resls->ai_addr)->sin_addr.s_addr = dummyIP;
				}
				resls = resls->ai_next;
			}
		}

	}
	else
	{
		ret = CallTrampoline(GetAddrInfoW)(pNodeName,
			pServiceName,
			pHints,
			ppResult);
	}

	return ret;
}


MyDetourProc(has_Return, int, WSAAPI, connect, (SOCKET s, const struct sockaddr FAR * name, int namelen))
{
	int result = g_pHookWinsock->inhook_connect(s, name, namelen);
	if (result == 0) g_pHookWinsock->SyncUdpPeer(s);
	return result;
}

int
WSAAPI
CHookWinsock::inhook_connect(SOCKET s, const struct sockaddr FAR * name, int namelen)
{
	_SockAddr addrname;
	if (!NormalizeSocketAddress(name, namelen, &addrname))
		return CallTrampoline(connect)(s, name, namelen);
	if (m_psi.bBlockIPv6 && Ipv6BlockPolicy::ShouldBlock(addrname))
	{
		LogBlockedIPv6(s, addrname);
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	if (!EnsureSocketBound(s, name))
		return SOCKET_ERROR;

	int socketType = 0;
	int socketTypeLength = sizeof(socketType);
	if (m_psi.bBlockUDP &&
		getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&socketType, &socketTypeLength) == 0 &&
		socketType == SOCK_DGRAM && !IsUnreservedLoopback(addrname))
	{
		LogBlockedUDP(s, name, namelen);
		WSASetLastError(WSAEACCES);
		return SOCKET_ERROR;
	}
	HookDecision decision = HackConnect(s, addrname);
	if (decision == HOOK_FAILED)
	{
		if (WSAGetLastError() == 0)
			WSASetLastError(WSAENETDOWN);
		return SOCKET_ERROR;
	}

	if (decision != HOOK_REDIRECTED)
		return CallTrampoline(connect)(s, name, namelen);
	SOCKADDR_STORAGE redirectedStorage;
	int redirectedLength = 0;
	const SOCKADDR *redirected = MakeSocketAddress(name, addrname,
		&redirectedStorage, &redirectedLength);
	if (!redirected)
	{
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	return CallTrampoline(connect)(s, redirected, redirectedLength);
}

MyDetourProc(has_Return,
	int,
	WSAAPI,
	WSAConnect,(SOCKET s, const struct sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS)
	)
{
	int result = g_pHookWinsock->inhook_WSAConnect(s, name, namelen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
	if (result == 0) g_pHookWinsock->SyncUdpPeer(s);
	return result;
}

int
WSAAPI
CHookWinsock::inhook_WSAConnect(SOCKET s, const struct sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS)
{
	_SockAddr addrname;
	if (!NormalizeSocketAddress(name, namelen, &addrname))
		return CallTrampoline(WSAConnect)(s, name, namelen, lpCallerData,
			lpCalleeData, lpSQOS, lpGQOS);
	if (m_psi.bBlockIPv6 && Ipv6BlockPolicy::ShouldBlock(addrname))
	{
		LogBlockedIPv6(s, addrname);
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	if (!EnsureSocketBound(s, name))
		return SOCKET_ERROR;

	int socketType = 0;
	int socketTypeLength = sizeof(socketType);
	if (m_psi.bBlockUDP &&
		getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&socketType, &socketTypeLength) == 0 &&
		socketType == SOCK_DGRAM && !IsUnreservedLoopback(addrname))
	{
		LogBlockedUDP(s, name, namelen);
		WSASetLastError(WSAEACCES);
		return SOCKET_ERROR;
	}
	HookDecision decision = HackConnect(s, addrname);
	if (decision == HOOK_FAILED)
	{
		if (WSAGetLastError() == 0)
			WSASetLastError(WSAENETDOWN);
		return SOCKET_ERROR;
	}

	if (decision != HOOK_REDIRECTED)
		return CallTrampoline(WSAConnect)(s, name, namelen, lpCallerData,
			lpCalleeData, lpSQOS, lpGQOS);
	SOCKADDR_STORAGE redirectedStorage;
	int redirectedLength = 0;
	const SOCKADDR *redirected = MakeSocketAddress(name, addrname,
		&redirectedStorage, &redirectedLength);
	if (!redirected)
	{
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	return CallTrampoline(WSAConnect)(s, redirected, redirectedLength,
		lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
}

MyDetourProc(has_Return,
	BOOL, PASCAL, ConnectEx, (
	SOCKET s,
	const struct sockaddr *name,
	int namelen,
	PVOID lpSendBuffer,
	DWORD dwSendDataLength,
	LPDWORD lpdwBytesSent,
	LPOVERLAPPED lpOverlapped
	)
	)
{
	// Applications may keep this callback after explicit detach. The DLL and
	// provider pointer stay alive; the callback object does not.
	if (!g_pHookWinsock || !g_pHookWinsock->IsHookEnabled())
	{
		if (!Original_ConnectEx)
		{ WSASetLastError(WSAEOPNOTSUPP); return FALSE; }
		return Original_ConnectEx(s, name, namelen, lpSendBuffer,
			dwSendDataLength, lpdwBytesSent, lpOverlapped);
	}
	return g_pHookWinsock->inhook_ConnectEx(s,
		name,
		namelen,
		lpSendBuffer,
		dwSendDataLength,
		lpdwBytesSent,
		lpOverlapped);
}

BOOL PASCAL CHookWinsock::inhook_ConnectEx(
	SOCKET s,
	const struct sockaddr *name,
	int namelen,
	PVOID lpSendBuffer,
	DWORD dwSendDataLength,
	LPDWORD lpdwBytesSent,
	LPOVERLAPPED lpOverlapped
	)
{
	if (!Original_ConnectEx)
	{
		WSASetLastError(WSAEOPNOTSUPP);
		return FALSE;
	}
	if (!name || (name->sa_family != AF_INET && name->sa_family != AF_INET6))
		return Original_ConnectEx(s, name, namelen, lpSendBuffer, dwSendDataLength,
			lpdwBytesSent, lpOverlapped);

	_SockAddr addrname;
	if (!NormalizeSocketAddress(name, namelen, &addrname))
	{
		WSASetLastError(WSAEFAULT);
		return FALSE;
	}
	if (m_psi.bBlockIPv6 && Ipv6BlockPolicy::ShouldBlock(addrname))
	{
		LogBlockedIPv6(s, addrname);
		WSASetLastError(WSAEAFNOSUPPORT);
		return FALSE;
	}

	HookDecision decision = HackConnect(s, addrname);
	if (decision == HOOK_FAILED)
	{
		if (WSAGetLastError() == 0)
			WSASetLastError(WSAENETDOWN);
		return FALSE;
	}

	SOCKADDR_STORAGE redirectedStorage;
	int redirectedLength = namelen;
	const SOCKADDR *redirected = name;
	if (decision == HOOK_REDIRECTED)
	{
		redirected = MakeSocketAddress(name, addrname, &redirectedStorage,
			&redirectedLength);
		if (!redirected)
		{
			WSASetLastError(WSAEAFNOSUPPORT);
			return FALSE;
		}
	}
	return Original_ConnectEx(s,
		redirected,
		redirectedLength,
		lpSendBuffer,
		dwSendDataLength,
		lpdwBytesSent,
		lpOverlapped);
}

static __WSASENDMSG Original_WSASendMsg = NULL;
INT PASCAL hook_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags,
	LPDWORD lpNumberOfBytesSent, LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
	if (!g_pHookWinsock || !g_pHookWinsock->IsHookEnabled())
	{
		if (!Original_WSASendMsg)
		{ WSASetLastError(WSAEOPNOTSUPP); return SOCKET_ERROR; }
		return Original_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent,
			lpOverlapped, lpCompletionRoutine);
	}
	return g_pHookWinsock->inhook_WSASendMsg(s, lpMsg, dwFlags,
		lpNumberOfBytesSent, lpOverlapped, lpCompletionRoutine);
}

INT PASCAL CHookWinsock::inhook_WSASendMsg(SOCKET s, LPWSAMSG lpMsg,
	DWORD dwFlags, LPDWORD lpNumberOfBytesSent, LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)
{
	if (m_HackedSocket.NeedsPeerUpdate(s)) SyncUdpPeer(s);
	if (!Original_WSASendMsg)
	{
		WSASetLastError(WSAEOPNOTSUPP);
		return SOCKET_ERROR;
	}
	_SockAddr blockedIPv6Destination;
	if (m_psi.bBlockIPv6 && lpMsg &&
		IsBlockedIPv6Destination(s, lpMsg->name, lpMsg->namelen,
			&blockedIPv6Destination))
	{
		LogBlockedIPv6(s, blockedIPv6Destination);
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	if (m_psi.bBlockUDP && (!lpMsg ||
		!IsUdpLoopbackDestination(s, lpMsg->name, lpMsg->namelen)))
	{
		LogBlockedUDP(s, lpMsg ? lpMsg->name : NULL, lpMsg ? lpMsg->namelen : 0);
		WSASetLastError(WSAEACCES);
		return SOCKET_ERROR;
	}
	if (m_psi.bDisableMDNS && lpMsg && lpMsg->name &&
		IsMdnsDestination(lpMsg->name, lpMsg->namelen))
	{
		WSASetLastError(WSAEHOSTUNREACH);
		return SOCKET_ERROR;
	}
	if (!lpMsg || !ShouldHandleUdpDestination(lpMsg->name, lpMsg->namelen))
		return Original_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent,
			lpOverlapped, lpCompletionRoutine);
	if (!lpMsg->name)
	{
		size_t connectedMaxPayload = 0;
		if (m_HackedSocket.GetConnectedUDPMaxPayload(s,
			&connectedMaxPayload) &&
			!IsWSABufferPayloadAllowed(lpMsg->lpBuffers,
				lpMsg->dwBufferCount, connectedMaxPayload))
		{
			WSASetLastError(WSAEMSGSIZE);
			return SOCKET_ERROR;
		}
		if (connectedMaxPayload) NotifyQuicUdp();
		return Original_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent,
			lpOverlapped, lpCompletionRoutine);
	}
	_SockAddr destination;
	if (!NormalizeSocketAddress(lpMsg->name, lpMsg->namelen, &destination))
		return Original_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent,
			lpOverlapped, lpCompletionRoutine);
	if (!EnsureSocketBound(s, lpMsg->name))
		return SOCKET_ERROR;
	PRCClient client;
	size_t maxPayload = UdpPayloadPolicy::MAX_IPV4_UDP_PAYLOAD;
	HookDecision decision = HackSendTo(s, destination, &client, &maxPayload);
	if (decision == HOOK_FAILED)
	{
		if (WSAGetLastError() == 0)
			WSASetLastError(WSAENETDOWN);
		return SOCKET_ERROR;
	}
	if (decision == HOOK_BYPASS)
		return Original_WSASendMsg(s, lpMsg, dwFlags, lpNumberOfBytesSent,
			lpOverlapped, lpCompletionRoutine);
	if (!IsWSABufferPayloadAllowed(lpMsg->lpBuffers, lpMsg->dwBufferCount,
		maxPayload))
	{
		WSASetLastError(WSAEMSGSIZE);
		return SOCKET_ERROR;
	}

	SOCKADDR_STORAGE redirectedStorage;
	int redirectedLength = 0;
	const SOCKADDR *redirected = MakeSocketAddress(lpMsg->name, destination,
		&redirectedStorage, &redirectedLength);
	if (!redirected)
	{
		WSASetLastError(WSAEAFNOSUPPORT);
		return SOCKET_ERROR;
	}
	// Ancillary data describes the original egress interface / ECN state and
	// is not meaningful for the local PRC route. WSASendTo also avoids keeping
	// a stack-local WSAMSG alive across an overlapped operation.
	__WSASendTo realWSASendTo = reinterpret_cast<__WSASendTo>(
		*m_HookedInfo[HOOKAPI_WSASendTo].original);
	INT result = realWSASendTo(s, lpMsg->lpBuffers,
		lpMsg->dwBufferCount, lpNumberOfBytesSent, dwFlags, redirected,
		redirectedLength, lpOverlapped, lpCompletionRoutine);
	// On sockets using FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (notably Go's
	// UDP poller), a synchronously completed WSASendTo may leave the byte
	// count untouched. WSASendMsg callers still require the accepted datagram
	// length in that case; UDP success is all-or-nothing.
	if (result == 0 && lpNumberOfBytesSent)
		*lpNumberOfBytesSent = GetWSABufferPayloadLength(lpMsg->lpBuffers,
			lpMsg->dwBufferCount);
	return result;
}

BOOL CHookWinsock::ResolveFakeDestination(PRCClient& client)
{
	const _SockAddr& address = client.dstAddr;
	if (IsDummyIPv4Destination(address))
	{
		const bool dns = address.GetPort() == 53;
		if (dns)
		{
			client.routingFlags |= PRC_CLIENT_FLAG_FAKEIP_DNS;
			// Match DoH routing by the resolver endpoint, even if that IP was
			// independently assigned to a business hostname in this process.
			if (m_psi.nDNSOption == PSI_DNSOPT_DOH)
			{
				client.routingFlags |= PRC_CLIENT_FLAG_FAKEIP_DOH;
				return TRUE;
			}
		}
		if (m_DummyDNS.GetHostByIP(address.GetdwIP(), client.szDomainName,
			sizeof(client.szDomainName)) || !dns || m_psi.bRedirectPrivateDNS)
			return TRUE;
		WSASetLastError(WSAEHOSTUNREACH);
		return FALSE;
	}
	if (address.IsIPv6() && m_DummyDNS.IsDummyIPv6(address.GetAddr6()))
		m_DummyDNS.GetHostByIPv6(address.GetAddr6(), client.szDomainName,
			sizeof(client.szDomainName));
	return TRUE;
}

HookDecision CHookWinsock::HackConnect(SOCKET s, _SockAddr &addrname)
{
	//check SO_REUSEADDR?
	int nSockType = SOCK_STREAM;
	int nTypeLen = sizeof(nSockType);
	if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&nSockType, &nTypeLen) != 0)
		return HOOK_FAILED;

	ATLTRACE("HackConnect.getsockopt:SO_TYPE = %d\r\n", nSockType);

	if (nSockType != SOCK_DGRAM && nSockType != SOCK_STREAM)
		return HOOK_BYPASS;
	if (nSockType == SOCK_DGRAM && m_psi.bDisableMDNS &&
		UdpAssociationPolicy::IsMdnsDestination(addrname.sa_family,
			addrname.GetdwIP(),
			addrname.IsIPv6() && addrname.GetAddr6()
				? addrname.GetAddr6()->u.Byte : NULL,
			addrname.GetPort()))
	{
		WSASetLastError(WSAEHOSTUNREACH);
		return HOOK_FAILED;
	}
	const BOOL proxySocketType = nSockType == SOCK_DGRAM ? m_psi.bHookUDP : m_psi.bHookTCP;
	if (!proxySocketType && !IsDohDnsDestination(addrname))
	{
		if (IsFakeIpDnsDestination(addrname))
		{
			WSASetLastError(WSAEHOSTUNREACH);
			return HOOK_FAILED;
		}
		return HOOK_BYPASS;
	}

	if (IsUnreservedLoopback(addrname))
		return HOOK_BYPASS;

	_SockAddr srcAddr;
	// Match the application socket family so the corresponding PRC loopback
	// listener can identify the registered source endpoint.
	if (!GetSocketEndpoint(s, addrname.sa_family, &srcAddr))
	{
		srcAddr.Clear();
		srcAddr.sa_family = addrname.sa_family;
		srcAddr.SetPort(0);
		if (bind(s, &srcAddr, srcAddr.Size()) == SOCKET_ERROR)
			return HOOK_FAILED;
		if (!GetSocketEndpoint(s, addrname.sa_family, &srcAddr))
			return HOOK_FAILED;
	}


	//保存原请求地址
	PRCClient prcc;
	prcc.zero();
	prcc.sType = nSockType;
	prcc.s = s;
	prcc.dwPid = GetCurrentProcessId();
	prcc.dwTid = GetCurrentThreadId();
	prcc.processCreateTime = GetCurrentProcessCreateTimeValue();
	prcc.socketGeneration = m_HackedSocket.GetSocketGeneration(s, nSockType);
	prcc.srcAddr = srcAddr;
	prcc.dstAddr = addrname;

	if (!ResolveFakeDestination(prcc))
		return HOOK_FAILED;

	CScopedCriticalSection pipeLock(&m_RequestPipeLock);
	if (!EnsureRequestPipe())
		return HOOK_FAILED;

	PRCINFO prcinfo;
	if (!m_RequestPipe.GetPRCStartupInfo(&prcinfo))
	{
		m_RequestPipe.Disconnect();
		return HOOK_FAILED;
	}

	ProxyInfo proxyInfo;
	HookDecision decision = m_HackedSocket.CanHackIt(&prcc, m_RequestPipe,
		&proxyInfo);
	if (decision != HOOK_REDIRECTED)
	{
		ATLTRACE("Hook: CHackedSocket.CanHackIt == %d\r\n", decision);
		return decision;
	}
	if (nSockType == SOCK_STREAM && prcc.dstAddr.IsIPv6() &&
		!prcinfo.tcpaddr6.IsIPv6())
	{
		// Do not leak the original IPv6 connection when this host cannot
		// provide an IPv6 loopback listener (for example, Windows XP without
		// the optional IPv6 stack).
		WSASetLastError(WSAEAFNOSUPPORT);
		return HOOK_FAILED;
	}

	// Registration precedes native connect. Publish the current state only.
	_SockAddr previousPeer = {};
	if (nSockType == SOCK_DGRAM) ReadUdpPeer(prcc, previousPeer);
	if (!m_RequestPipe.PRCRegisterClient(&prcc))
	{
		const int registrationError = WSAGetLastError();
		if (registrationError != WSAEOPNOTSUPP &&
			registrationError != WSAEHOSTUNREACH &&
			registrationError != WSAENETUNREACH)
			m_RequestPipe.Disconnect();
		return HOOK_FAILED;
	}

	m_HackedSocket.push(&prcc);
	if (nSockType == SOCK_DGRAM)
	{
		size_t maxPayload = UdpPayloadPolicy::MaxPayload(
			proxyInfo.GetProxyType() == PROXYTYPE_SOCKS5 && !IsDohDnsDestination(prcc.dstAddr),
			prcc.IsDNValid() ? prcc.szDomainName : NULL,
			prcc.dstAddr.IsIPv6());
		m_HackedSocket.SetUDPMaxPayload(&prcc, maxPayload);
	}

	//修改请求的目的地址为PRC

	if (nSockType == SOCK_DGRAM)
	{
		addrname = prcc.udpAddr;
	}
	else
	{
		addrname = prcc.dstAddr.IsIPv6() ? prcinfo.tcpaddr6 : prcinfo.tcpaddr;
	}

	if (addrname.IsAny())
		SetLoopbackAddress(&addrname, prcc.dstAddr.sa_family);

#ifdef _DEBUG

	DWORD nIP = prcc.dstAddr.GetdwIP();
	const BYTE* pucIP = (BYTE*)&nIP;

	if (prcc.IsDNValid())
	{
		ATLTRACE("inhook_connect: connect to %s(%u.%u.%u.%u):%d\r\n", prcc.szDomainName, pucIP[0], pucIP[1], pucIP[2], pucIP[3], prcc.dstAddr.GetPort());
	}
	else
	{
		ATLTRACE("inhook_connect: connect to %u.%u.%u.%u:%d\r\n", pucIP[0], pucIP[1], pucIP[2], pucIP[3], prcc.dstAddr.GetPort());
	}

	nIP = addrname.GetdwIP();
	ATLTRACE("inhook_connect: redirect to %u.%u.%u.%u:%d\r\n", pucIP[0], pucIP[1], pucIP[2], pucIP[3], addrname.GetPort());
#endif

	return HOOK_REDIRECTED;
}

MyDetourProc(has_Return,
	int, WSAAPI, getpeername, (SOCKET s, struct sockaddr* name, int* namelen)
	)
{
	return g_pHookWinsock->inhook_getpeername(s, name, namelen);
}

void CHookWinsock::ReadUdpPeer(PRCClient& client, _SockAddr& peer)
{
	SOCKADDR_STORAGE address = {};
	int length = sizeof(address);
	peer.Clear();
	client.routingFlags &= ~(PRC_CLIENT_FLAG_UDP_UNCONNECTED | PRC_CLIENT_FLAG_UDP_CONNECTED);
	if (CallTrampoline(getpeername)((SOCKET)client.s, (SOCKADDR*)&address, &length) == 0)
	{
		NormalizeSocketAddress((SOCKADDR*)&address, length, &peer);
		client.routingFlags |= PRC_CLIENT_FLAG_UDP_CONNECTED;
	}
	else if (WSAGetLastError() == WSAENOTCONN)
	{
		// Bound IPv4 and IPv6 sockets qualify. A dual-stack AF_INET6 socket may
		// have a normalized IPv4 destination; its replies are injected as IPv4.
		length = sizeof(address);
		if (getsockname((SOCKET)client.s, (SOCKADDR*)&address, &length) == 0 &&
			(address.ss_family == AF_INET || address.ss_family == AF_INET6))
			client.routingFlags |= PRC_CLIENT_FLAG_UDP_UNCONNECTED;
	}
}

void CHookWinsock::SyncUdpPeer(SOCKET s)
{
	const int savedError = WSAGetLastError();
	PRCClient client = {};
	if (m_HackedSocket.HasUdpGeneration(s))
	{
		// Serialize snapshot + publication with first-send registrations and other
		// successful connects. Re-read the real peer in case callers overlapped.
		CScopedCriticalSection lock(&m_RequestPipeLock);
		if (!m_HackedSocket.GetInfo(s, &client) || client.sType != SOCK_DGRAM)
		{
			WSASetLastError(savedError);
			return;
		}
		_SockAddr peer = {};
		ReadUdpPeer(client, peer);
		m_HackedSocket.SetConnectedUdpPeer(s, peer);
		if (client.routingFlags & PRC_CLIENT_FLAG_UDP_STATE_SUPPORTED)
		{
			bool published = false;
			for (int attempt = 0; attempt < 2; ++attempt)
			{
				published = EnsureRequestPipe() && m_RequestPipe.PRCUpdateUdpPeer(&client);
				if (published) break;
				m_RequestPipe.Disconnect();
			}
			m_HackedSocket.SetPeerUpdatePending(client, !published);
		}
	}
	WSASetLastError(savedError);
}

int WSAAPI CHookWinsock::inhook_getpeername(SOCKET s, struct sockaddr* name, int* namelen)
{
	if (!m_psi.bHookTCP && !m_psi.bHookUDP && m_psi.nDNSOption != PSI_DNSOPT_DOH)
	{
		return CallTrampoline(getpeername)(s, name, namelen);
	}
	/*
	先查询该套接字是否之前被拦截修改过，
	比如之前connect的原目的是aa.aa.aa.aa， 然后被HackConnect修改为PRC的服务地址, 为了避免getpeername得到PRC的地址，这里要做处理
	*/
	PRCClient prcc;
	// UDP exposes the actual local relay endpoint; never rewrite its peer address.
	if (m_HackedSocket.GetInfo(s, &prcc) && prcc.sType == SOCK_STREAM)
	{
		const int requiredLength = prcc.dstAddr.Size();
		if (!name || !namelen || *namelen < requiredLength)
		{
			WSASetLastError(WSAEFAULT);
			return SOCKET_ERROR;
		}
		CopyMemory(name, &prcc.dstAddr, requiredLength);
		*namelen = requiredLength;
		WSASetLastError(0);
		return 0;
	}
	else
	{
		return CallTrampoline(getpeername)(s, name, namelen);
	}
}

MyDetourProc(has_Return,
	int, WSAAPI, closesocket, (SOCKET s))
{
	return g_pHookWinsock->inhook_closesocket(s);
}

int WSAAPI CHookWinsock::inhook_closesocket(SOCKET s)
{
	if (!m_psi.bHookTCP && !m_psi.bHookUDP && m_psi.nDNSOption != PSI_DNSOPT_DOH)
	{
		return CallTrampoline(closesocket)(s);
	}

	do
	{
		int nSockType = SOCK_STREAM;
		int nTypeLen = sizeof(nSockType);
		if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&nSockType, &nTypeLen) != 0)
			break;

		if (nSockType != SOCK_DGRAM && nSockType != SOCK_STREAM)
			break;

		PRCClient client;
		client.zero();
		if (m_HackedSocket.remove(s, &client) > 0)
		{
			CPRCPipeClient PRCPipeClient;

			if (!PRCPipeClient.Connect(GetPRCPipeName()))
				break;

			PRCPipeClient.PRCUnregisterClient(&client);

			PRCPipeClient.Disconnect();

		}

	} while (FALSE);

	return CallTrampoline(closesocket)(s);
}

MyDetourProc(has_Return,
	int, WSAAPI, sendto,(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen))
{
	return g_pHookWinsock->inhook_sendto(s, buf, len, flags, to, tolen);
}

MyDetourProc(has_Return, int, WSAAPI, WSASendTo, (
	SOCKET s,
	LPWSABUF lpBuffers,
	DWORD dwBufferCount,
	LPDWORD lpNumberOfBytesSent,
	DWORD dwFlags,
	const struct sockaddr* lpTo,
	int iToLen,
	LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
	))
{
	return g_pHookWinsock->inhook_WSASendTo(s, lpBuffers, dwBufferCount, lpNumberOfBytesSent, dwFlags, lpTo, iToLen, lpOverlapped, lpCompletionRoutine);
}

////////////////////

int WSAAPI CHookWinsock::inhook_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen)
{
	WSABUF buffer = { len >= 0 ? static_cast<ULONG>(len) : 0, const_cast<char*>(buf) };
	UdpSendTarget target;
	if (!PrepareUdpSend(s, to, tolen, &buffer, 1, target, len >= 0))
		return SOCKET_ERROR;
	// Preserve sendto's own flags, errors and byte-count return convention.
	return CallTrampoline(sendto)(s, buf, len, flags, target.destination, target.length);
}

int WSAAPI CHookWinsock::inhook_WSASendTo(
	SOCKET s,
	LPWSABUF lpBuffers,
	DWORD dwBufferCount,
	LPDWORD lpNumberOfBytesSent,
	DWORD dwFlags,
	const struct sockaddr* lpTo,
	int iToLen,
	LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
	)
{
	UdpSendTarget target;
	if (!PrepareUdpSend(s, lpTo, iToLen, lpBuffers, dwBufferCount, target))
		return SOCKET_ERROR;
	// Buffers and completion state remain owned by Winsock.
	return CallTrampoline(WSASendTo)(s, lpBuffers, dwBufferCount,
		lpNumberOfBytesSent, dwFlags, target.destination, target.length,
		lpOverlapped, lpCompletionRoutine);
}

BOOL CHookWinsock::PrepareUdpSend(SOCKET s, const SOCKADDR* destination, int length,
	LPWSABUF buffers, DWORD count, UdpSendTarget& target, BOOL validPayloadLength)
{
	if (m_HackedSocket.NeedsPeerUpdate(s)) SyncUdpPeer(s);
	target.destination = destination;
	target.length = length;
	_SockAddr blockedIPv6Destination;
	if (m_psi.bBlockIPv6 &&
		IsBlockedIPv6Destination(s, destination, length, &blockedIPv6Destination))
	{
		LogBlockedIPv6(s, blockedIPv6Destination);
		WSASetLastError(WSAEAFNOSUPPORT);
		return FALSE;
	}
	if (m_psi.bBlockUDP && !IsUdpLoopbackDestination(s, destination, length))
	{
		LogBlockedUDP(s, destination, length);
		WSASetLastError(WSAEACCES);
		return FALSE;
	}
	if (m_psi.bDisableMDNS && IsMdnsDestination(destination, length))
	{
		WSASetLastError(WSAEHOSTUNREACH);
		return FALSE;
	}
	if (!ShouldHandleUdpDestination(destination, length))
		return TRUE;
	// sendto's signed negative length must reach its original API unchanged,
	// after the existing blocking-policy checks and before any route setup.
	if (!validPayloadLength)
		return TRUE;

	if (!destination)
	{
		size_t connectedMaxPayload = 0;
		if (m_HackedSocket.GetConnectedUDPMaxPayload(s, &connectedMaxPayload) &&
			!IsWSABufferPayloadAllowed(buffers, count, connectedMaxPayload))
		{
			WSASetLastError(WSAEMSGSIZE);
			return FALSE;
		}
		if (connectedMaxPayload) NotifyQuicUdp();
		return TRUE;
	}
	if (!NormalizeSocketAddress(destination, length, &target.address))
		return TRUE;
	if (!EnsureSocketBound(s, destination))
		return FALSE;

	PRCClient client;
	size_t maxPayload = UdpPayloadPolicy::MAX_IPV4_UDP_PAYLOAD;
	HookDecision decision = HackSendTo(s, target.address, &client, &maxPayload);
	if (decision == HOOK_FAILED)
	{
		if (WSAGetLastError() == 0)
			WSASetLastError(WSAENETDOWN);
		return FALSE;
	}
	if (decision == HOOK_BYPASS)
		return TRUE;
	if (!IsWSABufferPayloadAllowed(buffers, count, maxPayload))
	{
		WSASetLastError(WSAEMSGSIZE);
		return FALSE;
	}

	// Keep both normalized and mapped address storage in the caller's frame
	// until its original send API returns. Never point at a helper local.
	target.destination = MakeSocketAddress(destination, target.address,
		&target.storage, &target.length);
	if (!target.destination)
	{
		WSASetLastError(WSAEAFNOSUPPORT);
		return FALSE;
	}
	return TRUE;
}

HookDecision CHookWinsock::HackSendTo(SOCKET s, _SockAddr &addrname,
	LPPRCClient lpC, size_t *maxPayload)
{
	if (!m_psi.bHookUDP && !IsDohDnsDestination(addrname))
	{
		if (IsFakeIpDnsDestination(addrname))
		{
			WSASetLastError(WSAEHOSTUNREACH);
			return HOOK_FAILED;
		}
		return HOOK_BYPASS;
	}

	int nSockType;
	int nTypeLen = sizeof(nSockType);
	if (getsockopt(s, SOL_SOCKET, SO_TYPE, (char*)&nSockType, &nTypeLen) != 0)
		return HOOK_FAILED;

	if (nSockType != SOCK_DGRAM)
		return HOOK_BYPASS;

	if (IsUnreservedLoopback(addrname))
		return HOOK_BYPASS;

	// getpeername on a connected proxied UDP socket intentionally exposes
	// the real PRC route. Some clients feed that address back into sendto.
	// It is already the transport endpoint of an existing route and must not
	// be registered as a new original destination.
	if (m_HackedSocket.IsUDPRouteAddress(s, &addrname))
		return HOOK_BYPASS;

	_SockAddr srcAddr;
	if (!GetSocketEndpoint(s, addrname.sa_family, &srcAddr))
	{
		if (WSAGetLastError() != WSAEINVAL)
			return HOOK_FAILED;
		srcAddr.Clear();
		srcAddr.sa_family = addrname.sa_family;
		srcAddr.SetPort(0);
		if (bind(s, &srcAddr, srcAddr.Size()) == SOCKET_ERROR)
			return HOOK_FAILED;
		if (!GetSocketEndpoint(s, addrname.sa_family, &srcAddr))
			return HOOK_FAILED;
	}

	PRCClient prcc;
	prcc.zero();
	prcc.sType = SOCK_DGRAM;
	prcc.s = s;
	prcc.dwPid = GetCurrentProcessId();
	prcc.dwTid = GetCurrentThreadId();
	prcc.processCreateTime = GetCurrentProcessCreateTimeValue();
	prcc.socketGeneration = m_HackedSocket.GetSocketGeneration(s, nSockType);
	prcc.srcAddr = srcAddr;
	prcc.dstAddr = addrname;

	if (!ResolveFakeDestination(prcc))
		return HOOK_FAILED;

	//如果已经hacked 则函数会设置prcc.udpAddr， 即处理转发udp的服务地址
	if (m_HackedSocket.IsUDPReqHacked(&prcc))
	{
		addrname = prcc.udpAddr;
		if (addrname.IsAny())
			SetLoopbackAddress(&addrname, prcc.dstAddr.sa_family);

		NotifyQuicUdp();
		*lpC = prcc;
		if (maxPayload)
			m_HackedSocket.GetUDPMaxPayload(&prcc, maxPayload);

#ifdef _DEBUG
		in_addr *pAddr = addrname.GetAddr();
		if (prcc.IsDNValid())
		{
			ATLTRACE("sendto1: socket:%d: %s(%u.%u.%u.%u):%d\r\n", s, prcc.szDomainName, pAddr->s_net, pAddr->s_host, pAddr->s_lh, pAddr->s_impno, addrname.GetPort());
		}
		else
		{
			ATLTRACE("sendto1: socket:%d: %u.%u.%u.%u:%d\r\n", s, pAddr->s_net, pAddr->s_host, pAddr->s_lh, pAddr->s_impno, addrname.GetPort());
		}
#endif

		return HOOK_REDIRECTED;
	}

	CScopedCriticalSection pipeLock(&m_RequestPipeLock);
	// Another thread may have completed the same first-send registration
	// while this thread was preparing its request.
	if (m_HackedSocket.IsUDPReqHacked(&prcc))
	{
		addrname = prcc.udpAddr;
		if (addrname.IsAny())
			SetLoopbackAddress(&addrname, prcc.dstAddr.sa_family);
		NotifyQuicUdp();
		*lpC = prcc;
		if (maxPayload)
			m_HackedSocket.GetUDPMaxPayload(&prcc, maxPayload);
		return HOOK_REDIRECTED;
	}
	if (!EnsureRequestPipe())
		return HOOK_FAILED;

	ProxyInfo proxyInfo;
	HookDecision decision = m_HackedSocket.CanHackIt(&prcc, m_RequestPipe,
		&proxyInfo);
	if (decision != HOOK_REDIRECTED)
	{
		ATLTRACE("UDP: CHackedSocket.CanHackIt == %d\r\n", decision);
		return decision;
	}

	_SockAddr peer = {};
	ReadUdpPeer(prcc, peer);
	prcc.reserved=BrowserQuicPolicy::OnUdp();
	if (!m_RequestPipe.PRCRegisterClient(&prcc))
	{
		const int registrationError = WSAGetLastError();
		if (registrationError != WSAEOPNOTSUPP &&
			registrationError != WSAEHOSTUNREACH)
			m_RequestPipe.Disconnect();
		return HOOK_FAILED;
	}

#ifdef _DEBUG
	in_addr *pAddr = addrname.GetAddr();
	if (prcc.IsDNValid())
	{
		ATLTRACE("sendto1: socket:%d: %s(%u.%u.%u.%u):%d\r\n", s, prcc.szDomainName, pAddr->s_net, pAddr->s_host, pAddr->s_lh, pAddr->s_impno, addrname.GetPort());
	}
	else
	{
		ATLTRACE("sendto1: socket:%d: %u.%u.%u.%u:%d\r\n", s, pAddr->s_net, pAddr->s_host, pAddr->s_lh, pAddr->s_impno, addrname.GetPort());
	}
#endif

	addrname = prcc.udpAddr;


	m_HackedSocket.push(&prcc);
	size_t routeMaxPayload = UdpPayloadPolicy::MaxPayload(
		proxyInfo.GetProxyType() == PROXYTYPE_SOCKS5 && !IsDohDnsDestination(prcc.dstAddr),
		prcc.IsDNValid() ? prcc.szDomainName : NULL,
		prcc.dstAddr.IsIPv6());
	m_HackedSocket.SetUDPMaxPayload(&prcc, routeMaxPayload);
	if (maxPayload)
		*maxPayload = routeMaxPayload;

	if (addrname.IsAny())
		SetLoopbackAddress(&addrname, prcc.dstAddr.sa_family);

	*lpC = prcc;

#ifdef _DEBUG
	pAddr = addrname.GetAddr();
	ATLTRACE("sendto2: socket:%d: %u.%u.%u.%u:%d\r\n", s, pAddr->s_net, pAddr->s_host, pAddr->s_lh, pAddr->s_impno, addrname.GetPort());
#endif

	return HOOK_REDIRECTED;
}


static BOOL ResolveChildAppPath(HANDLE hChildProc, LPCWSTR lpApplicationName, LPCWSTR lpCommandLine, LPWSTR szOut, DWORD cchOut)
{
	if (!szOut || cchOut == 0)
		return FALSE;

	szOut[0] = L'\0';

	// 1) 优先用真实磁盘路径：QueryFullProcessImageNameW（Vista+，动态加载兼容更老系统）
	if (hChildProc)
	{
		typedef BOOL (WINAPI *PFN_QFIN)(HANDLE, DWORD, LPWSTR, PDWORD);
		static PFN_QFIN s_pQFIN = (PFN_QFIN)-1;
		if (s_pQFIN == (PFN_QFIN)-1)
		{
			HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
			s_pQFIN = hK32 ? (PFN_QFIN)GetProcAddress(hK32, "QueryFullProcessImageNameW") : NULL;
		}
		if (s_pQFIN)
		{
			DWORD cch = cchOut;
			if (s_pQFIN(hChildProc, 0, szOut, &cch) && szOut[0])
				return TRUE;
			szOut[0] = L'\0';
		}

		// 2) 回退：XP 支持的 PSAPI。hModule 为 NULL 时直接查询主程序路径。
		if (GetModuleFileNameExW(hChildProc, NULL, szOut, cchOut) > 0)
		{
			szOut[cchOut - 1] = L'\0';
			if (szOut[0])
				return TRUE;
		}
		szOut[0] = L'\0';
	}

	// 3) 再回退：调用方传入的 lpApplicationName
	if (lpApplicationName && lpApplicationName[0])
	{
		wcsncpy(szOut, lpApplicationName, cchOut - 1);
		szOut[cchOut - 1] = L'\0';
		return TRUE;
	}

	// 4) 最后回退：从 lpCommandLine 解析出第一段（可能带引号）
	if (lpCommandLine && lpCommandLine[0])
	{
		LPCWSTR p = lpCommandLine;
		while (*p == L' ' || *p == L'\t') p++;

		DWORD i = 0;
		if (*p == L'"')
		{
			p++;
			while (*p && *p != L'"' && i < cchOut - 1)
				szOut[i++] = *p++;
		}
		else
		{
			while (*p && *p != L' ' && *p != L'\t' && i < cchOut - 1)
				szOut[i++] = *p++;
		}
		szOut[i] = L'\0';
		return i > 0;
	}

	return FALSE;
}

MyDetourProc(has_Return, BOOL, WINAPI, CreateProcessInternalW, (HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo, LPPROCESS_INFORMATION lpProcessInformation, PHANDLE hNewToken))
{
	return g_pHookWinsock->inhook_CreateProcessInternalW(hToken, lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation, hNewToken);
}

// ARM64EC system code can call the internal ARM implementation directly,
// bypassing CreateProcessInternalW's x64 export/FFS. Intercept the public
// boundary as well, preserving its original implementation/trampoline.
MyDetourProc(has_Return, BOOL, WINAPI, CreateProcessW, (
	LPCWSTR application, LPWSTR command, LPSECURITY_ATTRIBUTES processAttributes,
	LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles, DWORD flags,
	LPVOID environment, LPCWSTR directory, LPSTARTUPINFOW startup,
	LPPROCESS_INFORMATION process))
{
	return g_pHookWinsock->inhook_CreateProcessInternalW(NULL, application, command,
		processAttributes, threadAttributes, inheritHandles, flags, environment,
		directory, startup, process, NULL, CallTrampoline(CreateProcessW));
}

static BOOL WINAPI CreateProcessWithoutProxyLaneHook(
	LPCWSTR applicationName,
	LPWSTR commandLine,
	LPSECURITY_ATTRIBUTES processAttributes,
	LPSECURITY_ATTRIBUTES threadAttributes,
	BOOL inheritHandles,
	DWORD creationFlags,
	LPVOID environment,
	LPCWSTR currentDirectory,
	LPSTARTUPINFOW startupInfo,
	LPPROCESS_INFORMATION processInformation)
{
	return CallTrampoline(CreateProcessInternalW)(
		NULL,
		applicationName,
		commandLine,
		processAttributes,
		threadAttributes,
		inheritHandles,
		creationFlags,
		environment,
		currentDirectory,
		startupInfo,
		processInformation,
		NULL);
}

static ULONGLONG QueryProcessCreateTimeValue(HANDLE process)
{
	FILETIME created, exited, kernel, user;
	if (!process || !GetProcessTimes(process, &created, &exited, &kernel, &user))
		return 0;
	return (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) |
		created.dwLowDateTime;
}

static BOOL GetReadableEnvironmentRegionEnd(
	LPCVOID address,
	const BYTE **regionEnd)
{
	if (!address || !regionEnd)
		return FALSE;
	MEMORY_BASIC_INFORMATION memoryInfo;
	if (!VirtualQuery(address, &memoryInfo, sizeof(memoryInfo)) ||
		memoryInfo.State != MEM_COMMIT ||
		(memoryInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
	{
		return FALSE;
	}
	const DWORD readable = PAGE_READONLY | PAGE_READWRITE |
		PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
		PAGE_EXECUTE_WRITECOPY;
	if ((memoryInfo.Protect & readable) == 0)
		return FALSE;
	*regionEnd = static_cast<const BYTE *>(memoryInfo.BaseAddress) +
		memoryInfo.RegionSize;
	return TRUE;
}

template <typename CharType>
static BOOL ReadEnvironmentEntries(
	const CharType *environment,
	std::vector<std::basic_string<CharType> >& entries)
{
	if (!environment)
		return FALSE;
	const size_t maxCharacters = (1024 * 1024) / sizeof(CharType);
	const CharType *entry = environment;
	const BYTE *regionEnd = NULL;
	size_t visited = 0;
	while (visited < maxCharacters)
	{
		if ((!regionEnd || reinterpret_cast<const BYTE *>(entry) >= regionEnd) &&
			!GetReadableEnvironmentRegionEnd(entry, &regionEnd))
			return FALSE;
		size_t length = 0;
		while (visited + length < maxCharacters)
		{
			if ((!regionEnd || reinterpret_cast<const BYTE *>(entry + length) >= regionEnd) &&
				!GetReadableEnvironmentRegionEnd(entry + length, &regionEnd))
				return FALSE;
			if (entry[length] == 0)
				break;
			++length;
		}
		if (visited + length >= maxCharacters)
			return FALSE;
		if (length == 0)
			return TRUE;
		entries.push_back(std::basic_string<CharType>(entry, length));
		entry += length + 1;
		visited += length + 1;
	}
	return FALSE;
}

static BOOL EnvironmentEntryHasName(
	const std::wstring& entry,
	LPCWSTR variableName)
{
	if (entry.empty() || entry[0] == L'=')
		return FALSE;
	const size_t separator = entry.find(L'=');
	return separator != std::wstring::npos &&
		separator == wcslen(variableName) &&
		_wcsnicmp(entry.c_str(), variableName, separator) == 0;
}

static BOOL EnvironmentEntryHasName(
	const std::string& entry,
	LPCSTR variableName)
{
	if (entry.empty() || entry[0] == '=')
		return FALSE;
	const size_t separator = entry.find('=');
	return separator != std::string::npos &&
		separator == strlen(variableName) &&
		_strnicmp(entry.c_str(), variableName, separator) == 0;
}

struct WideEnvironmentLess
{
	bool operator()(const std::wstring& left, const std::wstring& right) const
	{
		return _wcsicmp(left.c_str(), right.c_str()) < 0;
	}
};

struct AnsiEnvironmentLess
{
	bool operator()(const std::string& left, const std::string& right) const
	{
		return _stricmp(left.c_str(), right.c_str()) < 0;
	}
};

template <typename CharType, typename StringType, typename LessType>
static void SerializeEnvironmentEntries(
	std::vector<StringType>& entries,
	std::vector<BYTE>& output)
{
	std::sort(entries.begin(), entries.end(), LessType());
	size_t characterCount = 1;
	for (size_t i = 0; i < entries.size(); ++i)
		characterCount += entries[i].size() + 1;
	// An empty environment block still needs two terminators.
	if (entries.empty())
		++characterCount;
	output.assign(characterCount * sizeof(CharType), 0);
	CharType *writeAt = reinterpret_cast<CharType *>(&output[0]);
	for (size_t i = 0; i < entries.size(); ++i)
	{
		memcpy(writeAt, entries[i].c_str(),
			entries[i].size() * sizeof(CharType));
		writeAt += entries[i].size() + 1;
	}
}

static BOOL BuildWideChildEnvironment(
	LPVOID suppliedEnvironment,
	BOOL addMarker,
	LPCWSTR variableName,
	DWORD deferredSignatureFlags,
	std::vector<BYTE>& output)
{
	const BOOL hasVariableName = variableName && variableName[0];
	LPWCH inherited = NULL;
	const WCHAR *source = static_cast<const WCHAR *>(suppliedEnvironment);
	if (!source)
	{
		inherited = GetEnvironmentStringsW();
		source = inherited;
	}
	std::vector<std::wstring> entries;
	const BOOL read = ReadEnvironmentEntries(source, entries);
	if (inherited)
		FreeEnvironmentStringsW(inherited);
	if (!read)
		return FALSE;

	for (std::vector<std::wstring>::iterator it = entries.begin();
		it != entries.end();)
	{
		if ((hasVariableName && EnvironmentEntryHasName(*it, variableName)) ||
			EnvironmentEntryHasName(*it, PROXYLANE_DEFERRED_CIG_ENV_W))
			it = entries.erase(it);
		else
			++it;
	}
	if (addMarker && hasVariableName)
		entries.push_back(std::wstring(variableName) + L"=1");
	if (deferredSignatureFlags != 0)
	{
		WCHAR flagBuf[16] = { 0 };
		_ultow(deferredSignatureFlags, flagBuf, 10);
		entries.push_back(std::wstring(PROXYLANE_DEFERRED_CIG_ENV_W) + L"=" + flagBuf);
	}
	SerializeEnvironmentEntries<WCHAR, std::wstring, WideEnvironmentLess>(
		entries, output);
	return TRUE;
}

static BOOL BuildAnsiChildEnvironment(
	LPVOID suppliedEnvironment,
	BOOL addMarker,
	LPCWSTR variableName,
	DWORD deferredSignatureFlags,
	std::vector<BYTE>& output)
{
	char ansiName[64] = "";
	const BOOL hasVariableName = variableName && variableName[0] &&
		WideCharToMultiByte(CP_ACP, 0, variableName, -1, ansiName,
			_countof(ansiName), NULL, NULL);

	LPCH inherited = NULL;
	const char *source = static_cast<const char *>(suppliedEnvironment);
	if (!source)
	{
		typedef LPCH (WINAPI *GetEnvironmentStringsAProc)();
		HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
		GetEnvironmentStringsAProc getEnvironmentStringsA = kernel32
			? reinterpret_cast<GetEnvironmentStringsAProc>(
				GetProcAddress(kernel32, "GetEnvironmentStringsA")) : NULL;
		if (!getEnvironmentStringsA)
			return FALSE;
		inherited = getEnvironmentStringsA();
		source = inherited;
	}
	std::vector<std::string> entries;
	const BOOL read = ReadEnvironmentEntries(source, entries);
	if (inherited)
		FreeEnvironmentStringsA(inherited);
	if (!read)
		return FALSE;

	for (std::vector<std::string>::iterator it = entries.begin();
		it != entries.end();)
	{
		if ((hasVariableName && EnvironmentEntryHasName(*it, ansiName)) ||
			EnvironmentEntryHasName(*it, PROXYLANE_DEFERRED_CIG_ENV_A))
			it = entries.erase(it);
		else
			++it;
	}
	if (addMarker && hasVariableName)
		entries.push_back(std::string(ansiName) + "=1");
	if (deferredSignatureFlags != 0)
	{
		char flagBuf[16] = "";
		_ultoa(deferredSignatureFlags, flagBuf, 10);
		entries.push_back(std::string(PROXYLANE_DEFERRED_CIG_ENV_A) + "=" + flagBuf);
	}
	SerializeEnvironmentEntries<char, std::string, AnsiEnvironmentLess>(
		entries, output);
	return TRUE;
}

static BOOL BuildChildEnvironment(
	LPVOID suppliedEnvironment,
	DWORD creationFlags,
	BOOL addMarker,
	LPCWSTR variableName,
	DWORD deferredSignatureFlags,
	std::vector<BYTE>& output)
{
	if ((!variableName || !variableName[0]) && deferredSignatureFlags == 0)
		return FALSE;
	if (creationFlags & CREATE_UNICODE_ENVIRONMENT)
	{
		return BuildWideChildEnvironment(suppliedEnvironment, addMarker,
			variableName, deferredSignatureFlags, output);
	}
	return BuildAnsiChildEnvironment(suppliedEnvironment, addMarker,
		variableName, deferredSignatureFlags, output);
}

class CChildResumeGuard
{
public:
	CChildResumeGuard(HANDLE thread, BOOL ownsSuspension)
		: m_thread(thread), m_armed(ownsSuspension) {}
	~CChildResumeGuard()
	{
		if (m_armed && m_thread)
			ResumeThread(m_thread);
	}
	BOOL Resume()
	{
		if (!m_armed)
			return FALSE;
		if (ResumeThread(m_thread) == static_cast<DWORD>(-1))
			return FALSE;
		m_armed = FALSE;
		return TRUE;
	}
private:
	HANDLE m_thread;
	BOOL m_armed;
};

static BOOL IsSameUserLauncherToken(HANDLE token)
{
	if (!token) return TRUE;
	HANDLE currentToken = NULL;
	if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &currentToken)) return FALSE;
	BYTE targetUser[1024] = {}, currentUser[1024] = {};
	DWORD needed = 0;
	BOOL same = GetTokenInformation(token, TokenUser, targetUser, sizeof(targetUser), &needed) &&
		GetTokenInformation(currentToken, TokenUser, currentUser, sizeof(currentUser), &needed) &&
		EqualSid(reinterpret_cast<TOKEN_USER*>(targetUser)->User.Sid,
			reinterpret_cast<TOKEN_USER*>(currentUser)->User.Sid);
	CloseHandle(currentToken);
	return same;
}

static bool BuildAppsFolderHelper(const AppLauncherHostInfo& host, const CString& pipe,
	const std::wstring& aumid, std::wstring& command)
{
	GUID id; WCHAR idText[40] = {};
	if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, idText, _countof(idText))) return false;
	CString arguments;
	arguments.Format(L"--internal-launch-app \"%s\" \"%s\" \"%s\" %lu %I64u %lu %I64u",
		(LPCWSTR)pipe, idText, aumid.c_str(), host.processId, host.creationTime,
		GetCurrentProcessId(), AppLauncherProtocol::ProcessTime(GetCurrentProcess()));
	command = static_cast<LPCWSTR>(arguments);
	return true;
}

HRESULT CHookWinsock::BuildShellLaunch(LPCWSTR file, LPCWSTR args, LPCWSTR directory, LPCWSTR verb,
	int show, std::wstring& helper, std::wstring& command)
{
	if (!m_psi.bHookCreateProcess) return S_FALSE;
	const auto fail = [&](LPCWSTR stage, HRESULT hr) {
		LogShellLaunchFailure(file, hr, stage, directory);
		return hr;
	};
	if (!file || !*file || show < 0 || show > 11) return fail(L"ValidateRequest", E_INVALIDARG);
	AppLauncherHostInfo host = {};
	CString pipe;
	{ CScopedCriticalSection lock(&m_PRCPipeNameLock); host = m_appLauncherHost; pipe = m_szPRCPipeName; }
	if (host.version != 2 || !host.profile[0] || !host.executable[0]) return fail(L"GetHost", HRESULT_FROM_WIN32(ERROR_NOT_READY));
	std::wstring target(file), resolved;
	if (ShellLaunchHooks::ResolveFile(file, directory, resolved))
		target.swap(resolved);
	else
		target = ShellTarget::StripOneMatchingQuotePair(target);
	if (target.empty() || ShellTarget::HasControlOrQuote(target)) return fail(L"ValidateTarget", E_INVALIDARG);
	if (ShellLaunchHooks::IsHelper(target.c_str(), host.executable)) return S_FALSE;
	const bool standardVerb = !verb || !*verb || !_wcsicmp(verb, L"open") || !_wcsicmp(verb, L"runas");
	const WCHAR appsFolder[] = L"shell:AppsFolder\\";
	const bool packaged = !_wcsnicmp(target.c_str(), appsFolder, _countof(appsFolder)-1) &&
		AppLauncherProtocol::ValidAumid(target.c_str()+_countof(appsFolder)-1);
	if (packaged) target.erase(0, _countof(appsFolder)-1);
	helper = host.executable;
	std::wstring aumid;
	const std::wstring originalCommand = ShellLaunchHooks::Quote(target) + L" " + (args ? args : L"");
	// Explorer is only an activation request here. Preserve the existing helper's
	// activation-only lifetime; waiting for the packaged app would hang installers
	// which wait for Explorer before signalling the newly activated app.
	if (AppLauncherProtocol::ParseExplorerLaunch(target.c_str(), originalCommand.c_str(), aumid))
	{
		if (!standardVerb) return fail(L"ValidateVerb", HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
		return BuildAppsFolderHelper(host, pipe, aumid, command) ? S_OK : fail(L"BuildAppsFolderHelper", E_FAIL);
	}
	if (packaged && !standardVerb) return fail(L"ValidateVerb", HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED));
	WCHAR cwd[32768] = {};
	DWORD length = directory && *directory ? GetFullPathNameW(directory, _countof(cwd), cwd, NULL) : GetCurrentDirectoryW(_countof(cwd), cwd);
	if (!length || length >= _countof(cwd)) {
		const DWORD error = length ? ERROR_INSUFFICIENT_BUFFER : ::GetLastError();
		return fail(L"ResolveWorkingDirectory", HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_PARAMETER));
	}
	HookNewProcessInfo child = {};
	wcsncpy_s(child.szAppPath, target.c_str(), _TRUNCATE);
	CPRCPipeClient client;
	if (!client.Connect(GetPRCPipeName())) return fail(L"ConnectHost", HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED));

	bool resolvedByHost = false;
	const size_t argsLen = args ? wcslen(args) : 0;
	const size_t verbLen = verb ? wcslen(verb) : 0;
	if (!packaged && target.size() < _countof(((ShellLaunchQueryRequest*)0)->file) &&
		argsLen < _countof(((ShellLaunchQueryRequest*)0)->parameters) &&
		length < _countof(((ShellLaunchQueryRequest*)0)->directory) &&
		verbLen < _countof(((ShellLaunchQueryRequest*)0)->verb))
	{
		std::unique_ptr<ShellLaunchQueryRequest> query(new (std::nothrow) ShellLaunchQueryRequest());
		if (!query) return fail(L"BuildQuery", E_OUTOFMEMORY);
		query->callerPid = GetCurrentProcessId();
		query->show = show;
		wcsncpy_s(query->file, target.c_str(), _TRUNCATE);
		if (args && *args) wcsncpy_s(query->parameters, args, _TRUNCATE);
		wcsncpy_s(query->directory, cwd, _TRUNCATE);
		if (verb && *verb) wcsncpy_s(query->verb, verb, _TRUNCATE);
		ShellLaunchQueryResponse response = {};
		bool supported = false;
		if (client.PRCResolveShellLaunch(query.get(), &response, &supported))
		{
			resolvedByHost = true;
			if (response.decision == SHELL_LAUNCH_DECISION_PASSTHROUGH) return S_FALSE;
			// The host already logged its resolution failure with the original reason.
			if (response.decision == SHELL_LAUNCH_DECISION_BLOCK)
				return HRESULT_FROM_WIN32(response.errorCode ? response.errorCode : ERROR_NOT_SUPPORTED);
		}
		else if (supported)
		{
			return fail(L"QueryHost", HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED));
		}
	}
	if (!resolvedByHost)
	{
		if (!standardVerb) return S_FALSE;
		// Fallback for hosts that do not advertise PRCPD_RESOLVE_SHELL_LAUNCH.
		if (AppPaths::IsExecutableFile(target.c_str(), GetFileAttributesW(target.c_str()))) {
			if (ShellUiAccess::Requested(target.c_str())) return S_FALSE;
			bool replied = false;
			if (!client.PRCShouldInjectNewProcess(&child, false, true, &replied))
				return replied ? S_FALSE : fail(L"QueryChildPolicy", HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED));
		}
	}
	// Let the same PL launch entry point handle every target, including links,
	// associations and scripts. Failure must never fall back to Explorer silently.
	command = L"--auto --profile " + ShellLaunchHooks::Quote(host.profile) + L" --wait-exit --literal-arguments --run " +
		ShellLaunchHooks::Quote(target) + L" --working-directory " + ShellLaunchHooks::Quote(cwd);
	if (packaged) command += L" --packaged";
	WCHAR display[40]; swprintf_s(display, L" --show-window %d", show); command += display;
	// Ordinary helpers also report association/URL resolution failures to this host.
	command += L" --shell-pipe " + ShellLaunchHooks::Quote(static_cast<LPCWSTR>(CStringW(pipe)));
	if (verb && !_wcsicmp(verb, L"runas")) command += L" --elevated";
	else if (verb && *verb && _wcsicmp(verb, L"open")) command += L" --shell-verb " + ShellLaunchHooks::Quote(verb);
	if (args && *args) command += L" -- " + std::wstring(args);
	return command.size() + helper.size() + 4 < 32767 ? S_OK : fail(L"BuildCommand", HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE));
}

void CHookWinsock::LogShellLaunchFailure(LPCWSTR file, HRESULT error, LPCWSTR stage, LPCWSTR directory)
{
	WCHAR processPath[MAX_PATH] = {};
	const DWORD len = GetModuleFileNameW(NULL, processPath, _countof(processPath));
	if (!len || len >= _countof(processPath)) wcscpy_s(processPath, L"Unknown process");
	LPCWSTR processName = wcsrchr(processPath, L'\\');
	processName = processName ? processName + 1 : processPath;

	const CString message = ShellLaunchDiagnostics::Blocked(processName, GetCurrentProcessId(), stage, error, file, directory);
	OutputDebugStringW(message);
	CScopedCriticalSection lock(&m_RequestPipeLock);
	if (EnsureRequestPipe() && !m_RequestPipe.PRCLogtext(message)) m_RequestPipe.Disconnect();
}

bool CHookWinsock::IsShellHelper(LPCWSTR application, LPCWSTR command, LPCWSTR directory)
{
	AppLauncherHostInfo host = {};
	{ CScopedCriticalSection lock(&m_PRCPipeNameLock); host = m_appLauncherHost; }
	if (!host.executable[0]) return false;
	int count = 0;
	LPWSTR* argv = !application && command ? CommandLineToArgvW(command, &count) : NULL;
	LPCWSTR candidate = application ? application : (argv && count ? argv[0] : NULL);
	std::wstring image;
	const bool helper = ShellLaunchHooks::MightBeHelper(candidate, host.executable) &&
		ShellLaunchHooks::ResolveExecutable(candidate, directory, image) &&
		ShellLaunchHooks::IsHelper(image.c_str(), host.executable);
	if (argv) LocalFree(argv);
	return helper;
}

bool CHookWinsock::TryCreateAppLauncher(
	HANDLE hToken, LPCWSTR lpApplicationName, LPCWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation, PHANDLE hNewToken, BOOL& created)
{
	// A real, short-lived PL process replaces only the simple AppsFolder launcher.
	// Its original suspension belongs to the caller; do not activate the app here.
	CString launchCommand(lpCommandLine ? lpCommandLine : L"");
	launchCommand.MakeLower();
	if (launchCommand.Find(L"shell:appsfolder\\") < 0)
		return false;

	AppLauncherHostInfo host = {};
	CString pipe;
	{
		CScopedCriticalSection lock(&m_PRCPipeNameLock);
		host = m_appLauncherHost;
		pipe = m_szPRCPipeName;
	}
	auto logLauncher = [&](LPCWSTR reason, DWORD pid, DWORD error) {
		const DWORD savedError = ::GetLastError();
		CString message;
		message.Format(L"AppsFolder helper: %s; flags=0x%08lX, token=%u, tokenOut=%u, host=%lu/v%lu, helper=%lu, error=%lu, image=%s",
			reason, dwCreationFlags, hToken != NULL, hNewToken != NULL,
			host.processId, host.version, pid, error, lpApplicationName ? lpApplicationName : L"(command line)");
		ATLTRACE(L"%s\r\n", static_cast<LPCWSTR>(message));
		// Successful creation is an intermediate step. The host logs the final
		// activation/Hook result; retain failures and skips in the run log.
		if (!pid || error)
		{
			CScopedCriticalSection lock(&m_RequestPipeLock);
			if (EnsureRequestPipe() && !m_RequestPipe.PRCLogtext(message)) m_RequestPipe.Disconnect();
		}
		::SetLastError(savedError);
	};

	std::wstring appAumid;
	LPCWSTR skipped = NULL;
	if (!AppLauncherProtocol::ParseExplorerLaunch(lpApplicationName, lpCommandLine, appAumid)) skipped = L"skipped: command/image mismatch";
	else if (!lpStartupInfo || !lpProcessInformation) skipped = L"skipped: missing startup/output";
	// Replacing a debuggee changes the caller's debug event stream. All
	// other flags are forwarded unchanged and validated by Windows.
	else if (dwCreationFlags & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) skipped = L"skipped: debugger launch";
	else if (!IsWin8OrLater()) skipped = L"skipped: unsupported OS";
	else if ((host.version != 1 && host.version != 2) || !host.executable[0]) skipped = L"skipped: host capability unavailable";
	else if (!IsSameUserLauncherToken(hToken)) skipped = L"skipped: different user or unreadable token";
	if (skipped)
	{
		logLauncher(skipped, 0, ::GetLastError());
		return false;
	}

	std::wstring helperArguments;
	if (!BuildAppsFolderHelper(host, pipe, appAumid, helperArguments))
	{
		logLauncher(L"skipped: request ID creation failed", 0, ::GetLastError());
		return false;
	}
	CString command((ShellLaunchHooks::Quote(host.executable) + L" " + helperArguments).c_str());

	std::vector<BYTE> environment;
	if (m_ChildGuardInstalled && !BuildChildEnvironment(
		lpEnvironment, dwCreationFlags, FALSE, m_ChildGuardName, 0, environment))
	{
		logLauncher(L"skipped: environment preparation failed", 0, ::GetLastError());
		return false;
	}
	LPVOID helperEnvironment = m_ChildGuardInstalled ? &environment[0] : lpEnvironment;
	// Forward the token, output token, flags and complete STARTUPINFOEX unchanged.
	created = CallTrampoline(CreateProcessInternalW)(hToken, host.executable, command.GetBuffer(),
		lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, helperEnvironment,
		lpCurrentDirectory, lpStartupInfo, lpProcessInformation, hNewToken);
	const DWORD error = ::GetLastError();
	command.ReleaseBuffer();
	logLauncher(created ? L"created" : L"creation failed",
		created ? lpProcessInformation->dwProcessId : 0, created ? 0 : error);
	::SetLastError(error);
	return true; // A failed helper creation must not fall through and launch Explorer.
}

BOOL WINAPI CHookWinsock::inhook_CreateProcessInternalW(
	HANDLE hToken, LPCWSTR lpApplicationName, LPWSTR lpCommandLine,
	LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes,
	BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment,
	LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
	LPPROCESS_INFORMATION lpProcessInformation, PHANDLE hNewToken,
	decltype(&::CreateProcessW) publicEntry)
{
	const auto create = [&](DWORD flags, LPVOID environment) -> BOOL
	{
		if (publicEntry)
			return publicEntry(lpApplicationName, lpCommandLine, lpProcessAttributes,
				lpThreadAttributes, bInheritHandles, flags, environment, lpCurrentDirectory,
				lpStartupInfo, lpProcessInformation);
		return CallTrampoline(CreateProcessInternalW)(hToken, lpApplicationName, lpCommandLine,
			lpProcessAttributes, lpThreadAttributes, bInheritHandles, flags, environment,
			lpCurrentDirectory, lpStartupInfo, lpProcessInformation, hNewToken);
	};
	if (!m_psi.bHookCreateProcess || TlsGetValue(m_ProcessCreationTls))
		return create(dwCreationFlags, lpEnvironment);

	// Shell's helper must run as an ordinary PL CLI, without our DLL or the
	// child's injection guard marker. This also prevents recursive CLI forwarding.
	if (IsShellHelper(lpApplicationName, lpCommandLine, lpCurrentDirectory)) {
		std::vector<BYTE> environment;
		if (m_ChildGuardInstalled && !BuildChildEnvironment(lpEnvironment, dwCreationFlags, FALSE, m_ChildGuardName, 0, environment)) return FALSE;
		return create(dwCreationFlags, environment.empty() ? lpEnvironment : environment.data());
	}

	BOOL helperCreated = FALSE;
	if (TryCreateAppLauncher(hToken, lpApplicationName, lpCommandLine,
		lpProcessAttributes, lpThreadAttributes, bInheritHandles, dwCreationFlags, lpEnvironment,
		lpCurrentDirectory, lpStartupInfo, lpProcessInformation, hNewToken, helperCreated))
		return helperCreated;

	const DWORD originalCreationFlags = dwCreationFlags;
	//如果没标志挂起主线程， 则修改之
	const BOOL bSuspend = (originalCreationFlags & CREATE_SUSPENDED) == 0;
	if (bSuspend)
	{
		dwCreationFlags |= CREATE_SUSPENDED;
	}

	SIZE_T mitigationPolicySize = 0;
	DWORD64* pMitigationPolicy = NULL;
	if (originalCreationFlags & EXTENDED_STARTUPINFO_PRESENT)
	{
		pMitigationPolicy = DeferredMitigationPolicy::FindMitigationPolicyInStartupInfo(lpStartupInfo, &mitigationPolicySize);
	}
	DeferredMitigationPolicy::CScopedMitigationDeferral mitigationDeferral(pMitigationPolicy, mitigationPolicySize);
	const DWORD deferredSignatureFlags = mitigationDeferral.GetDeferredSignatureFlags();
	const BOOL addDeferredCig = (deferredSignatureFlags != 0);

	std::vector<BYTE> childEnvironment;
	LPVOID effectiveEnvironment = lpEnvironment;
	// NULL normally inherits the marker automatically.  Explicit environment
	// blocks must receive it.  Conversely, a caller-owned CREATE_SUSPENDED child
	// must never carry ProxyLane's marker because ProxyLane does not own that
	// suspension.
	const BOOL mustRewriteEnvironment = (m_ChildGuardInstalled &&
		((bSuspend && lpEnvironment != NULL) || !bSuspend)) || addDeferredCig;
	if (mustRewriteEnvironment && BuildChildEnvironment(
		lpEnvironment,
		originalCreationFlags,
		bSuspend,
		m_ChildGuardName,
		deferredSignatureFlags,
		childEnvironment))
	{
		effectiveEnvironment = &childEnvironment[0];
	}

	// A public call may nest KernelBase and the internal export. The outermost
	// hook alone owns suspension, environment rewriting, notification and resume.
	BOOL bRetVal;
	DWORD creationError;
	{
		struct CreationScope
		{
			DWORD index;
			BOOL entered;
			explicit CreationScope(DWORD value) : index(value),
				entered(TlsSetValue(value, reinterpret_cast<LPVOID>(1))) {}
			~CreationScope()
			{
				DWORD error = ::GetLastError();
				if (entered) TlsSetValue(index, NULL);
				::SetLastError(error);
			}
		} scope(m_ProcessCreationTls);
		if (!scope.entered) return FALSE;
		bRetVal = create(dwCreationFlags, effectiveEnvironment);
		creationError = ::GetLastError();
	}
	mitigationDeferral.Restore();
	if (bRetVal)
		FinishChildCreation(lpProcessInformation, bSuspend, lpApplicationName, lpCommandLine);
	SetLastError(creationError);
	return bRetVal;
}

void CHookWinsock::FinishChildCreation(LPPROCESS_INFORMATION lpProcessInformation,
	BOOL bSuspend, LPCWSTR lpApplicationName, LPCWSTR lpCommandLine)
{
	CChildResumeGuard resumeGuard(lpProcessInformation->hThread, bSuspend);
	const CString sessionPipe = GetPRCPipeName();
	CPRCPipeClient PRCPipeClient;
	BOOL pipeConnected = FALSE;
	HookNewProcessInfo hnpi = {0};
	hnpi.dwProcessId = lpProcessInformation->dwProcessId;
	hnpi.dwThreadId = lpProcessInformation->dwThreadId;
	hnpi.processCreateTime = QueryProcessCreateTimeValue(
		lpProcessInformation->hProcess);
	do
	{
		if (!PRCPipeClient.Connect(sessionPipe))
			break;
		pipeConnected = TRUE;

		ResolveChildAppPath(lpProcessInformation->hProcess, lpApplicationName, lpCommandLine, hnpi.szAppPath, MAX_PATH);

		if (lpCommandLine)
		{
			wcsncpy(hnpi.szCommandLine, lpCommandLine, MAX_PATH - 1);
			hnpi.szCommandLine[MAX_PATH - 1] = L'\0';
		}
		hnpi.dwProcessId = lpProcessInformation->dwProcessId;
		hnpi.dwThreadId = lpProcessInformation->dwThreadId;
		if (!PRCPipeClient.PRCShouldInjectNewProcess(&hnpi))
		{
			break;
		}

		CStringA pipeName(sessionPipe);
		const BOOL injectionSucceeded = ProxyLaneInjectSuspendedProcess(
			lpProcessInformation->hProcess,
			lpProcessInformation->hThread,
			lpProcessInformation->dwProcessId,
			lpProcessInformation->dwThreadId,
			pipeName,
			CreateProcessWithoutProxyLaneHook);
		if (!injectionSucceeded)
		{
			const DWORD error = ::GetLastError();
			CString message;
			message.Format(L"Child injection failed: parent=%lu, child=%lu, error=%lu (0x%08lX), image=%s",
				GetCurrentProcessId(), hnpi.dwProcessId, error, error, hnpi.szAppPath);
			PRCPipeClient.PRCLogtext(message);
		}
		PRCPipeClient.PRCNotifyChildInjectionResult(&hnpi, injectionSucceeded);

	} while (FALSE);

	// Only record the exclusion after the suspension that ProxyLane added has
	// actually been released.  Recording first could hide the exact orphan
	// process that the watchdog is intended to recover.
	if (bSuspend && resumeGuard.Resume() && pipeConnected)
	{
		PRCPipeClient.PRCNotifyChildReleased(&hnpi);
	}
	PRCPipeClient.Disconnect();
}

MyDetourProc(has_Return, BOOL, WINAPI, CreateProcessWithLogonW, (
	LPCWSTR username, LPCWSTR domain, LPCWSTR password, DWORD logonFlags,
	LPCWSTR applicationName, LPWSTR commandLine, DWORD creationFlags,
	LPVOID environment, LPCWSTR currentDirectory, LPSTARTUPINFOW startup,
	LPPROCESS_INFORMATION process))
{
	return g_pHookWinsock->inhook_CreateProcessWithLogonW(username, domain,
		password, logonFlags, applicationName, commandLine, creationFlags,
		environment, currentDirectory, startup, process);
}

BOOL WINAPI CHookWinsock::inhook_CreateProcessWithLogonW(
	LPCWSTR username, LPCWSTR domain, LPCWSTR password, DWORD logonFlags,
	LPCWSTR applicationName, LPWSTR commandLine, DWORD creationFlags,
	LPVOID environment, LPCWSTR currentDirectory, LPSTARTUPINFOW startup,
	LPPROCESS_INFORMATION process)
{
	if (!m_psi.bHookCreateProcess || TlsGetValue(m_ProcessCreationTls))
		return CallTrampoline(CreateProcessWithLogonW)(username, domain, password,
			logonFlags, applicationName, commandLine, creationFlags, environment,
			currentDirectory, startup, process);

	const BOOL ownsSuspension = (creationFlags & CREATE_SUSPENDED) == 0;
	std::vector<BYTE> childEnvironment;
	// NULL asks Windows to build the OTHER user's environment. Never replace
	// it with the caller's environment (or perform a second credential logon).
	if (environment && m_ChildGuardInstalled && BuildChildEnvironment(
		environment, creationFlags, ownsSuspension, m_ChildGuardName, 0,
		childEnvironment))
		environment = &childEnvironment[0];

	// Some Windows implementations can nest the internal creation API.
	// Suppress only this thread's nested hook, so injection happens once.
	if (!TlsSetValue(m_ProcessCreationTls, reinterpret_cast<LPVOID>(1)))
		return FALSE;
	BOOL created = CallTrampoline(CreateProcessWithLogonW)(username, domain,
		password, logonFlags, applicationName, commandLine,
		creationFlags | CREATE_SUSPENDED, environment, currentDirectory, startup, process);
	const DWORD creationError = ::GetLastError();
	TlsSetValue(m_ProcessCreationTls, NULL);
	if (created)
		FinishChildCreation(process, ownsSuspension, applicationName, commandLine);
	SetLastError(creationError);
	return created;
}

MyDetourProc(has_Return, int, WSAAPI, WSAIoctl, (
	SOCKET s,
	DWORD dwIoControlCode,
	LPVOID lpvInBuffer,
	DWORD cbInBuffer,
	LPVOID lpvOutBuffer,
	DWORD cbOutBuffer,
	LPDWORD lpcbBytesReturned,
	LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
	))
{
	return g_pHookWinsock->inhook_WSAIoctl(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);
}

int WSAAPI CHookWinsock::inhook_WSAIoctl(
	SOCKET s,
	DWORD dwIoControlCode,
	LPVOID lpvInBuffer,
	DWORD cbInBuffer,
	LPVOID lpvOutBuffer,
	DWORD cbOutBuffer,
	LPDWORD lpcbBytesReturned,
	LPWSAOVERLAPPED lpOverlapped,
	LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
	)
{
	int ret = CallTrampoline(WSAIoctl)(s, dwIoControlCode, lpvInBuffer, cbInBuffer, lpvOutBuffer, cbOutBuffer, lpcbBytesReturned, lpOverlapped, lpCompletionRoutine);

	if (ret == 0)
	{
#ifndef WSAID_CONNECTEX
#define WSAID_CONNECTEX \
		{ 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } }
#endif
		static GUID guid_WSAID_CONNECTEX = WSAID_CONNECTEX;
		if (lpvInBuffer && lpvOutBuffer
			&& cbInBuffer == sizeof(GUID)
			&& memcmp(&guid_WSAID_CONNECTEX, lpvInBuffer, 16) == 0
			&& cbOutBuffer >= sizeof(void*)
			)
		{
			*(void**)&Original_ConnectEx = *(void**)lpvOutBuffer;
			*(void**)lpvOutBuffer = hook_ConnectEx;
		}
#ifndef WSAID_WSASENDMSG
#define WSAID_WSASENDMSG \
	{0xa441e712,0x754f,0x43ca,{0x84,0xa7,0x0d,0xee,0x44,0xcf,0x60,0x6d}}
#endif
		static GUID guid_WSAID_WSASENDMSG = WSAID_WSASENDMSG;
		if (lpvInBuffer && lpvOutBuffer && cbInBuffer == sizeof(GUID) &&
			cbOutBuffer >= sizeof(void*) &&
			memcmp(&guid_WSAID_WSASENDMSG, lpvInBuffer, sizeof(GUID)) == 0)
		{
			*(void**)&Original_WSASendMsg = *(void**)lpvOutBuffer;
			*(void**)lpvOutBuffer = hook_WSASendMsg;
		}
	}
	return ret;
}

void CHookWinsock::NotifyQuicUdp()
{
    if(!BrowserQuicPolicy::Enabled()||m_psi.bBlockUDP||!m_psi.bHookUDP)return;
    int error=WSAGetLastError();
    BrowserQuicPolicy::OnUdp();
    if(!BrowserQuicPolicy::NeedsPublish()){WSASetLastError(error);return;}
    CScopedCriticalSection pipeLock(&m_RequestPipeLock);
    if(EnsureRequestPipe())BrowserQuicPolicy::Publish(m_RequestPipe);
    WSASetLastError(error);
}
void CHookWinsock::NotifyConnectedQuicUdp(SOCKET s)
{
    if (m_HackedSocket.NeedsPeerUpdate(s)) SyncUdpPeer(s);
    if(!BrowserQuicPolicy::Enabled()||m_psi.bBlockUDP||!m_psi.bHookUDP)return;
    size_t maxPayload=0;
    if(m_HackedSocket.GetConnectedUDPMaxPayload(s,&maxPayload))NotifyQuicUdp();
}
MyDetourProc(has_Return, HMODULE, WINAPI, LoadLibraryExW, (LPCWSTR path,HANDLE file,DWORD flags))
{
    HMODULE result=Original_LoadLibraryExW(path,file,flags);DWORD error=GetLastError();
    if(result)BrowserQuicPolicy::ModuleLoaded(path,flags);
    SetLastError(error);return result;
}
MyDetourProc(has_Return, int, WSAAPI, send, (SOCKET s,const char* data,int len,int flags))
{
    if(g_pHookWinsock)g_pHookWinsock->NotifyConnectedQuicUdp(s);
    return Original_send(s,data,len,flags);
}
MyDetourProc(has_Return, int, WSAAPI, WSASend, (SOCKET s,LPWSABUF buffers,DWORD count,LPDWORD sent,DWORD flags,LPWSAOVERLAPPED ov,LPWSAOVERLAPPED_COMPLETION_ROUTINE completion))
{
    if(g_pHookWinsock)g_pHookWinsock->NotifyConnectedQuicUdp(s);
    return Original_WSASend(s,buffers,count,sent,flags,ov,completion);
}

// Only installed when BlockPing is enabled. Use real local ICMP replies and
// leave reply buffers, events and APC callbacks entirely owned by Windows.
// No static TLS, per-request state or completion hooks are needed on XP.
// FARPROC matches the XP icmpapi.h callback ABI; it is only forwarded here.
static BOOL PingOptionsAllowed(PIP_OPTION_INFORMATION options)
{
	// An IP source-route option could override the loopback destination. Do
	// not allow it to turn this policy into an external packet; fail closed.
	if (options && options->OptionsSize)
	{
		SetLastError(ERROR_NOT_SUPPORTED);
		return FALSE;
	}
	return TRUE;
}

MyDetourProc(has_Return, DWORD, WINAPI, IcmpSendEcho, (HANDLE handle,
	IPAddr destination, LPVOID data, WORD size, PIP_OPTION_INFORMATION options,
	LPVOID reply, DWORD capacity, DWORD timeout))
{
	if (!PingOptionsAllowed(options)) return 0;
	return Original_IcmpSendEcho(handle, htonl(INADDR_LOOPBACK), data, size,
		options, reply, capacity, timeout);
}

MyDetourProc(has_Return, DWORD, WINAPI, IcmpSendEcho2, (HANDLE handle,
	HANDLE event, FARPROC callback, PVOID context, IPAddr destination,
	LPVOID data, WORD size, PIP_OPTION_INFORMATION options,
	LPVOID reply, DWORD capacity, DWORD timeout))
{
	if (!PingOptionsAllowed(options)) return 0;
	return Original_IcmpSendEcho2(handle, event, callback, context,
		htonl(INADDR_LOOPBACK), data, size, options, reply, capacity, timeout);
}

MyDetourProc(has_Return, DWORD, WINAPI, IcmpSendEcho2Ex, (HANDLE handle,
	HANDLE event, FARPROC callback, PVOID context, IPAddr source, IPAddr destination,
	LPVOID data, WORD size, PIP_OPTION_INFORMATION options,
	LPVOID reply, DWORD capacity, DWORD timeout))
{
	if (!PingOptionsAllowed(options)) return 0;
	// An explicitly selected external source is incompatible with loopback.
	return Original_IcmpSendEcho2Ex(handle, event, callback, context,
		htonl(INADDR_LOOPBACK), htonl(INADDR_LOOPBACK), data, size,
		options, reply, capacity, timeout);
}

MyDetourProc(has_Return, DWORD, WINAPI, Icmp6SendEcho2, (HANDLE handle,
	HANDLE event, FARPROC callback, PVOID context, SOCKADDR_IN6* source,
	SOCKADDR_IN6* destination, LPVOID data, WORD size,
	PIP_OPTION_INFORMATION options, LPVOID reply, DWORD capacity, DWORD timeout))
{
	if (!source || !destination) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
	if (!PingOptionsAllowed(options)) return 0;
	// Constant storage outlives asynchronous requests. Never change the
	// caller's sockaddr or carry an external interface scope into loopback.
	static const SOCKADDR_IN6 loopback = {AF_INET6, 0, 0, IN6ADDR_LOOPBACK_INIT, 0};
	return Original_Icmp6SendEcho2(handle, event, callback, context,
		const_cast<SOCKADDR_IN6*>(&loopback), const_cast<SOCKADDR_IN6*>(&loopback),
		data, size, options, reply, capacity, timeout);
}

BOOL CHookWinsock::HookWinsock()
{
	if (m_ProcessCreationTls == TLS_OUT_OF_INDEXES)
		return SetHookFailure(m_tlsError, "allocate-tls", "kernel32.dll", "TlsAlloc");
	if (m_psi.bHookCreateProcess && !ShellLaunchHooks::Initialize(
		[](LPCWSTR file, LPCWSTR args, LPCWSTR directory, LPCWSTR verb, int show, std::wstring& helper, std::wstring& command) {
			return g_pHookWinsock->BuildShellLaunch(file, args, directory, verb, show, helper, command);
		}, [](LPCWSTR file, HRESULT error, LPCWSTR stage, LPCWSTR directory) {
			g_pHookWinsock->LogShellLaunchFailure(file, error, stage, directory);
		}))
		return SetHookFailure(::GetLastError(), "initialize-shell-hooks", "shell32.dll", "ShellExecuteExW");
	int i;
	for (i = 0; i < HOOKMODULE_COUNT; i++)
	{
		if (i == HOOKMODULE_IPHLPAPI && !m_psi.bBlockPing) continue;
		if (!GetModuleHandleA(m_ModuleName[i]) && !LoadLibraryA(m_ModuleName[i]))
		{
			return SetHookFailure(::GetLastError(), "LoadLibraryA", m_ModuleName[i], "LoadLibraryA");
		}
	}

#define _EHF(method) HOOKAPI_##method
#define _HOOKFUNC(method) hook_##method
#define _TRAMPFUNC(method) reinterpret_cast<PVOID*>(&Original_##method)

	do
	{
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(connect), "connect", _HOOKFUNC(connect), _TRAMPFUNC(connect)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(WSAConnect), "WSAConnect", _HOOKFUNC(WSAConnect), _TRAMPFUNC(WSAConnect)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(gethostbyname), "gethostbyname", _HOOKFUNC(gethostbyname), _TRAMPFUNC(gethostbyname)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(WSAAsyncGetHostByName), "WSAAsyncGetHostByName", _HOOKFUNC(WSAAsyncGetHostByName), _TRAMPFUNC(WSAAsyncGetHostByName)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(getaddrinfo), "getaddrinfo", _HOOKFUNC(getaddrinfo), _TRAMPFUNC(getaddrinfo)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(getpeername), "getpeername", _HOOKFUNC(getpeername), _TRAMPFUNC(getpeername)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(closesocket), "closesocket", _HOOKFUNC(closesocket), _TRAMPFUNC(closesocket)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(sendto), "sendto", _HOOKFUNC(sendto), _TRAMPFUNC(sendto)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(WSASendTo), "WSASendTo", _HOOKFUNC(WSASendTo), _TRAMPFUNC(WSASendTo)))
			break;
		if (!HookAPI(HOOKMODULE_WS2_32, _EHF(WSAIoctl), "WSAIoctl", _HOOKFUNC(WSAIoctl), _TRAMPFUNC(WSAIoctl)))
			break;

		if (m_psi.bBlockPing)
		{
			// XP exports the first two. Later IPv4 and optional IPv6 APIs are
			// discovered dynamically, never added to the DLL import table.
			HMODULE icmp = NULL;
			// ICMP clients may load/free iphlpapi themselves. Keep its patched
			// code and asynchronous system work alive for the process lifetime.
			// GetModuleHandleEx is available on XP; this runs outside DllMain.
			if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_PIN,
				m_ModuleName[HOOKMODULE_IPHLPAPI], &icmp))
				return SetHookFailure(::GetLastError(), "pin-module", m_ModuleName[HOOKMODULE_IPHLPAPI], "GetModuleHandleExA");
			if (!HookAPI(HOOKMODULE_IPHLPAPI, _EHF(IcmpSendEcho), "IcmpSendEcho", _HOOKFUNC(IcmpSendEcho), _TRAMPFUNC(IcmpSendEcho)) ||
				!HookAPI(HOOKMODULE_IPHLPAPI, _EHF(IcmpSendEcho2), "IcmpSendEcho2", _HOOKFUNC(IcmpSendEcho2), _TRAMPFUNC(IcmpSendEcho2))) break;
			if (GetProcAddress(icmp, "IcmpSendEcho2Ex") &&
				!HookAPI(HOOKMODULE_IPHLPAPI, _EHF(IcmpSendEcho2Ex), "IcmpSendEcho2Ex", _HOOKFUNC(IcmpSendEcho2Ex), _TRAMPFUNC(IcmpSendEcho2Ex))) break;
			if (GetProcAddress(icmp, "Icmp6SendEcho2") &&
				!HookAPI(HOOKMODULE_IPHLPAPI, _EHF(Icmp6SendEcho2), "Icmp6SendEcho2", _HOOKFUNC(Icmp6SendEcho2), _TRAMPFUNC(Icmp6SendEcho2))) break;
		}

		if (IsVistaOrLater())
		{
			if (!HookAPI(HOOKMODULE_WS2_32, _EHF(GetAddrInfoW), "GetAddrInfoW", _HOOKFUNC(GetAddrInfoW), _TRAMPFUNC(GetAddrInfoW)))
				break;
			if (!HookAPI(HOOKMODULE_WS2_32, _EHF(GetAddrInfoExW), "GetAddrInfoExW", _HOOKFUNC(GetAddrInfoExW), _TRAMPFUNC(GetAddrInfoExW)))
				break;
		}

		//
		if (m_psi.bHookCreateProcess)
		{
			//if(!CloneModule("Kernel32.dll", &m_CloneModule[HOOKMODULE_KERNEL32]))
			//	break;

			//ATLTRACE("Kernel32.dll : 0x%.8x | 0x%.8x", m_CloneModule[HOOKMODULE_KERNEL32].pOldBaseAddr, m_CloneModule[HOOKMODULE_KERNEL32].pNewBaseAddr);

			if (!HookAPI(HOOKMODULE_KERNEL32, _EHF(CreateProcessInternalW), "CreateProcessInternalW", _HOOKFUNC(CreateProcessInternalW), _TRAMPFUNC(CreateProcessInternalW)))
				break;
			if (!HookAPI(HOOKMODULE_ADVAPI32, _EHF(CreateProcessWithLogonW), "CreateProcessWithLogonW", _HOOKFUNC(CreateProcessWithLogonW), _TRAMPFUNC(CreateProcessWithLogonW)))
				break;
#if defined(_M_IX86) || (defined(_M_X64) && !defined(_M_ARM64EC))
			// The public boundary is needed only by Intel emulation on ARM64.
			// Native x86/x64 Windows retains its original process API hook set.
			ProcessArchitecture::ProcessInfo current;
			if (!ProcessArchitecture::Query(GetCurrentProcess(), current))
				return SetHookFailure(::GetLastError(), "query-architecture", "kernel32.dll", "CreateProcessW");
			if (ProcessArchitecture::NeedsPublicCreateProcessHook(current) &&
				!HookAPI(HOOKMODULE_KERNEL32, _EHF(CreateProcessW), "CreateProcessW",
					_HOOKFUNC(CreateProcessW), _TRAMPFUNC(CreateProcessW))) break;
#endif
		}

        if(BrowserQuicPolicy::Enabled()) {
            // Prefer KernelBase's actual loader export; older systems fall
            // back to Kernel32. Install one hook, independent of process APIs.
            bool prepared=HookAPI(HOOKMODULE_LIBRARYLOADER,_EHF(LoadLibraryExW),"LoadLibraryExW",_HOOKFUNC(LoadLibraryExW),_TRAMPFUNC(LoadLibraryExW))
                &&HookAPI(HOOKMODULE_WS2_32,_EHF(send),"send",_HOOKFUNC(send),_TRAMPFUNC(send))
                &&HookAPI(HOOKMODULE_WS2_32,_EHF(WSASend),"WSASend",_HOOKFUNC(WSASend),_TRAMPFUNC(WSASend));
            if(prepared && ApplyHooks(true))return TRUE;
            // Optional compatibility must not prevent ordinary proxy injection.
            // Failed Detours transactions have rolled back the entire batch.
            for(int i=HOOKAPI_LoadLibraryExW;i<HOOKAPI_COUNT;++i)m_HookedInfo[i]={};
            BrowserQuicPolicy::SetupFailed();
        }
        return ApplyHooks(true);
	} while (FALSE);

	return FALSE;
}

int WSAAPI Bypass_connect(SOCKET s, const sockaddr* name, int length)
{
	return (Original_connect ? Original_connect : ::connect)(s, name, length);
}

hostent* WSAAPI Bypass_gethostbyname(const char* name)
{
	return (Original_gethostbyname ? Original_gethostbyname : ::gethostbyname)(name);
}

HANDLE WSAAPI Bypass_WSAAsyncGetHostByName(HWND window, unsigned int message, const char* name, char* buffer, int length)
{
	return (Original_WSAAsyncGetHostByName ? Original_WSAAsyncGetHostByName : ::WSAAsyncGetHostByName)(window, message, name, buffer, length);
}

int WSAAPI Bypass_sendto(SOCKET s, const char* buffer, int length, int flags, const sockaddr* to, int toLength)
{
	return (Original_sendto ? Original_sendto : ::sendto)(s, buffer, length, flags, to, toLength);
}

int WSAAPI Bypass_WSASendTo(SOCKET s, LPWSABUF buffers, DWORD count, LPDWORD sent, DWORD flags, const sockaddr* to, int toLength, LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion)
{
	return (Original_WSASendTo ? Original_WSASendTo : ::WSASendTo)(s, buffers, count, sent, flags, to, toLength, overlapped, completion);
}
