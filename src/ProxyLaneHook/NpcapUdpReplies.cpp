#include "stdafx.h"
#include "NpcapUdpReplies.h"
#include <iphlpapi.h>
// These flags are supported by patched Windows 7 and later. The XP SDK lacks the names.
#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#pragma comment(lib, "iphlpapi.lib")

namespace {
class Guard
{
public:
    explicit Guard(CRITICAL_SECTION& cs) : m_cs(cs) { EnterCriticalSection(&m_cs); }
    ~Guard() { LeaveCriticalSection(&m_cs); }
private:
    CRITICAL_SECTION& m_cs;
};

// Npcap supports Windows 7 and later. GetVersionEx is safe to import on XP.
bool SupportsNpcap()
{
    OSVERSIONINFOW version = {};
    version.dwOSVersionInfoSize = sizeof(version);
    return GetVersionExW(&version) && (version.dwMajorVersion > 6 ||
        (version.dwMajorVersion == 6 && version.dwMinorVersion >= 1));
}

CStringW LibraryPath()
{
    wchar_t system[MAX_PATH] = {};
    UINT n = GetSystemDirectoryW(system, _countof(system));
    if (!n || n >= _countof(system)) return CStringW();
    return CStringW(system) + L"\\Npcap\\wpcap.dll";
}

bool NeedsAuthorization()
{
    CRegKey key;
    DWORD restricted = 0;
    LONG access = key.Open(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters", KEY_QUERY_VALUE);
    if (access == ERROR_SUCCESS) access = key.QueryDWORDValue(L"AdminOnly", restricted);
    if (access != ERROR_ACCESS_DENIED && (access != ERROR_SUCCESS || !restricted)) return false;
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administrators = NULL;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators)) return true;
    BOOL checked = CheckTokenMembership(NULL, administrators, &admin);
    FreeSid(administrators);
    return !checked || !admin;
}

// NPF_Loopback's DLT_NULL header uses the BSD value 24 for IPv6, 2 for IPv4.
const DWORD kNullFamilyIPv6 = 24;

// Global or unique-local IPv6 only: link-local needs a scope ID, and multicast,
// unspecified and IPv4-mapped addresses never identify a single UDP peer.
bool IsInjectableIPv6(const _SockAddr& address)
{
    const IN6_ADDR* a = address.GetAddr6();
    return a && address.GetPort() && !address.IsAny() && !address.IsIPv4Mapped() &&
        a->u.Byte[0] != 0xff && !IN6_IS_ADDR_LINKLOCAL(a) && !IN6_IS_ADDR_SITELOCAL(a);
}

bool IsLocalUnicast6(const _SockAddr& address)
{
    if (!IsInjectableIPv6(address)) return false;
    if (address.IsLoopback()) return true;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG length = 16 * 1024;
    std::vector<BYTE> buffer;
    ULONG result = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && result == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(length);
        result = GetAdaptersAddresses(AF_INET6, flags, NULL,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()), &length);
    }
    if (result != NO_ERROR) return false;
    for (auto adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()); adapter; adapter = adapter->Next)
        for (auto unicast = adapter->FirstUnicastAddress; unicast; unicast = unicast->Next) {
            const SOCKADDR* local = unicast->Address.lpSockaddr;
            if (local && local->sa_family == AF_INET6 && IN6_ARE_ADDR_EQUAL(
                &reinterpret_cast<const SOCKADDR_IN6*>(local)->sin6_addr, address.GetAddr6()))
                return true;
        }
    return false;
}

bool IsLocalUnicast(const _SockAddr& address)
{
    if (address.IsIPv6()) return IsLocalUnicast6(address);
    if (!address.IsIPv4() || !address.GetPort() || address.IsAny()) return false;
    if (address.IsLoopback()) return true;
    ULONG length = 0;
    if (GetIpAddrTable(NULL, &length, FALSE) != ERROR_INSUFFICIENT_BUFFER) return false;
    std::vector<BYTE> buffer(length);
    auto table = reinterpret_cast<MIB_IPADDRTABLE*>(buffer.data());
    if (GetIpAddrTable(table, &length, FALSE) != NO_ERROR) return false;
    for (DWORD i = 0; i < table->dwNumEntries; ++i)
        if (table->table[i].dwAddr == address.GetdwIP()) return true;
    return false;
}

unsigned Sum(const BYTE* data, size_t length, unsigned sum = 0)
{
    while (length >= 2) {
        sum += (unsigned(data[0]) << 8) | data[1];
        data += 2; length -= 2;
    }
    if (length) sum += unsigned(*data) << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

void Put16(BYTE* dst, unsigned value)
{
    dst[0] = BYTE(value >> 8);
    dst[1] = BYTE(value);
}
}

CNpcapUdpReplies::CNpcapUdpReplies() { InitializeCriticalSection(&m_lock); }
CNpcapUdpReplies::~CNpcapUdpReplies() { Close(); DeleteCriticalSection(&m_lock); }

void CNpcapUdpReplies::SetRelay(INpcapUdpRelay* relay)
{
    Guard guard(m_lock);
    m_relay = relay;
    if (!relay && m_usingRelay) {
        InterlockedExchange(&m_usingRelay, 0);
        if (!m_adapter) InterlockedExchange(&m_enabled, 0);
    }
}

void CNpcapUdpReplies::Close()
{
    InterlockedExchange(&m_enabled, 0);
    InterlockedExchange(&m_usingRelay, 0);
    if (m_adapter) m_close(m_adapter);
    m_adapter = nullptr;
    if (m_library) FreeLibrary(m_library);
    m_library = nullptr;
}

NpcapStatus CNpcapUdpReplies::Open(bool interactive, CStringA& error)
{
    if (m_adapter) return NpcapStatus::Ready;
    if (!interactive && NeedsAuthorization()) return NpcapStatus::NeedsAuthorization;
    CStringW path = LibraryPath();
    // Load Npcap and its dependencies only from trusted system directories.
    m_library = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!m_library) {
        DWORD code = GetLastError();
        error.Format("LoadLibraryExW(wpcap.dll): %lu", code);
        return code == ERROR_ACCESS_DENIED ? NpcapStatus::Denied : NpcapStatus::Failed;
    }
    auto create = reinterpret_cast<void* (__cdecl *)(const char*, char*)>(GetProcAddress(m_library, "pcap_create"));
    auto activate = reinterpret_cast<int (__cdecl *)(void*)>(GetProcAddress(m_library, "pcap_activate"));
    auto datalink = reinterpret_cast<int (__cdecl *)(void*)>(GetProcAddress(m_library, "pcap_datalink"));
    m_inject = reinterpret_cast<decltype(m_inject)>(GetProcAddress(m_library, "pcap_inject"));
    m_close = reinterpret_cast<decltype(m_close)>(GetProcAddress(m_library, "pcap_close"));
    m_geterr = reinterpret_cast<decltype(m_geterr)>(GetProcAddress(m_library, "pcap_geterr"));
    if (!create || !activate || !datalink || !m_close || !m_inject || !m_geterr) {
        error = "Incomplete Npcap API"; return NpcapStatus::Failed;
    }
    char reason[256] = {};
    SetLastError(ERROR_SUCCESS);
    m_adapter = create("\\Device\\NPF_Loopback", reason);
    int result = m_adapter ? activate(m_adapter) : -1;
    DWORD systemError = GetLastError();
    if (result < 0) {
        error.Format("Npcap %d / Windows %lu: %s", result, systemError, m_adapter ? m_geterr(m_adapter) : reason);
        if (systemError == ERROR_CANCELLED || error.Find("(1223)") >= 0) return NpcapStatus::Cancelled;
        if (result == -8 || systemError == ERROR_ACCESS_DENIED || error.Find("(5)") >= 0 || NeedsAuthorization())
            return NpcapStatus::Denied;
        return NpcapStatus::Failed;
    }
    if (datalink(m_adapter) != 0) { error = "NPF_Loopback requires DLT_NULL"; return NpcapStatus::Failed; }
    return NpcapStatus::Ready;
}

NpcapStatus CNpcapUdpReplies::Configure(NpcapAction action, char* detail, size_t capacity)
{
    Guard guard(m_lock);
    if (action == NpcapAction::Disable) { Close(); m_status = NpcapStatus::Installed; m_error.Empty(); }
    const CStringW path = LibraryPath();
    if (!SupportsNpcap()) m_status = NpcapStatus::Unsupported;
    else if (!m_adapter && GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        DWORD code = GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
            m_error.Empty();
            m_status = NpcapStatus::Missing;
        } else {
            m_error.Format("GetFileAttributesW(wpcap.dll): %lu", code);
            m_status = code == ERROR_ACCESS_DENIED ? NpcapStatus::Denied : NpcapStatus::Failed;
        }
    }
    else if (action != NpcapAction::Inspect && action != NpcapAction::Disable) {
        m_error.Empty();
        const bool interactive = action == NpcapAction::AuthorizeAndEnable || action == NpcapAction::AuthorizeAndCheck;
        const bool checkOnly = action == NpcapAction::Check || action == NpcapAction::AuthorizeAndCheck;
        if (m_relay && NeedsAuthorization()) {
            char relayDetail[256] = {};
            const NpcapStatus relayStatus = m_relay->Configure(
                checkOnly ? NpcapAction::Check : NpcapAction::EnableIfAuthorized,
                relayDetail, sizeof(relayDetail));
            if (relayStatus == NpcapStatus::Ready) {
                Close();
                m_status = NpcapStatus::Ready;
                if (!checkOnly) {
                    InterlockedExchange(&m_usingRelay, 1);
                    InterlockedExchange(&m_enabled, 1);
                }
                if (detail && capacity) strncpy_s(detail, capacity, "", _TRUNCATE);
                return m_status;
            }
            if (relayStatus == NpcapStatus::RelayUnavailable && !interactive && !m_adapter) {
                Close();
                if (detail && capacity) detail[0] = 0;
                return m_status = relayStatus;
            }
            if (relayDetail[0]) m_error = relayDetail;
        }
        InterlockedExchange(&m_usingRelay, 0);
        m_status = Open(interactive, m_error);
        if (m_status != NpcapStatus::Ready || (checkOnly && !m_enabled)) Close();
        else InterlockedExchange(&m_enabled, 1);
    }
    else if (m_status == NpcapStatus::Missing) m_status = NpcapStatus::Installed;
    if (detail && capacity) strncpy_s(detail, capacity, m_error, _TRUNCATE);
    return m_status;
}

bool CNpcapUdpReplies::DeliverWithStatus(const _SockAddr& source, const _SockAddr& application, const char* data, int length,
    NpcapStatus* outStatus, char* detail, size_t capacity)
{
    const auto result = Deliver(source, application, data, length);
    Guard guard(m_lock);
    if (outStatus) *outStatus = m_status;
    if (detail && capacity) strncpy_s(detail, capacity, m_error, _TRUNCATE);
    // The helper host has a local adapter. A short write must not be replayed.
    return result != NpcapDelivery::Fallback;
}

NpcapDelivery CNpcapUdpReplies::Deliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length)
{
    // The reply keeps the family of the route: IPv4 (also for dual-stack sockets,
    // which receive it as an IPv4-mapped source) or IPv6.
    const bool v6 = source.IsIPv6();
    if (!m_enabled || length < 0 || length > (v6 ? 65527 : 65507) ||
        application.sa_family != source.sa_family) return NpcapDelivery::Fallback;
    if (v6 ? !IsInjectableIPv6(source) :
        (!source.IsIPv4() || !source.GetPort() || source.IsAny() || (ntohl(source.GetdwIP()) >> 24) >= 224))
        return NpcapDelivery::Fallback;
    Guard guard(m_lock);
    if (m_usingRelay && m_relay) {
        NpcapStatus relayStatus = NpcapStatus::Ready;
        char relayDetail[256] = {};
        const auto result = m_relay->Deliver(source, application, data, length,
            &relayStatus, relayDetail, sizeof(relayDetail));
        if (result == NpcapDelivery::Delivered) return result;
        m_error = relayDetail;
        if (relayStatus != NpcapStatus::Ready) {
            m_status = relayStatus;
            InterlockedExchange(&m_usingRelay, 0);
            InterlockedExchange(&m_enabled, 0);
        }
        return result;
    }
    if (!m_adapter || !m_enabled) return NpcapDelivery::Fallback;
    const size_t header = v6 ? 40 : 20;
    try {
        if (!IsLocalUnicast(application)) return NpcapDelivery::Fallback;
        m_frame.resize(4 + header + 8 + length);
    } catch (const std::bad_alloc&) { return NpcapDelivery::Fallback; }
    // DLT_NULL uses a native-endian address family; IP and UDP use network order.
    DWORD family = v6 ? kNullFamilyIPv6 : AF_INET;
    memcpy(m_frame.data(), &family, sizeof(family));
    BYTE* ip = m_frame.data() + 4;
    BYTE* udp = ip + header;
    memset(ip, 0, header + 8);
    unsigned pseudo;
    if (v6) {
        ip[0] = 0x60;
        Put16(ip + 4, 8 + length);
        ip[6] = IPPROTO_UDP; ip[7] = 64;
        memcpy(ip + 8, source.GetAddr6(), 16); memcpy(ip + 24, application.GetAddr6(), 16);
        pseudo = Sum(ip + 8, 32) + IPPROTO_UDP + 8 + length;
    } else {
        ip[0] = 0x45;
        Put16(ip + 2, 28 + length);
        ip[8] = 64; ip[9] = IPPROTO_UDP;
        DWORD src = source.GetdwIP(), dst = application.GetdwIP();
        memcpy(ip + 12, &src, 4); memcpy(ip + 16, &dst, 4);
        Put16(ip + 10, ~Sum(ip, 20));
        pseudo = Sum(ip + 12, 8) + IPPROTO_UDP + 8 + length;
    }
    Put16(udp, source.GetPort()); Put16(udp + 2, application.GetPort());
    Put16(udp + 4, 8 + length);
    if (length) memcpy(udp + 8, data, length);
    // A zero UDP checksum means "none" for IPv4 and is invalid for IPv6.
    WORD check = WORD(~Sum(udp, 8 + length, pseudo));
    Put16(udp + 6, check ? check : 0xffff);
    SetLastError(ERROR_SUCCESS);
    int sent = m_inject(m_adapter, m_frame.data(), m_frame.size());
    if (sent == (int)m_frame.size()) return NpcapDelivery::Delivered;
    DWORD code = GetLastError();
    m_error.Format("pcap_inject returned %d / Windows %lu: %s", sent, code, m_geterr(m_adapter));
    m_status = sent == -8 || code == ERROR_ACCESS_DENIED ? NpcapStatus::Denied : NpcapStatus::Failed;
    Close();
    // A nonnegative short write has ambiguous delivery; never send it twice.
    return sent >= 0 ? NpcapDelivery::Unconfirmed : NpcapDelivery::Fallback;
}
