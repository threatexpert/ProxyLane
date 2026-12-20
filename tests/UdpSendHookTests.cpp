// Actual Winsock hooks and local SOCKS5 echo: API returns, packet counts and
// policy precedence. No external destination is contacted by the fixture.
#define PL_DNS_RELAY_HELPERS_ONLY
#include "DnsDohRelayHost.cpp"
#undef PL_DNS_RELAY_HELPERS_ONLY
#include "../src/ProxyLaneHook/DnsRedirectPolicy.h"
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")

class SendSettings : public Settings {
public:
    std::string mode;
    bool LoopbackPool() const { return mode.find("legacy") != std::string::npos || mode == "fakeip-disabled"; }
    bool CustomPool() const { return mode == "fakeip-custom" || mode == "doh-fakeip-custom"; }
    FakeIp::IPv4Pool Pool() const {
        if (CustomPool()) return {0x7ffe0c10, 15};  // 127.254.12.16/28
        return LoopbackPool() ? FakeIp::LoopbackPool : FakeIp::DefaultPool;
    }
    BOOL GetProxySettings(LPProxySettingsInfo p) override {
        ZeroMemory(p, sizeof(*p));
        const bool doh = mode.find("doh") == 0;
        p->bHookUDP = !doh && mode != "fakeip-disabled";
        p->bHookTCP = mode.find("fakeip") == 0 && mode != "fakeip-disabled";
        p->nDNSOption = doh || mode == "single-route-doh" ? PSI_DNSOPT_DOH : PSI_DNSOPT_REMOTE;
        p->bLoopbackFakeIP = LoopbackPool();
        if (CustomPool()) p->fakeIpPool = Pool();
        if (mode == "fakeip-dns-replace" || mode == "fakeip-dns-configured") {
            p->bRedirectPrivateDNS = TRUE;
            Check(DnsRedirectPolicy::SetPublicResolver(p->redirectDNSAddr,
                mode == "fakeip-dns-configured" ? "9.9.9.9" : ""), "replacement resolver");
        }
        p->bBlockUDP = mode == "blocked" || mode == "doh-blocked";
        p->bBlockIPv6 = mode == "ipv6-blocked";
        p->bDisableMDNS = mode == "mdns-blocked";
        if (mode == "loopback-blocked") { p->bBlockUDP = TRUE; p->bBlockIPv6 = TRUE; }
        return TRUE;
    }
};

static _SockAddr CheckFakeDns(bool ipv6 = false, FakeIp::IPv4Pool pool = FakeIp::DefaultPool) {
    const char* name = "udp-send-hook.invalid";
    auto host = gethostbyname(name);
    Check(host && host->h_addrtype == AF_INET && host->h_length == 4, "fake hostent");
    DWORD ip = 0; memcpy(&ip, host->h_addr_list[0], sizeof(ip));
    Check(ntohl(ip) == pool.network + 10, "first IPv4 FakeIP is ten addresses above the network address");
    addrinfo ipv4Hints = {}; ipv4Hints.ai_family = AF_INET; ipv4Hints.ai_socktype = SOCK_STREAM;
    addrinfo* ipv4Result = NULL;
    Check(getaddrinfo(name, "9999", &ipv4Hints, &ipv4Result) == 0 && ipv4Result,
        "getaddrinfo IPv4 FakeIP");
    Check(reinterpret_cast<sockaddr_in*>(ipv4Result->ai_addr)->sin_addr.s_addr == ip,
        "getaddrinfo and gethostbyname agree");
    freeaddrinfo(ipv4Result);

    ADDRINFOEXW extendedHints = {};
    extendedHints.ai_family = AF_INET;
    extendedHints.ai_socktype = SOCK_STREAM;
    ADDRINFOEXW* extendedResult = NULL;
    OVERLAPPED overlapped = {};
    overlapped.hEvent = WSACreateEvent();
    Check(overlapped.hEvent != WSA_INVALID_EVENT, "GetAddrInfoExW completion event");
    Check(GetAddrInfoExW(L"udp-send-hook.invalid", L"9999", NS_ALL, NULL, &extendedHints,
        &extendedResult, NULL, &overlapped, NULL, NULL) == 0 && extendedResult,
        "GetAddrInfoExW FakeIP completes synchronously");
    Check(reinterpret_cast<sockaddr_in*>(extendedResult->ai_addr)->sin_addr.s_addr == ip,
        "GetAddrInfoExW and gethostbyname agree");
    FreeAddrInfoExW(extendedResult);
    WSACloseEvent(overlapped.hEvent);

    HWND window = CreateWindowExW(0, L"STATIC", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    Check(window != NULL, "DNS completion window");
    char buffer[MAXGETHOSTSTRUCT] = {};
    const UINT message = WM_APP + 51;
    HANDLE request = WSAAsyncGetHostByName(window, message, name, buffer, sizeof(buffer));
    Check(request != NULL, "async fake DNS handle");
    MSG result = {};
    Check(PeekMessage(&result, window, message, message, PM_REMOVE) &&
        result.wParam == (WPARAM)request && WSAGETASYNCERROR(result.lParam) == 0, "async fake DNS notification");
    auto answer = reinterpret_cast<hostent*>(buffer);
    Check(answer->h_addrtype == AF_INET && answer->h_length == 4 &&
        !memcmp(answer->h_addr_list[0], &ip, sizeof(ip)), "async and sync FakeIP agree");
    DestroyWindow(window);
    _SockAddr target = {}; target.SetIPLong(ip); target.SetPort(9999);
    if (ipv6) {
        ADDRINFOW hints = {}; hints.ai_family = AF_INET6; hints.ai_socktype = SOCK_DGRAM;
        PADDRINFOW result = NULL;
        Check(GetAddrInfoW(L"udp-send-hook.invalid", L"9999", &hints, &result) == 0 && result, "IPv6 fake DNS");
        Check(target.Set(result->ai_addr, (int)result->ai_addrlen), "IPv6 fake address");
        FreeAddrInfoW(result);
        IN6_ADDR expected = {};
        expected.u.Byte[0] = 0xfd; expected.u.Byte[1] = 0xff;
        const DWORD tail = htonl(0x7fff0001);
        memcpy(&expected.u.Byte[12], &tail, sizeof(tail));
        Check(target.IsIPv6() && IN6_ARE_ADDR_EQUAL(target.GetAddr6(), &expected),
            "IPv6 FakeIP encoding is unchanged");
    }
    return target;
}

static void CheckLoopback(const char* address) {
    _SockAddr target = {}; Check(target.SetIP(address), "loopback address");
    _SockAddr local = target;
    if (target.IsIPv4Mapped()) { local.Clear(); local.SetIP("127.0.0.1"); }
    SOCKET receiver = socket(local.sa_family, SOCK_DGRAM, 0);
    Check(receiver != INVALID_SOCKET, "local receiver");
    Check(bind(receiver, &local, local.Size()) == 0, "bind local receiver");
    int localSize = sizeof(local);
    Check(getsockname(receiver, &local, &localSize) == 0, "local receiver address");
    target.SetPort(local.GetPort());
    DWORD timeout = 1500;
    setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    for (int api = 0; api < 7; ++api) {
        SOCKET sender = socket(target.sa_family, SOCK_DGRAM, 0);
        Check(sender != INVALID_SOCKET, "local sender");
        if (target.IsIPv4Mapped()) {
            DWORD only6 = 0;
            Check(setsockopt(sender, IPPROTO_IPV6, IPV6_V6ONLY, (char*)&only6, sizeof(only6)) == 0, "dual stack sender");
        }
        char data[32]; sprintf_s(data, "local-packet-%d", api);
        const DWORD length = (DWORD)strlen(data);
        WSABUF buffer = {length, data}; DWORD sent = 0;
        WSAOVERLAPPED overlapped = {};
        const bool async = api >= 5;
        if (async) { overlapped.hEvent = WSACreateEvent(); Check(overlapped.hEvent != WSA_INVALID_EVENT, "local send event"); }
        int result = SOCKET_ERROR;
        if (api == 0) {
            result = sendto(sender, data, length, 0, &target, target.Size());
            Check(result == (int)length, "local sendto byte count");
        } else if (api == 1 || api == 5) {
            result = WSASendTo(sender, &buffer, 1, &sent, 0, &target, target.Size(), async ? &overlapped : NULL, NULL);
        } else if (api == 2 || api == 6) {
            GUID id = WSAID_WSASENDMSG; LPFN_WSASENDMSG sendMessage = NULL; DWORD returned = 0;
            Check(WSAIoctl(sender, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &sendMessage,
                sizeof(sendMessage), &returned, NULL, NULL) == 0, "local sendmsg lookup");
            WSAMSG message = {}; message.name = &target; message.namelen = target.Size();
            message.lpBuffers = &buffer; message.dwBufferCount = 1;
            result = sendMessage(sender, &message, 0, &sent, async ? &overlapped : NULL, NULL);
        } else {
            Check((api == 3 ? connect(sender, &target, target.Size()) :
                WSAConnect(sender, &target, target.Size(), NULL, NULL, NULL, NULL)) == 0, "local UDP connect");
            _SockAddr peer = {}; int peerSize = sizeof(peer);
            Check(getpeername(sender, &peer, &peerSize) == 0 && peer == target, "local peer is not redirected");
            if (api == 3) {
                result = send(sender, data, length, 0);
                Check(result == (int)length, "local send byte count");
            } else result = WSASend(sender, &buffer, 1, &sent, 0, NULL, NULL);
        }
        if (async) {
            Check(result == 0 || (result == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING), "local overlapped send");
            Check(WSAWaitForMultipleEvents(1, &overlapped.hEvent, TRUE, 3000, FALSE) == WSA_WAIT_EVENT_0, "local send completed");
            DWORD flags = 0;
            Check(WSAGetOverlappedResult(sender, &overlapped, &sent, FALSE, &flags) && sent == length, "local completed bytes");
            WSACloseEvent(overlapped.hEvent);
        } else if (api != 0 && api != 3) Check(result == 0 && sent == length, "local WSA send bytes");
        // Receiving on this separately bound socket proves delivery to the
        // real local endpoint, not an echo returned by the SOCKS fixture.
        char received[64]; _SockAddr source = {}; int sourceSize = sizeof(source);
        int count = recvfrom(receiver, received, sizeof(received), 0, &source, &sourceSize);
        Check(count == length && !memcmp(received, data, length), "original local endpoint received datagram");
        _SockAddr bound = {}; int boundSize = sizeof(bound);
        Check(getsockname(sender, &bound, &boundSize) == 0 && source.GetPort() == bound.GetPort(), "local sender port is preserved");
        closesocket(sender);
    }
    closesocket(receiver);
    printf("PASS loopback %s: all 7 send/connect variants reach the local endpoint\n", address);
}

static int SendError(int variant, const _SockAddr& target) {
    SOCKET s = Socket(true);
    char byte = 'x';
    WSASetLastError(0);
    int result = sendto(s, &byte, variant == 0 ? -1 : 1,
        variant == 1 ? MSG_OOB : 0, &target, variant == 2 ? 1 : target.Size());
    int error = WSAGetLastError();
    closesocket(s);
    Check(result == SOCKET_ERROR, "native sendto rejects invalid arguments");
    return error;
}

static void CheckFakeTcp(const _SockAddr& target) {
    SOCKET s = Socket(false);
    DWORD timeout = 3000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    Check(connect(s, &target, target.Size()) == 0, "connect to IPv4 FakeIP");
    _SockAddr peer = {};
    int peerSize = sizeof(peer);
    Check(getpeername(s, &peer, &peerSize) == 0 && peer == target, "TCP peer exposes the IPv4 FakeIP");
    Check(send(s, "x", 1, 0) == 1, "TCP send");
    char byte = 0;
    Check(recv(s, &byte, 1, 0) == 1 && byte == 'x', "TCP echo through selected route");
    closesocket(s);
}

static void CheckUdpEchoOnce(const _SockAddr& target) {
    SOCKET s = Socket(true);
    DWORD timeout = 3000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    Check(sendto(s, "x", 1, 0, &target, target.Size()) == 1, "single UDP send");
    char byte = 0;
    Check(recv(s, &byte, 1, 0) == 1 && byte == 'x', "single UDP echo");
    closesocket(s);
}

static SOCKET BoundUdp(WORD port) {
    SOCKET s = Socket(true);
    DWORD timeout = 3000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    _SockAddr local = {}; local.SetIP("0.0.0.0"); local.SetPort(port);
    Check(bind(s, &local, local.Size()) == 0, "bind fixed UDP port");
    return s;
}

static _SockAddr ReceiveExact(SOCKET s, const char* expected, const char* what) {
    char reply[128]; _SockAddr source = {}; int size = sizeof(source);
    const int length = (int)strlen(expected);
    Check(recvfrom(s, reply, sizeof(reply), 0, &source, &size) == length &&
        !memcmp(reply, expected, length), what);
    return source;
}

static _SockAddr Exchange(SOCKET s, const _SockAddr& target, const char* data) {
    Check(sendto(s, data, (int)strlen(data), 0, &target, target.Size()) == (int)strlen(data), "rebind send");
    return ReceiveExact(s, data, "rebind echo");
}

// A tool closes its UDP socket and binds a new one to the same local port.
// Within the grace period the first send keeps the SOCKS5 association (and so
// the proxy relay port); the fixture checks relay identity per datagram.
static void CheckSocketRebind(const _SockAddr& target) {
    SOCKET first = BoundUdp(0);
    _SockAddr local = {}; int localSize = sizeof(local);
    Check(getsockname(first, &local, &localSize) == 0, "fixed UDP port");
    const WORD port = (WORD)local.GetPort();
    const _SockAddr route = Exchange(first, target, "rebind-1");
    closesocket(first);

    SOCKET second = BoundUdp(port);
    Check(Exchange(second, target, "rebind-2") == route, "re-created socket keeps the local route");
    // The fixture echoes this one late, after the socket is re-created.
    Check(sendto(second, "delay:kept", 10, 0, &target, target.Size()) == 10, "delayed echo request");
    closesocket(second);

    // Like a NAT mapping, the kept association delivers to the bound port
    // before the replacement socket has sent anything.
    SOCKET third = BoundUdp(port);
    Check(ReceiveExact(third, "delay:kept", "reply reaches a bound socket before its first send") == route,
        "pre-send reply keeps the local route");
    Check(Exchange(third, target, "rebind-3") == route, "takeover keeps the local route");
    closesocket(third);

    Sleep(3000);  // Past the 1500 ms grace and the 1 s maintenance tick.
    SOCKET fourth = BoundUdp(port);
    Exchange(fourth, target, "rebind-4");
    closesocket(fourth);
    printf("PASS socket re-creation on port %u\n", port);
}

static void CheckDohRefusal(const _SockAddr& target) {
    queryName = "1.99.168.192.in-addr.arpa";
    const unsigned id = 0x4400;
    auto query = Question(id, 12);
    SOCKET tcp = Socket(false);
    Check(connect(tcp, &target, target.Size()) == 0, "DoH TCP relay connect");
    const char length[] = {char(query.size() >> 8), char(query.size())};
    Check(send(tcp, length, 2, 0) == 2 && send(tcp, query.data(), (int)query.size(), 0) == query.size(),
        "DoH TCP PTR query");
    char prefix[14];
    Check(RecvAll(tcp, prefix, sizeof(prefix)) && (prefix[5] & 15) == 5, "DoH TCP local refusal");
    closesocket(tcp);

    SOCKET udp = Socket(true);
    Check(sendto(udp, query.data(), (int)query.size(), 0, &target, target.Size()) == query.size(), "DoH UDP PTR query");
    char reply[512];
    _SockAddr source = {};
    int size = sizeof(source);
    Check(recvfrom(udp, reply, sizeof(reply), 0, &source, &size) >= 12 && (reply[3] & 15) == 5,
        "DoH UDP local refusal");
    Check(source.IsLoopback() && !(source == target), "actual UDP relay source is preserved");
    closesocket(udp);
}

static void CheckFakeAddressRejected(const _SockAddr& target) {
    for (bool udp : {false, true}) {
        SOCKET s = Socket(udp);
        Check(connect(s, &target, target.Size()) == SOCKET_ERROR &&
            WSAGetLastError() == WSAEHOSTUNREACH, "unroutable FakeIP connect");
        closesocket(s);
    }
    SOCKET s = Socket(true);
    char byte = 'x';
    WSABUF buffer = {1, &byte};
    DWORD sent = 0;
    Check(sendto(s, &byte, 1, 0, &target, target.Size()) == SOCKET_ERROR &&
        WSAGetLastError() == WSAEHOSTUNREACH, "unroutable FakeIP sendto");
    Check(WSASendTo(s, &buffer, 1, &sent, 0, &target, target.Size(), NULL, NULL) == SOCKET_ERROR &&
        WSAGetLastError() == WSAEHOSTUNREACH, "unroutable FakeIP WSASendTo");
    GUID id = WSAID_WSASENDMSG; LPFN_WSASENDMSG sendMessage = NULL; DWORD returned = 0;
    Check(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &sendMessage,
        sizeof(sendMessage), &returned, NULL, NULL) == 0, "sendmsg lookup");
    WSAMSG message = {};
    message.name = (sockaddr*)&target; message.namelen = target.Size();
    message.lpBuffers = &buffer; message.dwBufferCount = 1;
    Check(sendMessage(s, &message, 0, &sent, NULL, NULL) == SOCKET_ERROR &&
        WSAGetLastError() == WSAEHOSTUNREACH, "unroutable FakeIP WSASendMsg");
    closesocket(s);
}

static void CheckEcho(const _SockAddr& target) {
    for (int api = 0; api < 10; ++api) {
        SOCKET s = socket(target.sa_family, SOCK_DGRAM, 0);
        Check(s != INVALID_SOCKET, "echo sender");
        DWORD timeout = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
        const bool connected = api >= 3 && api <= 7;
        if (connected) Check(connect(s, &target, target.Size()) == 0, "UDP connect");
        GUID id = WSAID_WSASENDMSG; LPFN_WSASENDMSG sendMessage = NULL; DWORD returned = 0;
        Check(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &sendMessage,
            sizeof(sendMessage), &returned, NULL, NULL) == 0, "sendmsg lookup");
        for (int seq = 0; seq < 11; ++seq) {
            char data[32]; sprintf_s(data, "packet-%d-%d", api, seq);
            DWORD length = seq == 10 ? 0 : (DWORD)strlen(data); // Empty datagrams must also arrive once.
            WSABUF buffers[] = {{length / 2, data}, {length - length / 2, data + length / 2}};
            DWORD sent = 0;
            const sockaddr* destination = connected ? NULL : &target;
            const int destinationLength = connected ? 0 : target.Size();
            WSAMSG message = {}; message.name = (sockaddr*)destination; message.namelen = destinationLength;
            message.lpBuffers = buffers; message.dwBufferCount = 2;
            WSAOVERLAPPED overlapped = {};
            if (api >= 8) { overlapped.hEvent = WSACreateEvent(); Check(overlapped.hEvent != WSA_INVALID_EVENT, "send event"); }
            int result = SOCKET_ERROR;
            if (api == 0 || api == 5) {
                result = sendto(s, data, length, 0, destination, destinationLength);
                Check(result == (int)length, "sendto returns bytes");
            }
            if (api == 1 || api == 6 || api == 8)
                result = WSASendTo(s, buffers, 2, &sent, 0, destination, destinationLength, api >= 8 ? &overlapped : NULL, NULL);
            if (api == 2 || api == 7 || api == 9)
                result = sendMessage(s, &message, 0, &sent, api >= 8 ? &overlapped : NULL, NULL);
            if (api == 3) { result = send(s, data, length, 0); Check(result == (int)length, "send returns bytes"); }
            if (api == 4) result = WSASend(s, buffers, 2, &sent, 0, NULL, NULL);
            if (api >= 8) {
                Check(result == 0 || (result == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING), "overlapped send");
                Check(WSAWaitForMultipleEvents(1, &overlapped.hEvent, TRUE, 3000, FALSE) == WSA_WAIT_EVENT_0, "send completion event");
                DWORD flags = 0;
                Check(WSAGetOverlappedResult(s, &overlapped, &sent, FALSE, &flags) != FALSE && sent == length, "completed byte count");
                WSACloseEvent(overlapped.hEvent);
            } else if (api != 0 && api != 3 && api != 5)
                Check(result == 0 && sent == length, "WSA send status and byte count");
            char reply[128]; int received = recv(s, reply, sizeof(reply), 0);
            Check(received == (int)length && !memcmp(reply, data, length), "exact echo ID and length");
        }
        // Also exercise nonblocking sends on a cached, writable route.
        u_long nonblocking = 1; Check(ioctlsocket(s, FIONBIO, &nonblocking) == 0, "nonblocking mode");
        Check(sendto(s, "n", 1, 0, connected ? NULL : &target, connected ? 0 : target.Size()) == 1, "nonblocking sendto");
        nonblocking = 0; ioctlsocket(s, FIONBIO, &nonblocking);
        char byte; Check(recv(s, &byte, 1, 0) == 1 && byte == 'n', "nonblocking packet received");
        timeout = 200; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
        char extra[128];
        Check(recv(s, extra, sizeof(extra), 0) == SOCKET_ERROR && WSAGetLastError() == WSAETIMEDOUT, "no duplicate echo");
        closesocket(s);
        printf("PASS API %d: scatter/gather, empty packet, cached route, no duplicates\n", api);
    }
}

// Records the UDP connection-log events the log page turns into "(connected)" and "[Reply] ... Npcap".
class UdpLog : public Log {
public:
    volatile LONG unconnectedRoutes = 0, connectedRoutes = 0, npcapReplies = 0;
    void OnConnectionEvent(ConnectionEvent event, const LPPRCClient client, LPCWSTR) override {
        if (!client || client->sType != SOCK_DGRAM) return;
        if (event == ROUTE_PROXY)
            InterlockedIncrement((client->routingFlags & PRC_CLIENT_FLAG_UDP_CONNECTED) ?
                &connectedRoutes : &unconnectedRoutes);
        if (event == UDP_REPLY_NPCAP) InterlockedIncrement(&npcapReplies);
    }
};

static void WaitCount(volatile LONG& value, LONG expected, const char* name)
{
    for (int i = 0; i < 100 && value < expected; ++i) Sleep(20);
    Check(value == expected, name);
}

// AF_INET, AF_INET6 (IPv6-only) or a dual-stack AF_INET6 socket.
static SOCKET UdpSocket(int family, bool dualStack)
{
    SOCKET s = socket(family, SOCK_DGRAM, 0);
    Check(s != INVALID_SOCKET, "UDP socket");
    if (family == AF_INET6) {
        DWORD v6only = dualStack ? 0 : 1;
        Check(setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char*)&v6only, sizeof(v6only)) == 0, "IPV6_V6ONLY");
    }
    return s;
}

static std::string FindBindableNonLoopbackIPv4()
{
    ULONG length = 0;
    if (GetIpAddrTable(NULL, &length, FALSE) != ERROR_INSUFFICIENT_BUFFER)
        return std::string();
    std::vector<BYTE> buffer(length);
    auto table = reinterpret_cast<MIB_IPADDRTABLE*>(buffer.data());
    if (GetIpAddrTable(table, &length, FALSE) != NO_ERROR)
        return std::string();
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const DWORD host = ntohl(table->table[i].dwAddr);
        const BYTE first = BYTE(host >> 24);
        if (first == 0 || first == 127 || first >= 224) continue;
        if (first == 169 && BYTE(host >> 16) == 254) continue;
        _SockAddr candidate = {};
        candidate.sa_family = AF_INET;
        candidate.SetIPLong(table->table[i].dwAddr);
        candidate.SetPort(0);
        SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (probe == INVALID_SOCKET) continue;
        const bool ok = bind(probe, &candidate, candidate.Size()) == 0;
        closesocket(probe);
        if (!ok) continue;
        char text[64] = {};
        if (ProxyInetNtopA(AF_INET, candidate.GetAddr(), text, sizeof(text)) && text[0])
            return text;
    }
    return std::string();
}

static bool IsRelayAddress(const _SockAddr& address, const _SockAddr* expectedRelayIP = nullptr)
{
    if (expectedRelayIP && !expectedRelayIP->IsAny() && !expectedRelayIP->IsLoopback()) {
        if (address.SameAddress(*expectedRelayIP))
            return true;
        if (address.IsIPv4Mapped() && expectedRelayIP->IsIPv4() &&
            address.GetdwIP() == expectedRelayIP->GetdwIP())
            return true;
        return false;
    }
    return address.IsLoopback() || (address.IsIPv4Mapped() && (ntohl(address.GetdwIP()) >> 24) == 127);
}

static void CheckNpcapTransitions(IGlobalProxy* host, UdpLog& log, _SockAddr target, bool fake, const char* localIP,
    const char* otherIP = "192.0.2.11", int family = AF_INET, bool dualStack = false)
{
    _SockAddr boundLocal = {};
    const bool hasExplicitLocal = localIP && localIP[0] != '\0';
    if (hasExplicitLocal)
        Check(boundLocal.SetIP(localIP) != FALSE, "parse explicit local IP");
    const _SockAddr* expectedRelayIP = (hasExplicitLocal && !boundLocal.IsLoopback()) ? &boundLocal : nullptr;
    if (!fake) {
        // connect() before the first send (like Go's net.Dial("udp")): registration happens
        // before the native connect, but the route must be logged as connected.
        SOCKET c = UdpSocket(family, dualStack);
        if (hasExplicitLocal)
            Check(bind(c, &boundLocal, boundLocal.Size()) == 0, "bind connected-first socket to explicit local interface");
        DWORD shortTimeout = 2500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char*)&shortTimeout, sizeof(shortTimeout));
        const LONG before = log.unconnectedRoutes, connectedBefore = log.connectedRoutes;
        Check(connect(c, &target, target.Size()) == 0, "UDP connect before first send");
        char id = 'C', reply = 0;
        Check(send(c, &id, 1, 0) == 1 && recv(c, &reply, 1, 0) == 1 && reply == id, "connected-first UDP echo");
        WaitCount(log.connectedRoutes, connectedBefore + 1, "connected-first route is tagged connected");
        Check(log.unconnectedRoutes == before, "connected-first route is logged once");
        closesocket(c);
    }
    const LONG routes = log.unconnectedRoutes;
    SOCKET s = UdpSocket(family, dualStack);
    if (hasExplicitLocal)
        Check(bind(s, &boundLocal, boundLocal.Size()) == 0, "bind explicit local interface");
    DWORD timeout = 2500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    char sequence = 'a';
    auto exchange = [&](const _SockAddr& destination, bool connected, bool restored) {
        char id = sequence++, reply = 0;
        int sent = connected ? send(s, &id, 1, 0) : sendto(s, &id, 1, 0, &destination, destination.Size());
        Check(sent == 1, "state transition send");
        if (connected) {
            _SockAddr peer = {}; int size = sizeof(peer);
            Check(getpeername(s, &peer, &size) == 0 && IsRelayAddress(peer, expectedRelayIP) && !(peer == destination), "connected peer is the relay");
            Check(recv(s, &reply, 1, 0) == 1 && reply == id, "connected relay reply");
        } else {
            _SockAddr source = {}; int size = sizeof(source);
            Check(recvfrom(s, &reply, 1, 0, &source, &size) == 1 && reply == id, "unconnected UDP reply");
            Check(restored ? source == destination : IsRelayAddress(source, expectedRelayIP) && !(source == destination),
                "reply source follows current mode");
        }
    };
    exchange(target, false, false);
    WaitCount(log.unconnectedRoutes, routes + 1, "unconnected UDP route is not tagged connected");
    Check(log.npcapReplies == 0, "relayed replies are not logged as Npcap");
    char detail[512] = {};
    Check(host->ConfigureNpcap(NpcapAction::EnableIfAuthorized, detail, sizeof(detail)) == NpcapStatus::Ready,
        detail[0] ? detail : "Npcap must be installed and accessible for this test");
    exchange(target, false, true);
    WaitCount(log.npcapReplies, 1, "first Npcap reply on a route is logged");
    LONG replies = 1;
    if (!fake) {
        // Two destinations on the same socket, including a failed attempt to switch peer.
        _SockAddr other = target; Check(other.SetIP(otherIP) != FALSE, "second destination"); other.SetPort(10001);
        exchange(other, false, true);
        WaitCount(log.unconnectedRoutes, routes + 2, "second unconnected route is not tagged connected");
        WaitCount(log.npcapReplies, ++replies, "Npcap reply logged for the second route");
        Check(connect(s, &target, 1) == SOCKET_ERROR, "failed connect on unconnected socket");
        exchange(target, false, true);
        Check(connect(s, &target, target.Size()) == 0, "UDP connect to first peer");
        exchange(target, true, false);
        Check(WSAConnect(s, &other, 1, NULL, NULL, NULL, NULL) == SOCKET_ERROR, "invalid peer rejected");
        exchange(target, true, false);
        Check(WSAConnect(s, &other, other.Size(), NULL, NULL, NULL, NULL) == 0, "change UDP peer");
        exchange(other, true, false);
        SOCKADDR_STORAGE none = {};
        Check(connect(s, (sockaddr*)&none, family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in)) == 0,
            "remove UDP association");
        _SockAddr peer = {}; int size = sizeof(peer);
        Check(getpeername(s, &peer, &size) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "native peer removed");
        exchange(other, false, true);
        exchange(target, false, true);
    }
    host->ConfigureNpcap(NpcapAction::Disable, nullptr, 0);
    exchange(target, false, false);
    Sleep(100);
    Check(log.npcapReplies == replies, "Npcap replies are logged once per route");
    closesocket(s);
}

// The SOCKS5 server may report a reply from another port of the destination host. The
// session's only route still receives it through the local relay, with or without DoH.
static void CheckSingleRouteFallback(const _SockAddr& target)
{
    SOCKET s = Socket(true);
    DWORD timeout = 2500;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
    const char request[] = "shift-port:fallback";
    const int length = sizeof(request) - 1;
    Check(sendto(s, request, length, 0, &target, target.Size()) == length, "single-route send");
    char reply[64] = {}; _SockAddr source = {}; int size = sizeof(source);
    Check(recvfrom(s, reply, sizeof(reply), 0, &source, &size) == length && !memcmp(reply, request, length),
        "reply from another port reaches the only route");
    Check(source.IsLoopback(), "unmatched reply comes from the local relay, not a spoofed source");
    closesocket(s);
}

int main(int argc, char** argv) {
    Check(argc == 3, "arguments: socks-port mode");
    IsolateTestProcess(); WSADATA ws; WSAStartup(MAKEWORD(2, 2), &ws);
    _SockAddr target = {}; target.SetIP("192.0.2.10"); target.SetPort(9999);
    _SockAddr local = {}; local.SetIP("127.0.0.1"); local.SetPort(9999);
    int nativeErrors[3]; for (int i = 0; i < 3; ++i) nativeErrors[i] = SendError(i, local);
    SendSettings settings; settings.mode = argv[2]; UdpLog log;
    settings.chain.push_back(Hop(settings.mode == "doh-fakeip-direct" ? TEXT("NOPROXY") : TEXT("SOCKS5"),
        (WORD)atoi(argv[1])));
    if (settings.mode.find("doh") == 0) {
        settings.chain[0].dohEnabled = 1;
        strcpy_s(settings.chain[0].dohUrl.szbuf, "https://dns.google/dns-query");
        strcpy_s(settings.chain[0].dohBootstrap.szbuf, "8.8.8.8");
        target.SetIP("192.168.99.1"); target.SetPort(53);
    } else if (settings.mode == "single-route-doh") {
        settings.chain[0].dohEnabled = 1;
        strcpy_s(settings.chain[0].dohUrl.szbuf, "https://dns.google/dns-query");
        strcpy_s(settings.chain[0].dohBootstrap.szbuf, "8.8.8.8");
    }
    auto proxy = GetGlobalProxyInstance();
    proxy->GetSettingsInstance()->AddInstance(&settings); proxy->GetLogInstance()->AddInstance(&log);
    Check(proxy->EnableProxy() != FALSE, "host start");
    char pipe[MAX_PATH]; proxy->GetPRCInstance()->GetPRCPipeName(pipe, sizeof(pipe));
    Check(gp_HookWinsock(pipe) != FALSE, "own hook installation");
    if (settings.mode == "single-route" || settings.mode == "single-route-doh") {
        CheckSingleRouteFallback(target);
    } else if (settings.mode.find("loopback") == 0) {
        for (const char* address : {"127.0.0.1", "127.42.3.4", "127.255.0.1", "::1", "::ffff:127.0.0.1"})
            CheckLoopback(address);
    } else if (settings.mode == "fakeip" || settings.mode == "fakeip6" || settings.mode == "fakeip-legacy" ||
            settings.mode == "fakeip-custom") {
        target = CheckFakeDns(settings.mode == "fakeip6", settings.Pool());
        if (settings.mode != "fakeip6") {
            _SockAddr tcp = target;
            tcp.SetPort(18888);
            CheckFakeTcp(tcp);
        }
        CheckEcho(target);
        if (settings.CustomPool()) {
            CheckLoopback("127.254.12.15");  // Adjacent to the selected pool.
            for (DWORD offset = 11; offset <= 14; ++offset) {
                const std::string name = "offset-" + std::to_string(offset) + ".invalid";
                auto entry = gethostbyname(name.c_str());
                Check(entry && entry->h_length == 4, "remaining FakeIP host in /28 pool");
                DWORD ip = 0; memcpy(&ip, entry->h_addr_list[0], sizeof(ip));
                Check(ntohl(ip) == settings.Pool().network + offset, "sequential FakeIP allocation");
            }
            Check(!gethostbyname("overflow.invalid") && WSAGetLastError() == WSAENOBUFS,
                "exhausted FakeIP pool does not allocate its broadcast address");
            CheckFakeDns(false, settings.Pool());
        }
    } else if (settings.mode == "bound-lan") {
        std::string lanIP = FindBindableNonLoopbackIPv4();
        if (lanIP.empty()) lanIP = "127.0.0.2";
        _SockAddr local = {};
        Check(local.SetIP(lanIP.c_str()) != FALSE, "bound-lan local IP");
        const _SockAddr* expectedRelayIP = local.IsLoopback() ? nullptr : &local;
        SOCKET s = UdpSocket(AF_INET, false);
        Check(bind(s, &local, local.Size()) == 0, "bind non-loopback local IP");
        DWORD timeout = 2500;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
        char id = 'L', reply = 0;
        Check(sendto(s, &id, 1, 0, &target, target.Size()) == 1, "bound-lan unconnected sendto");
        _SockAddr source = {}; int size = sizeof(source);
        Check(recvfrom(s, &reply, 1, 0, &source, &size) == 1 && reply == id, "bound-lan unconnected reply");
        Check(IsRelayAddress(source, expectedRelayIP) && !(source == target), "bound-lan relay uses same local IP");
        Check(connect(s, &target, target.Size()) == 0, "bound-lan connect");
        id = 'M';
        Check(send(s, &id, 1, 0) == 1 && recv(s, &reply, 1, 0) == 1 && reply == id, "bound-lan connected echo");
        closesocket(s);
    } else if (settings.mode == "npcap" || settings.mode == "npcap-bound" ||
               settings.mode == "npcap-bound-lan" || settings.mode == "npcap-fakeip") {
        bool fake = settings.mode == "npcap-fakeip";
        std::string localIP;
        if (settings.mode == "npcap-bound") localIP = "127.0.0.2";
        else if (settings.mode == "npcap-bound-lan") {
            localIP = FindBindableNonLoopbackIPv4();
            if (localIP.empty()) localIP = "127.0.0.2";
        }
        CheckNpcapTransitions(proxy, log, fake ? CheckFakeDns() : target, fake,
            localIP.empty() ? nullptr : localIP.c_str());
    } else if (settings.mode == "npcap6") {
        _SockAddr target6 = {}; target6.SetIP("2001:db8::10"); target6.SetPort(9999);
        CheckNpcapTransitions(proxy, log, target6, false, nullptr, "2001:db8::11", AF_INET6, false);
    } else if (settings.mode == "npcap-dualstack") {
        // Go's net.ListenUDP("udp", nil) uses a dual-stack AF_INET6 socket for IPv4 peers.
        _SockAddr mapped = {}; mapped.SetIP("::ffff:192.0.2.10"); mapped.SetPort(9999);
        CheckNpcapTransitions(proxy, log, mapped, false, nullptr, "::ffff:192.0.2.11", AF_INET6, true);
    } else if (settings.mode == "fakeip-unmapped") {
        target.SetIP("198.18.255.254");
        CheckUdpEchoOnce(target);
        target.SetPort(18888);
        CheckFakeTcp(target);
    } else if (settings.mode == "fakeip-disabled") {
        CheckFakeDns(false, settings.Pool());
        CheckLoopback("127.255.0.2");
    } else if (settings.mode.find("fakeip-dns-") == 0 || settings.mode.find("doh-fakeip") == 0) {
        _SockAddr mapped = CheckFakeDns(false, settings.Pool());
        mapped.SetPort(53);
        _SockAddr unmapped = {};
        unmapped.SetIPLong(htonl(settings.Pool().network | 2));
        unmapped.SetPort(53);
        if (settings.mode == "doh-fakeip-direct") {
            CheckFakeAddressRejected(mapped);
            CheckFakeAddressRejected(unmapped);
        } else if (settings.mode.find("doh-fakeip") == 0) {
            CheckDohRefusal(mapped);
            CheckDohRefusal(unmapped);
        } else {
            CheckFakeTcp(mapped);
            CheckUdpEchoOnce(mapped);
            if (settings.mode == "fakeip-dns-no-replace") {
                CheckFakeAddressRejected(unmapped);
            } else {
                CheckFakeTcp(unmapped);
                CheckUdpEchoOnce(unmapped);
            }
        }
    } else if (settings.mode == "rebind") {
        CheckSocketRebind(target);
    } else if (settings.mode == "normal") {
        CheckFakeDns();
        for (int i = 0; i < 3; ++i) Check(SendError(i, target) == nativeErrors[i], "sendto retains native argument errors");
        CheckEcho(target);
    } else if (settings.mode == "doh-local" || settings.mode == "doh-local-npcap") {
        bool restore = settings.mode == "doh-local-npcap";
        if (restore) Check(proxy->ConfigureNpcap(NpcapAction::EnableIfAuthorized, nullptr, 0) == NpcapStatus::Ready, "Npcap ready for DoH");
        queryName = "1.99.168.192.in-addr.arpa";
        for (int api = 0; api < 2; ++api) {
            SOCKET s = Socket(true); auto q = Question(0x4400 + api, 12);
            WSABUF buffer = {(ULONG)q.size(), q.data()}; DWORD sent = 0;
            Check(api == 0 ? sendto(s, q.data(), (int)q.size(), 0, &target, target.Size()) == q.size() :
                WSASendTo(s, &buffer, 1, &sent, 0, &target, target.Size(), NULL, NULL) == 0 && sent == q.size(), "DoH DNS send");
            char reply[512]; _SockAddr source = {}; int size = sizeof(source);
            int n = recvfrom(s, reply, sizeof(reply), 0, &source, &size);
            Check(n >= 12 && (reply[3] & 15) == 5, "DoH local private PTR refusal");
            Check(restore ? source == target : source.IsLoopback() && !(source == target), "DoH UDP reply source");
            closesocket(s);
        }
    } else {
        int expected = WSAEACCES;
        if (settings.mode == "ipv6-blocked") { target.SetIP("2001:db8::10"); expected = WSAEAFNOSUPPORT; }
        if (settings.mode == "mdns-blocked") { target.SetIP("224.0.0.251"); target.SetPort(5353); expected = WSAEHOSTUNREACH; }
        SOCKET s = socket(target.sa_family, SOCK_DGRAM, 0);
        char byte = 'x'; WSABUF buffer = {1, &byte}; DWORD sent = 0;
        Check(sendto(s, &byte, 1, 0, &target, target.Size()) == SOCKET_ERROR && WSAGetLastError() == expected, "sendto policy");
        Check(WSASendTo(s, &buffer, 1, &sent, 0, &target, target.Size(), NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == expected, "WSASendTo policy");
        Check(sendto(s, &byte, -1, 0, &target, target.Size()) == SOCKET_ERROR && WSAGetLastError() == expected, "policy still precedes negative length");
        closesocket(s);
    }
    Check(gp_UnhookWinsock() != FALSE, "unhook");
    Check(proxy->DisableProxy() != FALSE, "host stop");
    settings.Detach(); log.Detach(); ReleaseGlobalProxyInstance(); WSACleanup();
    printf("UDP_SEND_HOOK_PASS %s\n", argv[2]);
}
