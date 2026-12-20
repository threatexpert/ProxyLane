/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/

#include "stdafx.h"
#include "UdpProxyTask.h"
#include "ProxyTaskMgr.h"
#include "PRCUdpPeer.h"
#include "ProxyLog.h"
#include "UdpAssociationPolicy.h"
#include "ProxyReceptionCentre.h"
#include "MitmBridge.h"
#include "QuicBridge.h"
#include "DohPolicy.h"
#include "GlobalProxy.h"
#include "InetCompat.h"

static const DWORD UDP_ASSOCIATION_IDLE_TIMEOUT = 5 * 60 * 1000;

// When an application explicitly bound its UDP socket to a non-loopback local
// unicast IP (for example 172.16.88.xx), Windows rejects sends from that socket
// to 127.0.0.1 with WSAEADDRNOTAVAIL (10049). Bind the local relay to the same
// local unicast IP so the socket can reach the relay and Npcap loopback replies
// can still restore the original public source address.
static bool ChooseExplicitRelayBindAddress(const PRCClient &client,
	char *bindAddress, size_t bindCapacity)
{
	if (!bindAddress || bindCapacity == 0)
		return false;
	bindAddress[0] = '\0';
	const int family = client.dstAddr.IsIPv6() ? AF_INET6 : AF_INET;
	if (client.srcAddr.sa_family != family ||
		client.srcAddr.IsAny() || client.srcAddr.IsLoopback())
		return false;
	if (family == AF_INET)
	{
		if ((ntohl(client.srcAddr.GetdwIP()) >> 24) >= 224)
			return false;
	}
	else
	{
		const IN6_ADDR *a = client.srcAddr.GetAddr6();
		if (!a || client.srcAddr.IsIPv4Mapped() || a->u.Byte[0] == 0xff ||
			IN6_IS_ADDR_LINKLOCAL(a) || IN6_IS_ADDR_SITELOCAL(a))
			return false;
	}
	if (family == AF_INET6)
		return ProxyInetNtopA(AF_INET6, client.srcAddr.GetAddr6(), bindAddress, bindCapacity) != NULL &&
			bindAddress[0] != '\0';
	IN_ADDR addr4 = {};
	addr4.S_un.S_addr = client.srcAddr.GetdwIP();
	return ProxyInetNtopA(AF_INET, &addr4, bindAddress, bindCapacity) != NULL &&
		bindAddress[0] != '\0';
}

static UdpAssociationPolicy::Destination GetUdpDestination(PRCClient &client)
{
	UdpAssociationPolicy::Destination destination;
	destination.hasDomain = client.szDomainName[0] != '\0';
	destination.domain = client.szDomainName;
	destination.family = client.dstAddr.sa_family;
	destination.ipv4 = client.dstAddr.GetdwIP();
	ZeroMemory(destination.ipv6, sizeof(destination.ipv6));
	if (client.dstAddr.IsIPv6() && client.dstAddr.GetAddr6())
		CopyMemory(destination.ipv6, client.dstAddr.GetAddr6(), sizeof(destination.ipv6));
	destination.port = client.dstAddr.GetPort();
	return destination;
}

CUdpProxyTask::CUdpProxyTask(CProxyUDPTaskMgr *pTaskmgr)
{
	m_pTaskmgr = pTaskmgr;
    m_dohWake = std::make_shared<CDohWakeup>(GetHwnd(), [this] { m_dohNoticeFailed = true; });

	m_pServer = NULL;
	m_pendingBytes = 0;
	m_pendingReplyBytes = 0;
	m_upstreamState = UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED;
	m_lastActivity = GetTickCount();
	m_nextServerReconnect = 0;
	m_serverReconnectDelay = 250;
	m_lastServerError = 0;

	m_LocalProxyUdpPort = 0;
}

CUdpProxyTask::~CUdpProxyTask(void)
{
	EndTask();
}

BOOL CUdpProxyTask::IsClosed()
{
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if(it->peer && it->peer->GetSocketHandle() != INVALID_SOCKET)
			return FALSE;
	}

	if(m_pServer)
	{
		if(m_pServer->GetSocketHandle() != INVALID_SOCKET)
			return FALSE;
	}
	
	return TRUE;
}

BOOL CUdpProxyTask::SetTaskInfo(LPPRCClient lpPRCClient, LPProxyInfo lpProxyInfo)
{
	do 
	{
		m_PRCClient = *lpPRCClient;
		m_udpUnconnected = (lpPRCClient->routingFlags & PRC_CLIENT_FLAG_UDP_UNCONNECTED) != 0;
		m_udpConnected = (lpPRCClient->routingFlags & PRC_CLIENT_FLAG_UDP_CONNECTED) != 0;
		m_ProxyInfo = *lpProxyInfo;
        if (DohPolicy::Intercept(m_PRCClient, m_ProxyInfo)) {
            IProxySettings* settings = m_pTaskmgr->m_pPRC->m_pGlobalProxy->GetSettingsInstance();
            for (;;) {
                const int count = settings->GetProxyChain(&m_PRCClient, m_dnsChain.empty() ? NULL : m_dnsChain.data(), (int)m_dnsChain.size());
                if (count < 2) { m_dnsChain.clear(); break; }
                const bool copied = count <= (int)m_dnsChain.size(); m_dnsChain.resize(count);
                if (copied) break;
            }
        }
		if (!AddRoute(lpPRCClient))
			break;
		// A connected UDP socket may never send a datagram (Go uses such
		// sockets for RFC 6724 source-address selection).  The application-
		// facing loopback route must exist before connect returns, but the
		// remote SOCKS5 association is activated only by the first datagram.
		m_upstreamState = UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED;
		return TRUE;

	} while(FALSE);

	delete m_pServer;
	m_pServer = NULL;

	return FALSE;
}

BOOL CUdpProxyTask::CreateServerPeer()
{
	ATLASSERT(m_pServer == NULL);
	CPRCUdpPeer *server = new CPRCUdpPeer(this);
	if (!server)
		return FALSE;
	server->SetIdentity(SERVER);

	CPRCUdpPeer::_CSAddrInfo csai;
	csai.zero();
	csai.srcAddr = m_PRCClient.GetProxyDestination();
	csai.dstAddr = m_PRCClient.srcAddr;
	server->SetAddrInfo(&csai);

	if (!server->ConnectProxy(&m_PRCClient, &m_ProxyInfo))
	{
		delete server;
		return FALSE;
	}

	m_pServer = server;
	m_upstreamState = m_ProxyInfo.GetProxyType() == PROXYTYPE_NOPROXY
		? UdpAssociationPolicy::UPSTREAM_READY
		: UdpAssociationPolicy::UPSTREAM_ASSOCIATING;
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if (it->peer && it->peer->GetSocketHandle() != INVALID_SOCKET)
		{
			it->peer->SetPartner(m_pServer);
			if (m_pServer->GetSocketHandle() != INVALID_SOCKET)
				m_pServer->SetPartner(it->peer);
		}
	}
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_READY)
	{
		m_serverReconnectDelay = 250;
		m_lastServerError = 0;
	}
	return TRUE;
}

BOOL CUdpProxyTask::AddRoute(LPPRCClient lpPRCClient)
{
	if (!lpPRCClient)
		return FALSE;
	UdpAssociationPolicy::Destination requested = GetUdpDestination(*lpPRCClient);
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if (UdpAssociationPolicy::IsSameDestination(
			GetUdpDestination(it->client), requested))
		{
			if (it->peer && it->peer->GetSocketHandle() != INVALID_SOCKET)
			{
				_SockAddr routeAddress = it->client.udpAddr;
				const _SockAddr resolved = it->client.proxyDstAddr;
				const DWORD resolvedFlag = it->client.routingFlags & PRC_CLIENT_FLAG_DOH_RESOLVED;
				it->client = *lpPRCClient;
				if (resolvedFlag) { it->client.proxyDstAddr = resolved; it->client.routingFlags |= resolvedFlag; }
				it->client.udpAddr = routeAddress;
				lpPRCClient->udpAddr = routeAddress;
				ATLTRACE(_T("UDP route reused: PID %d, socket %Iu, route %s:%d.\r\n"),
					lpPRCClient->dwPid, (ULONG_PTR)lpPRCClient->s,
					lpPRCClient->udpAddr.IsIPv6() ? _T("[::1]") : _T("127.0.0.1"),
					lpPRCClient->udpAddr.GetPort());
				return TRUE;
			}

			// Never return a route address whose socket has already closed.
			if (it->peer)
				delete it->peer;
			m_routes.erase(it);
			break;
		}
	}

	CPRCUdpPeer::_CSAddrInfo csai;
	csai.zero();
	csai.srcAddr = lpPRCClient->srcAddr;
	csai.dstAddr = lpPRCClient->GetProxyDestination();
	if (!lpPRCClient->HasProxyDestination())
	{
		strncpy(csai.szDomainName, lpPRCClient->szDomainName,
			sizeof(csai.szDomainName) - 1);
	}

	const int routeFamily = lpPRCClient->dstAddr.IsIPv6() ? AF_INET6 : AF_INET;
	const char *fallbackBind = routeFamily == AF_INET6 ? "::1" : "127.0.0.1";
	char explicitBind[64] = {};
	const bool tryExplicitBind = ChooseExplicitRelayBindAddress(
		*lpPRCClient, explicitBind, sizeof(explicitBind));

	auto createPeer = [&](const char *bindIp, _SockAddr &outAddress) -> CPRCUdpPeer *
	{
		CPRCUdpPeer *candidate = new CPRCUdpPeer(this);
		if (!candidate)
			return NULL;
		candidate->SetIdentity(1);
		candidate->SetPartner(m_pServer);
		candidate->SetAddrInfo(&csai);
		int outLength = sizeof(outAddress);
		if (!candidate->CreateUDPSocket(&outAddress, &outLength, 0,
			FD_READ | FD_WRITE | FD_OOB | FD_ACCEPT | FD_CONNECT | FD_CLOSE,
			bindIp, FALSE, routeFamily))
		{
			delete candidate;
			return NULL;
		}
		return candidate;
	};

	_SockAddr routeAddress;
	CPRCUdpPeer *peer = tryExplicitBind ? createPeer(explicitBind, routeAddress) : NULL;
	if (!peer)
		peer = createPeer(fallbackBind, routeAddress);
	if (!peer)
		return FALSE;
	lpPRCClient->udpAddr = routeAddress;

	UdpRoute route;
	route.client = *lpPRCClient;
	route.peer = peer;
	ZeroMemory(&route.applicationEndpoint, sizeof(route.applicationEndpoint));
	route.hasApplicationEndpoint = FALSE;
	route.firstDatagramLogged = FALSE;
	m_routes.push_back(route);
	if (m_routes.size() == 1)
	{
		if (m_pServer)
			m_pServer->SetPartner(peer);
		m_LocalProxyUdpPort = routeAddress.GetPort();
	}
	ATLTRACE(_T("UDP route reserved: PID %d, socket %Iu, route %s:%d.\r\n"),
		lpPRCClient->dwPid, (ULONG_PTR)lpPRCClient->s,
		routeAddress.IsIPv6() ? _T("[::1]") : _T("127.0.0.1"),
		routeAddress.GetPort());
	return TRUE;
}

BOOL CUdpProxyTask::HasRoute(const LPPRCClient lpPRCClient)
{
	if (!lpPRCClient)
		return FALSE;
	UdpAssociationPolicy::Destination requested = GetUdpDestination(*lpPRCClient);
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if (UdpAssociationPolicy::IsSameDestination(
			GetUdpDestination(it->client), requested))
			return TRUE;
	}
	return FALSE;
}

BOOL CUdpProxyTask::CanAcceptRoute(const LPPRCClient lpPRCClient)
{
	// Keep resolved aliases on separate associations so reply identity is exact.
	if (m_ProxyInfo.dohEnabled) return FALSE;
	if (!lpPRCClient)
		return FALSE;
	UdpAssociationPolicy::Destination requested = GetUdpDestination(*lpPRCClient);
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		// Redirected DNS routes deliberately keep independent associations.
		// Several original private resolvers all become the same public :53
		// endpoint, so a shared association could not identify the local route
		// for a reply.
		if (it->client.HasProxyDestination() ||
			lpPRCClient->HasProxyDestination())
			return FALSE;
		if (!UdpAssociationPolicy::CanShareAssociation(
			GetUdpDestination(it->client), requested))
			return FALSE;
	}
	return TRUE;
}

BOOL CUdpProxyTask::MatchesAssociation(const LPPRCClient lpPRCClient,
	const LPProxyInfo lpProxyInfo)
{
	return lpPRCClient && lpProxyInfo &&
		m_PRCClient.dwPid == lpPRCClient->dwPid &&
		m_PRCClient.processCreateTime == lpPRCClient->processCreateTime &&
		m_PRCClient.socketGeneration == lpPRCClient->socketGeneration &&
		m_PRCClient.s == lpPRCClient->s &&
		MatchesProxy(lpProxyInfo);
}

BOOL CUdpProxyTask::MatchesProxy(const LPProxyInfo lpProxyInfo)
{
	return lpProxyInfo &&
		m_ProxyInfo.GetProxyType() == lpProxyInfo->GetProxyType() &&
		m_ProxyInfo.nProxyPort == lpProxyInfo->nProxyPort &&
		m_ProxyInfo.reserved == lpProxyInfo->reserved &&
        m_ProxyInfo.dohEnabled == lpProxyInfo->dohEnabled &&
        m_ProxyInfo.dohBlockIPv6 == lpProxyInfo->dohBlockIPv6 &&
        strcmp(m_ProxyInfo.dohUrl.szbuf, lpProxyInfo->dohUrl.szbuf) == 0 &&
        strcmp(m_ProxyInfo.dohBootstrap.szbuf, lpProxyInfo->dohBootstrap.szbuf) == 0 &&
		strcmp(m_ProxyInfo.strTransportPsk.szbuf,
			lpProxyInfo->strTransportPsk.szbuf) == 0 &&
		_stricmp(m_ProxyInfo.strProxyHost.szbuf, lpProxyInfo->strProxyHost.szbuf) == 0;
}

BOOL CUdpProxyTask::PreserveAfterSocketClose()
{
	// Only an established or establishing association has a relay port worth
	// keeping; reserved, dormant or reconnecting tasks close as before.
	if (m_socketClosed || !m_pServer ||
		m_pServer->GetSocketHandle() == INVALID_SOCKET ||
		!UdpAssociationPolicy::ShouldPreserveAfterSocketClose(m_upstreamState) ||
		m_PRCClient.srcAddr.GetPort() == 0)
		return FALSE;
	m_socketClosed = true;
	m_socketClosedAt = GetTickCount();
	return TRUE;
}

BOOL CUdpProxyTask::CanAdoptSocket(const LPPRCClient lpPRCClient,
	const LPProxyInfo lpProxyInfo)
{
	return m_socketClosed && lpPRCClient &&
		m_upstreamState != UdpAssociationPolicy::UPSTREAM_CLOSING &&
		m_PRCClient.dwPid == lpPRCClient->dwPid &&
		m_PRCClient.processCreateTime == lpPRCClient->processCreateTime &&
		m_PRCClient.srcAddr == lpPRCClient->srcAddr &&
		MatchesProxy(lpProxyInfo);
}

VOID CUdpProxyTask::AdoptSocket(const LPPRCClient lpPRCClient)
{
	const ULONG_PTR oldSocket = (ULONG_PTR)m_PRCClient.s;
	m_PRCClient.s = lpPRCClient->s;
	m_PRCClient.socketGeneration = lpPRCClient->socketGeneration;
	m_PRCClient.dwTid = lpPRCClient->dwTid;
	m_udpUnconnected = (lpPRCClient->routingFlags & PRC_CLIENT_FLAG_UDP_UNCONNECTED) != 0;
	m_udpConnected = (lpPRCClient->routingFlags & PRC_CLIENT_FLAG_UDP_CONNECTED) != 0;
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		it->client.s = lpPRCClient->s;
		it->client.socketGeneration = lpPRCClient->socketGeneration;
	}
	m_socketClosed = false;
	m_lastActivity = GetTickCount();
	PrintText(_T("UDP association kept for re-created socket: PID %d, local port %d, socket %Iu -> %Iu.\r\n"),
		lpPRCClient->dwPid, lpPRCClient->srcAddr.GetPort(),
		oldSocket, (ULONG_PTR)lpPRCClient->s);
}

VOID CUdpProxyTask::OnPeerClosed(CPRCUdpPeer *pPeer, int errorCode)
{
	if (pPeer == m_pServer)
	{
		if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING ||
			m_upstreamState == UdpAssociationPolicy::UPSTREAM_DORMANT ||
			m_upstreamState == UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED)
			return;
		// Keep every application-facing route bound.  Deletion/recreation of
		// the closed server peer is deferred to the task timer so this callback
		// never deletes the object currently executing OnClose().
		if (m_pTaskmgr->ReportUdpAssociationFailure(&m_ProxyInfo,
			errorCode))
		{
			if (m_pTaskmgr->IsUdpPermanentlyUnsupported())
				CloseTask();
			else
			{
				ScheduleServerReconnect(errorCode);
				m_nextServerReconnect = GetTickCount() + 60 * 1000;
			}
		}
		else
			ScheduleServerReconnect(errorCode);
		return;
	}

	// A local route itself failed.  It cannot safely be handed out again;
	// close the task and let the manager remove it.
	CloseTask();
}

VOID CUdpProxyTask::OnServerReady(CPRCUdpPeer *pPeer)
{
	if (m_upstreamState != UdpAssociationPolicy::UPSTREAM_ASSOCIATING ||
		pPeer != m_pServer)
		return;
	m_upstreamState = UdpAssociationPolicy::UPSTREAM_READY;
	m_pTaskmgr->ReportUdpAssociationReady(&m_ProxyInfo);
	m_serverReconnectDelay = 250;
	m_lastServerError = 0;
	ATLTRACE(_T("UDP SOCKS5 association ready; local route %d.\r\n"),
		m_LocalProxyUdpPort);
	OnServerWritable();
}

VOID CUdpProxyTask::ScheduleServerReconnect(int errorCode)
{
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING)
		return;
	if (m_upstreamState != UdpAssociationPolicy::UPSTREAM_RECONNECT_WAIT)
	{
		m_upstreamState = UdpAssociationPolicy::UPSTREAM_RECONNECT_WAIT;
		m_nextServerReconnect = GetTickCount() + m_serverReconnectDelay;
		m_lastServerError = errorCode;
		PrintText(_T("UDP SOCKS5 association closed (error: %d); local route %d remains open, reconnecting.\r\n"),
			errorCode, m_LocalProxyUdpPort);
	}
	if (m_pServer && m_pServer->GetSocketHandle() != INVALID_SOCKET)
	{
		m_pServer->AsyncSelect(0);
		m_pServer->Close();
	}
}

VOID CUdpProxyTask::OnServerWritable()
{
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING)
		return;
	const DWORD now = GetTickCount();
	ExpirePendingDatagrams(now);
	FlushPendingReplies();

	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_RECONNECT_WAIT)
	{
		if ((LONG)(now - m_nextServerReconnect) < 0)
			return;

		CPRCUdpPeer *oldServer = m_pServer;
		m_pServer = NULL;
		for (UdpRouteList::iterator it = m_routes.begin();
			it != m_routes.end(); ++it)
		{
			if (it->peer)
				it->peer->SetPartner(NULL);
		}
		if (oldServer)
			delete oldServer;

		if (!CreateServerPeer())
		{
			int errorCode = WSAGetLastError();
			if (!errorCode)
				errorCode = WSAECONNREFUSED;
			if (m_pTaskmgr->ReportUdpAssociationFailure(
				&m_ProxyInfo, errorCode))
			{
				if (m_pTaskmgr->IsUdpPermanentlyUnsupported())
					CloseTask();
				else
				{
					m_upstreamState = UdpAssociationPolicy::UPSTREAM_RECONNECT_WAIT;
					m_nextServerReconnect = now + 60 * 1000;
				}
				return;
			}
			m_upstreamState = UdpAssociationPolicy::UPSTREAM_RECONNECT_WAIT;
			m_serverReconnectDelay = min(m_serverReconnectDelay * 2, (DWORD)5000);
			m_nextServerReconnect = now + m_serverReconnectDelay;
			return;
		}

		PrintText(_T("UDP SOCKS5 association restarting; local route %d was preserved.\r\n"),
			m_LocalProxyUdpPort);
	}

	if (m_upstreamState != UdpAssociationPolicy::UPSTREAM_READY || !m_pServer ||
		m_pServer->GetSocketHandle() == INVALID_SOCKET)
		return;

	while (!m_pending.empty())
	{
		PendingDatagram &packet = m_pending.front();
		if (now - packet.queuedAt > 5000)
		{
			m_pendingBytes -= (DWORD)packet.data.size();
			m_pending.pop_front();
			continue;
		}

		int sent;
		const char *packetData = packet.data.empty() ? "" : &packet.data[0];
		if (packet.target.IsDNValid())
		{
			CString destination(packet.target.szDomainName);
			sent = m_pServer->SendTo(packetData, (int)packet.data.size(),
				packet.target.dstAddr.GetPort(), destination);
		}
		else
		{
			sent = m_pServer->SendTo(packetData, (int)packet.data.size(),
				&packet.target.dstAddr, packet.target.dstAddr.Size());
		}
		if (sent == SOCKET_ERROR)
		{
			int errorCode = WSAGetLastError();
			if (errorCode != WSAEWOULDBLOCK)
				ScheduleServerReconnect(errorCode);
			break;
		}
		m_pendingBytes -= (DWORD)packet.data.size();
		m_pending.pop_front();
		m_pTaskmgr->m_pPRC->RecordTraffic(false, sent);
	}

	// ForwardClientDatagram owns each packet, including the first direct
	// packet queued during synchronous activation. The peer's receive buffer
	// is still populated on that call stack; resending it duplicates traffic.
	FlushPendingReplies();
    // Wake asynchronously: direct activation can call us from inside PumpQuic,
    // before its current datagram is consumed. Never reenter that drain.
    for(auto& route:m_routes) if(route.quic && route.peer)route.peer->TriggerEvent(FD_WRITE);
}

void CUdpProxyTask::OnMessage(UINT message, WPARAM low, LPARAM high, BOOL& handled) {
    if (!m_dohWake->Accept(message, low, high)) return;
    handled = TRUE;
    if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING) return;
    for (auto& route : m_routes) {
        for (auto it = route.dnsRequests.begin(); it != route.dnsRequests.end();) {
            std::vector<unsigned char> reply;
            if (!it->TryBuildReply(true, reply)) { ++it; continue; }
            if (route.capture) route.capture->Data(1, reply.data(), reply.size());
            DeliverServerDatagram(route, (const char*)reply.data(), (int)reply.size());
            it = route.dnsRequests.erase(it);
        }
    }
    for (auto& route : m_routes) {
        if (!route.doh || !route.doh->Done()) continue;
        route.doh->LogAddressResult(route.client, route.dohLog);
        if (!route.doh->Succeeded()) {
            route.doh.reset(); CloseTask("DoH resolution failed"); return;
        }
        route.client.proxyDstAddr = route.doh->Addresses().front();
        route.client.proxyDstAddr.SetPort(route.client.dstAddr.GetPort());
        route.client.routingFlags |= PRC_CLIENT_FLAG_DOH_RESOLVED;
        route.doh.reset();
        CPRCUdpPeer::_CSAddrInfo target = {};
        target.srcAddr = route.client.srcAddr;
        target.dstAddr = route.client.proxyDstAddr;
        route.peer->SetAddrInfo(&target);
        LogDohTargetSelection(m_pTaskmgr->m_pPRC, &route.client);
        auto pending = std::move(route.dohPending); route.dohPendingBytes = 0;
        for (auto& bytes : pending) {
            if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING) return;
            ForwardClientDatagram(route.peer, target, route.applicationEndpoint,
                bytes.empty() ? "" : bytes.data(), (int)bytes.size());
        }
    }
}

VOID CUdpProxyTask::OnMaintenanceTimer()
{
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING)
		return;
	const DWORD now = GetTickCount();
    if (m_dohNoticeFailed) { CloseTask("DoH completion notification failed"); return; }
	if (m_socketClosed &&
		UdpAssociationPolicy::IsSocketReuseGraceExpired(now, m_socketClosedAt))
	{
		CloseTask("application socket closed");
		return;
	}
	ExpirePendingDatagrams(now);
	FlushPendingReplies();

	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_DORMANT ||
		m_upstreamState == UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED)
		return;

	BOOL hasPendingWork = m_socketClosed || !m_pending.empty() ||
		!m_pendingReplies.empty();
	if (UdpAssociationPolicy::ShouldEnterDormant(now, m_lastActivity,
		UDP_ASSOCIATION_IDLE_TIMEOUT, hasPendingWork))
	{
		// This method is called only by the manager timer. Never destroy the
		// server peer from its own FD_WRITE/FD_CONNECT callback stack.
		EnterServerDormant();
		return;
	}

	OnServerWritable();
}

VOID CUdpProxyTask::ExpirePendingDatagrams(DWORD now)
{
	while (!m_pending.empty() &&
		(DWORD)(now - m_pending.front().queuedAt) > 5000)
	{
		m_pendingBytes -= (DWORD)m_pending.front().data.size();
		m_pending.pop_front();
	}
}

VOID CUdpProxyTask::EnterServerDormant()
{
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING ||
		m_upstreamState == UdpAssociationPolicy::UPSTREAM_DORMANT ||
		m_upstreamState == UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED ||
		!m_pending.empty() ||
		!m_pendingReplies.empty())
		return;

	m_upstreamState = UdpAssociationPolicy::UPSTREAM_DORMANT;
	m_serverReconnectDelay = 250;
	m_lastServerError = 0;

	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if (it->peer)
			it->peer->SetPartner(NULL);
	}

	CPRCUdpPeer *oldServer = m_pServer;
	if (oldServer)
	{
		oldServer->AsyncSelect(0);
		oldServer->Close();
	}
	m_pServer = NULL;
	delete oldServer;

	PrintText(_T("UDP association dormant after %d seconds; local route %d remains open.\r\n"),
		UDP_ASSOCIATION_IDLE_TIMEOUT / 1000, m_LocalProxyUdpPort);
}

VOID CUdpProxyTask::WakeServerAssociation()
{
	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_CLOSING ||
		!UdpAssociationPolicy::ShouldActivateUpstream(m_upstreamState))
		return;

	const BOOL firstActivation =
		m_upstreamState == UdpAssociationPolicy::UPSTREAM_ROUTE_RESERVED;
	m_upstreamState = UdpAssociationPolicy::UPSTREAM_ASSOCIATING;
	m_serverReconnectDelay = 250;
	ATLTRACE(firstActivation
		? _T("UDP upstream starting after first datagram; local route %d was ready.\r\n")
		: _T("UDP association waking; local route %d was preserved.\r\n"),
		m_LocalProxyUdpPort);

	if (!CreateServerPeer())
	{
		int errorCode = WSAGetLastError();
		if (!errorCode)
			errorCode = WSAECONNREFUSED;
		if (m_pTaskmgr->ReportUdpAssociationFailure(&m_ProxyInfo,
			errorCode))
		{
			if (m_pTaskmgr->IsUdpPermanentlyUnsupported())
				CloseTask();
			else
			{
				ScheduleServerReconnect(errorCode);
				m_nextServerReconnect = GetTickCount() + 60 * 1000;
			}
		}
		else
			ScheduleServerReconnect(errorCode);
		return;
	}

	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_READY)
		OnServerWritable();
}

VOID CUdpProxyTask::OnRouteWritable(CPRCUdpPeer *routePeer)
{
	FlushPendingReplies(routePeer);
    for(auto& route:m_routes) if(route.peer==routePeer && route.quic) PumpQuic(route);
}
void CUdpProxyTask::PumpQuic(UdpRoute& route) {
    char data[65536];
    for(unsigned side=0;side<2;++side) for(unsigned n=0;n<64;++n) {
        int length=route.quic->Peek(side,data,sizeof(data));if(length<=0)break;
        BOOL ok=side ? ForwardUpstreamDatagram(route.quicTarget,data,length) : DeliverServerDatagram(route,data,length);
        if(!ok)break;
        if(route.quic->Passthrough() && CProtocolTap::Enabled()) {
            if(!route.capture)route.capture=std::make_shared<CProtocolTap>(route.client,true);
            route.capture->Data(0,data,length);
        }
        route.quic->Consume(side);m_lastActivity=GetTickCount();
        if(n==63)route.peer->TriggerEvent(FD_WRITE);
    }
    if(route.quic->Drained()) {
        route.quicRetired = route.quic->WasMitm();
        route.quic.reset();
    }
}

BOOL CUdpProxyTask::ForwardClientDatagram(CPRCUdpPeer *routePeer,
	CPRCUdpPeer::_CSAddrInfo target, _SockAddr application,
	const char *data, int length)
{
	if (!data || length < 0)
		return FALSE;
	m_lastActivity = GetTickCount();

	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		if (it->peer == routePeer)
		{
			// When a relay listens on a non-loopback local NIC IP to match an
			// explicitly bound application socket, only accept datagrams from
			// that exact registered local endpoint.
			if (!it->client.udpAddr.IsLoopback() &&
				(!application.SameAddress(it->client.srcAddr) ||
				 application.GetPort() != it->client.srcAddr.GetPort()))
			{
				return FALSE;
			}
            // The listener is loopback-only. An application explicitly bound
            // to a local NIC can retain that source IP when sending to it.
            if (DohPolicy::Intercept(it->client, m_ProxyInfo) &&
                application.GetPort() != it->client.srcAddr.GetPort()) {
                if (!it->firstDatagramLogged) {
                    LogDnsRelayRoute(&it->client, "rejected datagram: application source port differs from registered socket", m_pTaskmgr->m_pPRC);
                    it->firstDatagramLogged = TRUE;
                }
                return FALSE;
            }
			it->applicationEndpoint = application;
			it->hasApplicationEndpoint = TRUE;
            if (DohPolicy::Intercept(it->client, m_ProxyInfo)) {
                if (CProtocolTap::Enabled() && !it->capture) it->capture = std::make_shared<CProtocolTap>(it->client, true);
                if (it->capture) it->capture->Data(0, data, length);
                m_pTaskmgr->m_pPRC->RecordTraffic(false, length);
                if (it->dnsRequests.size() >= 32) {
                    LogDnsRelayRoute(&it->client, "DNS request queue full", m_pTaskmgr->m_pPRC);
                    return FALSE;
                }
                CDnsDohRequest request;
                if (!request.Begin(it->client, m_ProxyInfo, m_dnsChain.empty() ? NULL : &m_dnsChain, data, length, m_pTaskmgr->m_pPRC)) return FALSE;
                it->dnsRequests.push_back(std::move(request));
                if (!it->dnsRequests.back().NotifyWhenReady(m_dohWake)) {
                    CloseTask("DoH completion notification failed"); return FALSE;
                }
                return TRUE;
            }
            if (DohPolicy::Needed(it->client, m_ProxyInfo)) {
                if (!(it->client.routingFlags & PRC_CLIENT_FLAG_DOH_RESOLVED)) {
                    if (!it->doh) {
                        it->doh = CDohQuery::Resolve(it->client, m_ProxyInfo, NULL, false, &it->dohLog, {}, m_pTaskmgr->m_pPRC);
                        if (!it->doh->NotifyWhenReady(m_dohWake)) {
                            CloseTask("DoH completion notification failed"); return FALSE;
                        }
                    }
                    if (it->dohPending.size() >= 64 || it->dohPendingBytes + length > 65536) {
                        CloseTask("DoH pending UDP queue limit exceeded"); return FALSE;
                    }
                    it->dohPending.emplace_back(data, data + length);
                    it->dohPendingBytes += length;
                    return TRUE;
                }
                target.dstAddr = it->client.proxyDstAddr;
                target.szDomainName[0] = 0;
            }
            if(it->quic) PumpQuic(*it);
            if(it->quicRetired) {
                // Late packets belong to retired MITM keys, never forward them
                // to the origin. A fresh v1/v2 Initial can reuse this route
                // (v2 is currently admitted as ordinary passthrough).
                const unsigned char* p=(const unsigned char*)data;
                if(length<1200)return TRUE;
                bool v1=(p[0]&0xf0)==0xc0 && !p[1] && !p[2] && !p[3] && p[4]==1;
                bool v2=(p[0]&0xf0)==0xd0 && p[1]==0x6b && p[2]==0x33 && p[3]==0x43 && p[4]==0xcf;
                if(!v1 && !v2)return TRUE;
                it->quicRetired=false;
                it->firstDatagramLogged=FALSE;
            }
            if(it->quic) {bool retained=it->quic->Feed(0,data,length);PumpQuic(*it);return retained?TRUE:ForwardUpstreamDatagram(target,data,length);}
			if (!it->firstDatagramLogged)
			{
				it->firstDatagramLogged = TRUE;
				// The route keeps the registration snapshot, taken before a native
				// connect(); log the socket's current state instead.
				PRCClient logged = it->client;
				if (m_udpConnected)
					logged.routingFlags |= PRC_CLIENT_FLAG_UDP_CONNECTED;
				else
					logged.routingFlags &= ~PRC_CLIENT_FLAG_UDP_CONNECTED;
				LogUdpFirstDatagram(m_pTaskmgr->m_pPRC, &logged,
					&m_ProxyInfo);
                it->quicTarget=target;
                it->quic=CQuicBridge::Open(this,routePeer,it->client,data,length);
                if(it->quic) {PumpQuic(*it);return TRUE;}
			}
            if (!CProtocolTap::Enabled()) it->capture.reset();
            else if (!it->capture) it->capture = std::make_shared<CProtocolTap>(it->client, true);
            if (it->capture) it->capture->Data(0, data, length);
			break;
		}
	}

    return ForwardUpstreamDatagram(target,data,length);
}
BOOL CUdpProxyTask::ForwardUpstreamDatagram(CPRCUdpPeer::_CSAddrInfo target,const char* data,int length) {
	if (UdpAssociationPolicy::ShouldActivateUpstream(m_upstreamState))
	{
		BOOL queued = QueueDatagram(target, data, length);
		if (queued)
			WakeServerAssociation();
		return queued;
	}

	if (m_upstreamState == UdpAssociationPolicy::UPSTREAM_READY && m_pServer &&
		m_pServer->GetSocketHandle() != INVALID_SOCKET && m_pending.empty())
	{
		int sent;
		if (target.IsDNValid())
		{
			CString destination(target.szDomainName);
			sent = m_pServer->SendTo(data, length, target.dstAddr.GetPort(), destination);
		}
		else
		{
			sent = m_pServer->SendTo(data, length, &target.dstAddr,
				target.dstAddr.Size());
		}
		if (sent != SOCKET_ERROR)
		{
			m_pTaskmgr->m_pPRC->RecordTraffic(false, sent);
			return TRUE;
		}
		if (WSAGetLastError() != WSAEWOULDBLOCK)
			ScheduleServerReconnect(WSAGetLastError());
	}

	return QueueDatagram(target, data, length);
}

BOOL CUdpProxyTask::ForwardServerDatagram(_SockAddr source,
	const char *data, int length)
{
	if (!data || length < 0)
		return FALSE;
	UdpRoute *selected = NULL;
	UdpRoute *domainCandidate = NULL;
	DWORD domainCandidateCount = 0;
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		const _SockAddr& effectiveDestination =
			it->client.GetProxyDestination();
		if (!it->peer || it->peer->GetSocketHandle() == INVALID_SOCKET ||
			effectiveDestination.GetPort() != source.GetPort())
			continue;
		if ((!it->client.IsDNValid() || (it->client.routingFlags & PRC_CLIENT_FLAG_DOH_RESOLVED)) &&
			effectiveDestination.SameAddress(source))
		{
			selected = &*it;
			break;
		}
		// Domain replies normally carry their resolved IPv4 address. The
		// destination port remains a stable discriminator.
		if (it->client.IsDNValid() && !(it->client.routingFlags & PRC_CLIENT_FLAG_DOH_RESOLVED))
		{
			domainCandidate = &*it;
			++domainCandidateCount;
		}
	}
	if (!selected && domainCandidateCount == 1)
		selected = domainCandidate;
	const bool matched = selected != NULL;
	if (!selected && domainCandidateCount == 0 && m_routes.size() == 1 &&
		m_routes.front().peer &&
		m_routes.front().peer->GetSocketHandle() != INVALID_SOCKET)
		selected = &m_routes.front();
	if (!selected)
		return FALSE;
	m_lastActivity = GetTickCount();
	if(selected->quic) {selected->quic->Feed(1,data,length);PumpQuic(*selected);return TRUE;}
    if(selected->quicRetired)return TRUE;

	if (!CProtocolTap::Enabled()) selected->capture.reset();
	if (selected->capture) selected->capture->Data(1, data, length);
    return DeliverServerDatagram(*selected,data,length,matched);
}
BOOL CUdpProxyTask::DeliverServerDatagram(UdpRoute& route,const char* data,int length, bool matched) {
    UdpRoute* selected=&route;
	_SockAddr application = selected->hasApplicationEndpoint ?
		selected->applicationEndpoint : selected->client.srcAddr;
	if (application.IsAny())
		application.SetIP(application.IsIPv6() ? "::1" : "127.0.0.1");
	if (matched && m_udpUnconnected && route.hasApplicationEndpoint &&
		application.GetPort() == route.client.srcAddr.GetPort() &&
		(route.client.srcAddr.IsAny() || route.client.srcAddr.SameAddress(application)))
	{
		const auto result = m_pTaskmgr->m_pPRC->m_pGlobalProxy->UdpReplies().Deliver(
			route.client.dstAddr, application, data, length);
		// A lost acknowledgement is not proof the helper didn't deliver.
		if (result == NpcapDelivery::Unconfirmed) return TRUE;
		if (result == NpcapDelivery::Delivered)
		{
			if (!route.npcapReplyLogged)
			{
				route.npcapReplyLogged = true;
				LogUdpNpcapReply(m_pTaskmgr->m_pPRC, &route.client);
			}
			m_pTaskmgr->m_pPRC->RecordTraffic(true, length);
			return TRUE;
		}
	}
	int sent = selected->peer->SendTo(data, length, &application,
		application.Size());
	if (sent == length)
	{
		m_pTaskmgr->m_pPRC->RecordTraffic(true, sent);
		return TRUE;
	}
	return QueueReply(selected->peer, application, data, length);
}

BOOL CUdpProxyTask::QueueReply(CPRCUdpPeer *routePeer,
	_SockAddr application, const char *data, int length)
{
	if (!routePeer || !data || length < 0)
		return FALSE;
	const DWORD maxPackets = 128;
	const DWORD maxBytes = 1024 * 1024;
	while (!m_pendingReplies.empty() &&
		(m_pendingReplies.size() >= maxPackets ||
		m_pendingReplyBytes + length > maxBytes))
	{
		m_pendingReplyBytes -= (DWORD)m_pendingReplies.front().data.size();
		m_pendingReplies.pop_front();
	}
	if ((DWORD)length > maxBytes)
		return FALSE;
	PendingReply reply;
	reply.routePeer = routePeer;
	reply.application = application;
	reply.data.assign(data, data + length);
	reply.queuedAt = GetTickCount();
	m_pendingReplyBytes += (DWORD)reply.data.size();
	m_pendingReplies.push_back(reply);
	return TRUE;
}

VOID CUdpProxyTask::FlushPendingReplies(CPRCUdpPeer *routePeer)
{
	DWORD now = GetTickCount();
	for (PendingReplyList::iterator it = m_pendingReplies.begin();
		it != m_pendingReplies.end(); )
	{
		if (now - it->queuedAt > 5000 || !it->routePeer ||
			it->routePeer->GetSocketHandle() == INVALID_SOCKET)
		{
			m_pendingReplyBytes -= (DWORD)it->data.size();
			it = m_pendingReplies.erase(it);
			continue;
		}
		if (routePeer && it->routePeer != routePeer)
		{
			++it;
			continue;
		}
		const char *packetData = it->data.empty() ? "" : &it->data[0];
		int sent = it->routePeer->SendTo(packetData, (int)it->data.size(),
			&it->application, it->application.Size());
		if (sent != (int)it->data.size())
		{
			++it;
			continue;
		}
		m_pendingReplyBytes -= (DWORD)it->data.size();
		it = m_pendingReplies.erase(it);
		m_pTaskmgr->m_pPRC->RecordTraffic(true, sent);
	}
}

BOOL CUdpProxyTask::QueueDatagram(CPRCUdpPeer::_CSAddrInfo target,
	const char *data, int length)
{
	const DWORD maxPackets = 128;
	const DWORD maxBytes = 1024 * 1024;
	while (!m_pending.empty() &&
		(m_pending.size() >= maxPackets || m_pendingBytes + length > maxBytes))
	{
		m_pendingBytes -= (DWORD)m_pending.front().data.size();
		m_pending.pop_front();
	}
	if ((DWORD)length > maxBytes)
		return FALSE;

	PendingDatagram packet;
	packet.target = target;
	packet.data.assign(data, data + length);
	packet.queuedAt = GetTickCount();
	m_pendingBytes += length;
	m_pending.push_back(packet);
	return TRUE;
}

VOID CUdpProxyTask::EndTask()
{
    m_dohWake->Cancel();
	m_upstreamState = UdpAssociationPolicy::UPSTREAM_CLOSING;
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
		it->capture.reset();
		if (it->peer)
		{
			it->peer->Close();
			delete it->peer;
			it->peer = NULL;
		}
	}
	m_routes.clear();
	m_pending.clear();
	m_pendingBytes = 0;
	m_pendingReplies.clear();
	m_pendingReplyBytes = 0;
	if(m_pServer)
	{
		m_pServer->Close();
		delete m_pServer;
		m_pServer = NULL;
	}
}

VOID CUdpProxyTask::CloseTask(const char* reason)
{
    m_dohWake->Cancel();
	m_upstreamState = UdpAssociationPolicy::UPSTREAM_CLOSING;
	m_pendingReplies.clear();
	m_pendingReplyBytes = 0;
	for (UdpRouteList::iterator it = m_routes.begin(); it != m_routes.end(); ++it)
	{
        it->doh.reset(); it->dohPending.clear(); it->dohPendingBytes = 0;
        it->dnsRequests.clear();
		if(it->capture) it->capture->CloseReason(reason);
		it->capture.reset();
		if (it->peer) it->peer->Close();
	}
	if(m_pServer)
	{
		m_pServer->Close();
	}
}
