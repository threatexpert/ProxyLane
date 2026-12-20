/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/

#include "stdafx.h"
#include "ProxyTaskMgr.h"
#include "PRCTcpPeer.h"
#include "MitmBridge.h"
#include "ProxyLog.h"
#include "DohPolicy.h"
//#include "PRCUdpPeer.h"

#define TIMER_TCPPERTASK 100
#define TIMER_TCPPERTASK_INTERVAL 1000

#define TIMER_IS_TASK_ALIVE 101
#define TIMER_IS_TASK_ALIVE_INTERVAL 30000

static DWORD HashUdpCapabilityCredential(const char *value)
{
	DWORD hash = 2166136261u;
	if (!value)
		return hash;
	while (*value)
	{
		hash ^= (BYTE)*value++;
		hash *= 16777619u;
	}
	return hash;
}

//////////////////////////////////////////////////////////////////////////

CProxyXTaskMgr::CProxyXTaskMgr(CProxyReceptionCentre *pPRC)
{
	m_pPRC = pPRC;
}

CProxyXTaskMgr::~CProxyXTaskMgr(void)
{

}

void CProxyXTaskMgr::OnAddTask(const LPPRCClient lpC, const LPProxyInfo lpPI)
{
	IProxyTaskMgr *p = IProxyTaskMgr::m_pNext;
	while(p)
	{
		p->OnAddTask(lpC, lpPI);
		p = p->m_pNext;
	}
}

void CProxyXTaskMgr::OnDelTask(const LPPRCClient lpC)
{
	IProxyTaskMgr *p = IProxyTaskMgr::m_pNext;
	while(p)
	{
		p->OnDelTask(lpC);
		p = p->m_pNext;
	}
}

void CProxyXTaskMgr::EnumTask(IProxyTaskMgr *pCallBack)
{

}

void CProxyXTaskMgr::OnEachTask(const LPPRCClient lpC, const LPProxyInfo lpPI)
{

}

BOOL CProxyXTaskMgr::GetTaskCount(DWORD *pCount)
{
	*pCount = 0;
	return FALSE;
}

BOOL CProxyXTaskMgr::TestTaskByPid(DWORD dwPid, ULONGLONG processCreateTime)
{
	HANDLE hProcess = OpenProcess( PROCESS_QUERY_INFORMATION|PROCESS_VM_READ, FALSE, dwPid);

	if (!hProcess)
	{
		if (GetLastError() == ERROR_ACCESS_DENIED)
			return TRUE;

		return FALSE;
	}
	FILETIME created, exited, kernel, user;
	BOOL queried = GetProcessTimes(hProcess, &created, &exited, &kernel, &user);
	CloseHandle(hProcess);
	if (!queried)
		return FALSE;
	ULONGLONG actual = ((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime;
	return processCreateTime == 0 || actual == processCreateTime;
}


//////////////////////////////////////////////////////////////////////////


CProxyTCPTaskMgr::CProxyTCPTaskMgr(CProxyReceptionCentre *pPRC)
	: CProxyXTaskMgr(pPRC)
{
}

CProxyTCPTaskMgr::~CProxyTCPTaskMgr(void)
{
}


BOOL CProxyTCPTaskMgr::OnNewTask(SOCKET sClient, LPPRCClient lpPRCClient, LPProxyInfo lpProxyInfo,
	IProxyLog::ConnectionStage& stage, bool& deferredRoute, const ProxyChain *lpChain)
{
	stage = IProxyLog::STAGE_ALLOCATE;
	CTcpProxyTask *pTask = new CTcpProxyTask(this);
	if(pTask == NULL)
	{
		WSASetLastError(WSAENOBUFS);
		return FALSE;
	}

	if(!pTask->SetTaskInfo(sClient, lpPRCClient, lpProxyInfo, stage, lpChain))
	{
		const int error = WSAGetLastError();
		delete pTask;
		WSASetLastError(error);
		return FALSE;
	}

	CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
	deferredRoute = pTask->m_sniffingSni;
	OnAddTask(lpPRCClient, lpProxyInfo);
	if(m_tasklist.size() == 0)
	{
		SetTimer(TIMER_TCPPERTASK, TIMER_TCPPERTASK_INTERVAL);
		SetTimer(TIMER_IS_TASK_ALIVE, TIMER_IS_TASK_ALIVE_INTERVAL);
	}
	m_tasklist.push_back(pTask);
	return TRUE;
}

BOOL CProxyTCPTaskMgr::OnDeleteTask(CTcpProxyTask *pTask)
{
	CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
	OnDelTask(&pTask->m_PRCClient);
	m_tasklist.remove(pTask);
	if(m_tasklist.size() == 0)
	{
		KillTimer(TIMER_TCPPERTASK);
		KillTimer(TIMER_IS_TASK_ALIVE);
	}
	delete pTask;
	return TRUE;
}

VOID CProxyTCPTaskMgr::RemoveAllTasks()
{
	CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
	for(list<CTcpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); it++)
	{
		CTcpProxyTask *pObj = *it;
		pObj->EndTask();
		//notify call back
		OnDelTask(&pObj->m_PRCClient);
		delete pObj;
	}
	m_tasklist.clear();
}

DWORD CProxyTCPTaskMgr::PrepareReconnect(BOOL decrypt)
{
    (void)decrypt;
    CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
    DWORD count = 0;
    for (auto task : m_tasklist) {
        // A new monitoring run cannot resume any TCP capture across a gap,
        // including TLS bridges kept alive after stopping the previous run.
        task->m_reconnectSelected = !task->IsDeletePending() && !task->m_reconnectPending;
        if (task->m_reconnectSelected) ++count;
    }
    return count;
}
void CProxyTCPTaskMgr::CompleteReconnect(BOOL disconnect)
{
    CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
    for (auto task : m_tasklist) {
        if (task->m_reconnectSelected && disconnect) task->m_reconnectPending = true;
        task->m_reconnectSelected = false;
    }
}

VOID CProxyTCPTaskMgr::OnTimer(UINT_PTR nIDEvent)
{
	switch(nIDEvent)
	{
	case TIMER_TCPPERTASK:
		{
			CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
			for(list<CTcpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); )
			{
				CTcpProxyTask *pObj = *it;
                if (pObj->m_reconnectPending) {
                    pObj->EndTask();
                    OnDelTask(&pObj->m_PRCClient);
                    it = m_tasklist.erase(it);
                    delete pObj;
                    continue;
                }
                if(pObj->m_pClient && pObj->m_pClient->GetSocketHandle() != INVALID_SOCKET)
					pObj->m_pClient->OnTimer();
				if(pObj->m_pServer && pObj->m_pServer->GetSocketHandle() != INVALID_SOCKET)
					pObj->m_pServer->OnTimer();
				if (pObj->IsDeletePending())
				{
					OnDelTask(&pObj->m_PRCClient);
					it = m_tasklist.erase(it);
					delete pObj;
				}
				else
				{
					++it;
				}
			}
			if (m_tasklist.empty())
			{
				KillTimer(TIMER_TCPPERTASK);
				KillTimer(TIMER_IS_TASK_ALIVE);
			}

			ATLTRACE("tasklist.size() = %d\r\n", (INT)m_tasklist.size());
		}
		break;

	case TIMER_IS_TASK_ALIVE:
		{
			CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
			for(list<CTcpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); )
			{
				CTcpProxyTask *pObj = *it;
				if (!TestTaskByPid(pObj->m_PRCClient.dwPid,
					pObj->m_PRCClient.processCreateTime))
				{
					pObj->EndTask();
					OnDelTask(&pObj->m_PRCClient);
					delete pObj;
					m_tasklist.erase(it++);
				}else
				{
					it++;
				}
			}
		}
		break;
	}
}


void CProxyTCPTaskMgr::EnumTask(IProxyTaskMgr *pCallBack)
{
	CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
	for(list<CTcpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); it++)
	{
		CTcpProxyTask *pObj = *it;
		pCallBack->OnEachTask(&pObj->m_PRCClient, &pObj->m_ProxyInfo);
	}
}

BOOL CProxyTCPTaskMgr::GetTaskCount(DWORD *pCount)
{
	CTSList<CTcpProxyTask*>::critical lc = m_tasklist;
	*pCount = (DWORD)m_tasklist.size();
	return TRUE;
}
//////////////////////////////////////////////////////////////////////////
//////////////////////////////////////////////////////////////////////////

CProxyUDPTaskMgr::CProxyUDPTaskMgr(CProxyReceptionCentre *pPRC)
	: CProxyXTaskMgr(pPRC)
{
	memset(m_PortState, 0, sizeof(m_PortState));
}

CProxyUDPTaskMgr::~CProxyUDPTaskMgr(void)
{
}

VOID CProxyUDPTaskMgr::FlushUdpCapabilitySummary()
{
	if (m_udpCapability.suppressedAttempts)
	{
		PrintText(_T("Suppressed %lu UDP association attempts while UDP was unavailable.\r\n"),
			m_udpCapability.suppressedAttempts);
		m_udpCapability.suppressedAttempts = 0;
	}
}

VOID CProxyUDPTaskMgr::EnsureUdpCapabilityProfile(LPProxyInfo lpProxyInfo)
{
	CStringA key;
	if (lpProxyInfo)
		key.Format("%d|%d|%d|%s|%s|%08lx|%08lx",
			lpProxyInfo->GetProxyType(),
			lpProxyInfo->nProxyPort, lpProxyInfo->reserved,
			lpProxyInfo->strProxyHost.szbuf,
			lpProxyInfo->strProxyUser.szbuf,
			HashUdpCapabilityCredential(lpProxyInfo->strProxyPass.szbuf),
			HashUdpCapabilityCredential(lpProxyInfo->strTransportPsk.szbuf));
	if (key == m_udpCapabilityKey)
		return;
	FlushUdpCapabilitySummary();
	m_udpCapability.Reset();
	m_udpCapabilityKey = key;
}

BOOL CProxyUDPTaskMgr::CanStartUdpAssociation(LPProxyInfo lpProxyInfo)
{
	EnsureUdpCapabilityProfile(lpProxyInfo);
	if (!lpProxyInfo || lpProxyInfo->GetProxyType() == PROXYTYPE_NOPROXY)
		return TRUE;
	if (lpProxyInfo->GetProxyType() != PROXYTYPE_SOCKS5)
	{
		if (m_udpCapability.state != UdpAssociationPolicy::CAPABILITY_UNSUPPORTED)
			PrintText(_T("The selected proxy protocol does not support UDP; UDP is blocked for this runtime.\r\n"));
		m_udpCapability.ReportFailure(GetTickCount(), TRUE);
		WSASetLastError(WSAEOPNOTSUPP);
		return FALSE;
	}
	if (!m_udpCapability.CanAttempt(GetTickCount()))
	{
		++m_udpCapability.suppressedAttempts;
		WSASetLastError(m_udpCapability.state ==
			UdpAssociationPolicy::CAPABILITY_UNSUPPORTED
				? WSAEOPNOTSUPP : WSAEHOSTUNREACH);
		return FALSE;
	}
	return TRUE;
}

BOOL CProxyUDPTaskMgr::ReportUdpAssociationFailure(LPProxyInfo lpProxyInfo,
	int errorCode)
{
	EnsureUdpCapabilityProfile(lpProxyInfo);
	const BOOL permanent = errorCode == WSAEOPNOTSUPP;
	const UdpAssociationPolicy::CapabilityState oldState =
		m_udpCapability.state;
	const BOOL blocked = m_udpCapability.ReportFailure(
		GetTickCount(), permanent);
	if (blocked && m_udpCapability.state != oldState)
	{
		CString endpoint;
		endpoint.Format(_T("%S:%d"), lpProxyInfo->strProxyHost.szbuf,
			lpProxyInfo->nProxyPort);
		if (permanent)
			PrintText(_T("SOCKS5 proxy %s does not support UDP ASSOCIATE; UDP is blocked for this runtime.\r\n"),
				(LPCTSTR)endpoint);
		else
			PrintText(_T("SOCKS5 UDP temporarily unavailable after 3 failures; blocking new attempts for 60 seconds (%s).\r\n"),
				(LPCTSTR)endpoint);
	}
	return blocked;
}

VOID CProxyUDPTaskMgr::ReportUdpAssociationReady(LPProxyInfo lpProxyInfo)
{
	EnsureUdpCapabilityProfile(lpProxyInfo);
	FlushUdpCapabilitySummary();
	m_udpCapability.ReportSuccess();
}

BOOL CProxyUDPTaskMgr::IsUdpPermanentlyUnsupported() const
{
	return m_udpCapability.state ==
		UdpAssociationPolicy::CAPABILITY_UNSUPPORTED;
}

void CProxyUDPTaskMgr::UpdatePeer(const PRCClient& client)
{
	CTSList<CUdpProxyTask*>::critical lock = m_tasklist;
	for (auto task : m_tasklist)
	{
		const auto& owner = task->m_PRCClient;
		if (owner.dwPid == client.dwPid && owner.processCreateTime == client.processCreateTime &&
			owner.socketGeneration == client.socketGeneration && owner.s == client.s)
		{
			task->m_udpUnconnected = (client.routingFlags & PRC_CLIENT_FLAG_UDP_UNCONNECTED) != 0;
			task->m_udpConnected = (client.routingFlags & PRC_CLIENT_FLAG_UDP_CONNECTED) != 0;
		}
	}
}

BOOL CProxyUDPTaskMgr::OnNewTask(LPPRCClient lpPRCClient, LPProxyInfo lpProxyInfo)
{
	if (!lpPRCClient || !lpProxyInfo)
		return FALSE;
	if (!DohPolicy::Intercept(*lpPRCClient, *lpProxyInfo) && !CanStartUdpAssociation(lpProxyInfo))
		return FALSE;
	// Refresh existing associations before taking the non-recursive task-list lock.
	UpdatePeer(*lpPRCClient);
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin(); it != m_tasklist.end(); )
	{
		CUdpProxyTask *existing = *it;
		if (existing->MatchesAssociation(lpPRCClient, lpProxyInfo) &&
			existing->IsClosed())
		{
			// A closed task may remain in the list until the maintenance timer.
			// It must never return its stale route port to a new registration.
			it = m_tasklist.erase(it);
			RemoveTask(existing);
			continue;
		}
		++it;
	}

	// First prefer the task which already owns this destination.  This keeps
	// repeated registrations on their original SOCKS5 UDP association even
	// when several associations exist for the same application socket.
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin();
		it != m_tasklist.end(); ++it)
	{
		CUdpProxyTask *existing = *it;
		if (existing->MatchesAssociation(lpPRCClient, lpProxyInfo) &&
			existing->HasRoute(lpPRCClient))
		{
			if (!existing->AddRoute(lpPRCClient))
				return FALSE;
			RegisterRoutePort(lpPRCClient);
			return TRUE;
		}
	}

	// A closed socket's association that already carried this destination:
	// the replacement socket keeps the same relay port and route port.
	if (AdoptClosedSocketTask(lpPRCClient, lpProxyInfo, TRUE))
		return TRUE;

	BOOL requiresSeparateAssociation = FALSE;
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin();
		it != m_tasklist.end(); ++it)
	{
		CUdpProxyTask *existing = *it;
		if (!existing->MatchesAssociation(lpPRCClient, lpProxyInfo))
			continue;
		if (!existing->CanAcceptRoute(lpPRCClient))
		{
			requiresSeparateAssociation = TRUE;
			continue;
		}
		if (!existing->AddRoute(lpPRCClient))
			return FALSE;
		RegisterRoutePort(lpPRCClient);
		return TRUE;
	}

	if (AdoptClosedSocketTask(lpPRCClient, lpProxyInfo, FALSE))
		return TRUE;

	CUdpProxyTask *pTask = new CUdpProxyTask(this);
	if(pTask == NULL)
		return FALSE;

	if(!pTask->SetTaskInfo(lpPRCClient, lpProxyInfo))
	{
		delete pTask;
		return FALSE;
	}

	RegisterRoutePort(lpPRCClient);
	if (requiresSeparateAssociation)
	{
		PrintText(_T("UDP route split: PID %d, socket %Iu, destination port %d uses a separate SOCKS5 association.\r\n"),
			lpPRCClient->dwPid, (ULONG_PTR)lpPRCClient->s,
			lpPRCClient->dstAddr.GetPort());
	}

	OnAddTask(lpPRCClient, lpProxyInfo);
	if(m_tasklist.size() == 0)
	{
		SetTimer(TIMER_TCPPERTASK, TIMER_TCPPERTASK_INTERVAL);
		SetTimer(TIMER_IS_TASK_ALIVE, TIMER_IS_TASK_ALIVE_INTERVAL);
	}

	m_tasklist.push_back(pTask);
	return TRUE;
}

// Caller holds the task-list lock.
BOOL CProxyUDPTaskMgr::AdoptClosedSocketTask(LPPRCClient lpPRCClient,
	LPProxyInfo lpProxyInfo, BOOL requireRoute)
{
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin();
		it != m_tasklist.end(); ++it)
	{
		CUdpProxyTask *existing = *it;
		if (!existing->CanAdoptSocket(lpPRCClient, lpProxyInfo))
			continue;
		if (requireRoute ? !existing->HasRoute(lpPRCClient)
			: !existing->CanAcceptRoute(lpPRCClient))
			continue;
		if (!existing->AddRoute(lpPRCClient))
			return FALSE;
		existing->AdoptSocket(lpPRCClient);
		RegisterRoutePort(lpPRCClient);
		return TRUE;
	}
	return FALSE;
}

BOOL CProxyUDPTaskMgr::OnDeleteTask(CUdpProxyTask *pTask)
{
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	m_tasklist.remove(pTask);
	if(m_tasklist.size() == 0)
	{
		KillTimer(TIMER_TCPPERTASK);
		KillTimer(TIMER_IS_TASK_ALIVE);
	}
	RemoveTask(pTask);
	return TRUE;
}

INT  CProxyUDPTaskMgr::KillTasks(LPPRCClient lpPRCClient)
{
	if (!lpPRCClient)
		return 0;
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	int nCount = 0;
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); it++)
	{
		CUdpProxyTask *pObj = *it;

		if (pObj->m_PRCClient.dwPid == lpPRCClient->dwPid &&
			pObj->m_PRCClient.processCreateTime == lpPRCClient->processCreateTime &&
			pObj->m_PRCClient.socketGeneration == lpPRCClient->socketGeneration &&
			pObj->m_PRCClient.s == lpPRCClient->s)
		{
			// Keep an active association (and its route port) for a short
			// grace period so a same-port replacement socket can take it over.
			if (!pObj->PreserveAfterSocketClose())
			{
				ClearTaskPortStates(pObj);
				pObj->CloseTask("application socket closed");
			}
			nCount ++;
		}
	}

	return nCount;
}

VOID CProxyUDPTaskMgr::RemoveAllTasks()
{
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	while (!m_tasklist.empty())
	{
		CUdpProxyTask *pObj = m_tasklist.front();
		m_tasklist.pop_front();
		pObj->CloseTask("proxy stopped");
		RemoveTask(pObj);
	}
	KillTimer(TIMER_TCPPERTASK);
	KillTimer(TIMER_IS_TASK_ALIVE);
	FlushUdpCapabilitySummary();
	m_udpCapability.Reset();
	m_udpCapabilityKey.Empty();
}

VOID CProxyUDPTaskMgr::RemoveTask(CUdpProxyTask* pTask)
{
	if (!pTask)
		return;
	ClearTaskPortStates(pTask);
	OnDelTask(&pTask->m_PRCClient);
	delete pTask;
}

VOID CProxyUDPTaskMgr::RegisterRoutePort(const LPPRCClient lpPRCClient)
{
	if (!lpPRCClient)
		return;
	WORD routePort = lpPRCClient->udpAddr.GetPort();
	m_PortState[routePort].clientip = lpPRCClient->srcAddr.GetdwIP();
	m_PortState[routePort].clientport = lpPRCClient->srcAddr.GetPort();
	m_PortState[routePort].proxyport = routePort;
}

VOID CProxyUDPTaskMgr::ClearTaskPortStates(CUdpProxyTask *pTask)
{
	if (!pTask)
		return;
	for (CUdpProxyTask::UdpRouteList::iterator it = pTask->m_routes.begin();
		it != pTask->m_routes.end(); ++it)
	{
		WORD routePort = it->client.udpAddr.GetPort();
		if (m_PortState[routePort].proxyport == routePort)
			ZeroMemory(&m_PortState[routePort], sizeof(m_PortState[routePort]));
	}
}

VOID CProxyUDPTaskMgr::OnTimer(UINT_PTR nIDEvent)
{
	switch(nIDEvent)
	{
	case TIMER_TCPPERTASK:
		{
			CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
			for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin();
				it != m_tasklist.end(); )
			{
				CUdpProxyTask *pObj = *it;
				pObj->OnMaintenanceTimer();
				if (pObj->IsClosed())
				{
					it = m_tasklist.erase(it);
					RemoveTask(pObj);
				}
				else
				{
					++it;
				}
			}
			if (m_tasklist.empty())
			{
				KillTimer(TIMER_TCPPERTASK);
				KillTimer(TIMER_IS_TASK_ALIVE);
			}
		}
		break;
	case TIMER_IS_TASK_ALIVE:
		{
			CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
			for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); )
			{
				CUdpProxyTask *pObj = *it;

				if (!TestTaskByPid(pObj->m_PRCClient.dwPid,
					pObj->m_PRCClient.processCreateTime))
				{
					pObj->CloseTask("application process exited");
					it = m_tasklist.erase(it);
					RemoveTask(pObj);
				}else if (pObj->IsClosed())
				{
					it = m_tasklist.erase(it);
					RemoveTask(pObj);
				}else
				{
					it++;
				}

			}
		}
		break;
	}
}

void CProxyUDPTaskMgr::EnumTask(IProxyTaskMgr *pCallBack)
{
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	for(list<CUdpProxyTask*>::iterator it = m_tasklist.begin(); it!=m_tasklist.end(); it++)
	{
		CUdpProxyTask *pObj = *it;
		pCallBack->OnEachTask(&pObj->m_PRCClient, &pObj->m_ProxyInfo);
	}
}

BOOL CProxyUDPTaskMgr::GetUDPPortState(UDPLocalProxyAddrInfo *pLPAI)
{
	if (!m_PortState[pLPAI->proxyport].proxyport)
		return FALSE;

	return (m_PortState[pLPAI->proxyport].clientip == pLPAI->clientip && m_PortState[pLPAI->proxyport].clientport == pLPAI->clientport);
}

BOOL CProxyUDPTaskMgr::GetTaskCount(DWORD *pCount)
{
	CTSList<CUdpProxyTask*>::critical lc = m_tasklist;
	*pCount = (DWORD)m_tasklist.size();
	return TRUE;
}
