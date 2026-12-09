#include "stdafx.h"
#include "PRCUdpServer.h"
#include "ProxyReceptionCentre.h"
#include "GlobalProxy.h"
#include "ProxyLog.h"
#include "ProxySettings.h"
#include "DnsRedirectPolicy.h"
#include "DohPolicy.h"

CPRCUdpServer::CPRCUdpServer(CProxyReceptionCentre *pPRC)
	: CPRCXServer(pPRC)
	, m_ProxyTaskMgr(pPRC)
{
	m_hWnd = NULL;
}

CPRCUdpServer::~CPRCUdpServer(void)
{
	if(m_hWnd)
		DestroyWnd();
}

BOOL CPRCUdpServer::InitWnd()
{
	WNDCLASS wndclass;
	memset(&wndclass, 0, sizeof(wndclass));
	wndclass.lpfnWndProc = CPRCUdpServer::WndProc;
	wndclass.lpszClassName = _T("CPRCUdpServer");

	RegisterClass(&wndclass);

	m_hWnd = CreateWindow(_T("CPRCUdpServer"), _T("PRCUdpServer"),
		WS_OVERLAPPEDWINDOW, 0, 0, 0, 0,
		NULL, NULL, NULL, NULL);

	if(m_hWnd == NULL)
		return FALSE;

	SetWindowLongPtr(m_hWnd, GWLP_USERDATA, (LONG_PTR)this);

	return TRUE;
};

BOOL CPRCUdpServer::DestroyWnd()
{
	if(m_hWnd)
	{
		if(::DestroyWindow(m_hWnd))
		{
			m_hWnd = NULL;
			return TRUE;
		}
	}
	return FALSE;
}

LRESULT CALLBACK CPRCUdpServer::WndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam)
{
	CPRCUdpServer *_this = (CPRCUdpServer*)GetWindowLongPtr(hWnd, GWLP_USERDATA);
	switch(uMsg)
	{
	case WM_PRC_UDP_PEER_CHANGED:
		_this->m_ProxyTaskMgr.UpdatePeer(*reinterpret_cast<PRCClient*>(lParam));
		return TRUE;
	case WM_PRC_REG_CLIENT:
		{
			LPPRCClient lpPRCClient = (LPPRCClient)lParam;
			return _this->OnLocalThreadRegister(lpPRCClient);
		}
		break;
	case WM_PRC_UNREG_CLIENT:
		{
			LPPRCClient lpPRCClient = (LPPRCClient)lParam;
			return _this->OnLocalThreadUnregister(lpPRCClient);
		}
		break;

	default:
		break;
	}
	return DefWindowProc(hWnd, uMsg, wParam, lParam);
}


BOOL CPRCUdpServer::StartupServer()
{
	return InitWnd();
}


BOOL CPRCUdpServer::ShutdownServer()
{
	m_ProxyTaskMgr.RemoveAllTasks();
	return DestroyWnd();
}

BOOL CPRCUdpServer::UpdatePeer(LPPRCClient client)
{
	return (BOOL)SendMessage(m_hWnd, WM_PRC_UDP_PEER_CHANGED, 0, (LPARAM)client);
}

BOOL CPRCUdpServer::OnRegister(LPPRCClient lpPRCClient)
{
	LRESULT result = SendMessage(m_hWnd, WM_PRC_REG_CLIENT, 0,
		(LPARAM)lpPRCClient);
	if (result == TRUE)
		return TRUE;
	WSASetLastError(result < 0 ? (int)-result : WSAEFAULT);
	return FALSE;
}

INT CPRCUdpServer::OnLocalThreadRegister(LPPRCClient lpPRCClient)
{
	ATLASSERT(m_hWnd);

	ProxyInfo pisetting;
	ProxySettingsInfo settings;
	memset(&pisetting, 0, sizeof(pisetting));
	memset(&settings, 0, sizeof(settings));

	IProxySettings *pProxySettings = m_pGlobalProxy->GetSettingsInstance();
	if(!pProxySettings->GetProxyInfo(lpPRCClient, &pisetting))
	{
		PrintText(_T("Failed to get proxy information.\r\n"));
		return -WSAEINVAL;
	}
	if (!pProxySettings->GetProxySettings(&settings))
	{
		PrintText(_T("Failed to get proxy settings.\r\n"));
		return -WSAEINVAL;
	}

	DnsRedirectPolicy::Apply(*lpPRCClient, settings, pisetting);
    if (settings.bBlockUDP && DohPolicy::Intercept(*lpPRCClient, pisetting)) return -WSAEACCES;
	if (DohPolicy::RejectUnroutedFakeIpDns(*lpPRCClient, pisetting)) return -WSAEHOSTUNREACH;

	if(!m_ProxyTaskMgr.OnNewTask(lpPRCClient, &pisetting))
	{
		const int errorCode = WSAGetLastError();
		if (errorCode != WSAEOPNOTSUPP && errorCode != WSAEHOSTUNREACH)
			PrintText(_T("Failed to add UDP proxy task (error: %d).\r\n"),
				errorCode);
		return -(errorCode ? errorCode : WSAEFAULT);
	}

	LogNewProxyTask(lpPRCClient);
	return TRUE;
}


INT CPRCUdpServer::OnUnregister(LPPRCClient lpPRCClient)
{
	return SendMessage(m_hWnd, WM_PRC_UNREG_CLIENT, 0, (LPARAM)lpPRCClient);
}


BOOL CPRCUdpServer::OnLocalThreadUnregister(LPPRCClient lpPRCClient)
{
	return m_ProxyTaskMgr.KillTasks(lpPRCClient);
}

IProxyTaskMgr *CPRCUdpServer::GetPTMInstance()
{
	return &m_ProxyTaskMgr;
}

BOOL CPRCUdpServer::GetUDPPortState(UDPLocalProxyAddrInfo *pLPAI)
{
	return m_ProxyTaskMgr.GetUDPPortState(pLPAI);
}
