#pragma once

#include "ProxyModule.h"
#include "PRCPipeServer.h"
#include "PRCTcpServer.h"
#include "PRCUdpServer.h"
#include "TimerQueue.h"
#include "TrafficStatistics.h"
#include <map>

class CGlobalProxy;
class CProxyDataHandle;

class CProxyReceptionCentre
	: public IProxyReceptionCentre
	, public CWndTimer
{
public:
	CProxyReceptionCentre(CGlobalProxy *pGlobalProxy);
	~CProxyReceptionCentre(void);

	//重载
	BOOL GetPRCPipeName(LPSTR lpBuf, int bufsize);
	BOOL AuthorizeProcessPipeAccess(HANDLE targetProcess);
	IProxyTaskMgr* GetPTMInstance(int type);
	IProxyDataHandle* GetPDHInstance();
	void GetTrafficTotals(ULONGLONG& upload, ULONGLONG& download)
	{
		m_traffic.GetTotals(upload, download);
	}
	void RecordTraffic(bool download, int bytes)
	{
		// Count all successfully forwarded traffic, including direct routes.
		m_traffic.RecordTransfer(download, bytes);
	}
	//
	BOOL CreatePRC();
	BOOL DestroyPRC();
	CString GetLastErrorText() const { return m_szLastError; }


	VOID OnTimer(UINT_PTR nIDEvent);

	BOOL GetStartupInfo(LPPRCINFO lpStartupInfo);

	BOOL IsFiltered(LPPRCClient lpClient);
	BOOL IsFiltered(LPPRCClientInfo lpClientInfo);

	BOOL RegisterClient(LPPRCClient lpClientInfo);
	BOOL UpdateUdpPeer(LPPRCClient client);
	BOOL RegisterTCPClient(LPPRCClient lpClientInfo);
	BOOL RegisterUDPClient(LPPRCClient lpClientInfo);
	BOOL GetUDPClientPortState(UDPLocalProxyAddrInfo *pLPAI);
	BOOL UnregisterClient(LPPRCClient lpClientInfo);
	BOOL GetProxySettingsInfo(LPProxySettingsInfo lpPSI);
	BOOL GetProxyInfo(LPPRCClient lpClientInfo, LPProxyInfo lpPI);
	BOOL GetProxyChain(LPPRCClient lpClientInfo, ProxyChain& chain);
	BOOL IsLateAttachedProcess(DWORD processId, ULONGLONG processCreateTime = 0);

	BOOL GetClientInfo(SOCKET accepted, LPPRCClient lpClientInfo, BOOL bpop=FALSE);
	BOOL RegisterProcessIdentity(LPHookProcessIdentityInfo identity);
	BOOL UpdateProcessHookResult(LPHookWSockResult result);
	BOOL RegisterReleasedChild(LPHookNewProcessInfo child);
	void MarkParentManagedChild(DWORD processId, ULONGLONG processCreateTime);
	BOOL GetProcessIdentity(DWORD processId, LPWSTR appPath, DWORD appPathCount, ULONGLONG processCreateTime = 0);
	BOOL GetProcessHookState(
		DWORD processId,
		ULONGLONG processCreateTime,
		DWORD *hookState,
		DWORD *hookError);


protected:

	typedef enum
	{
		threadstatus_inactive,
		threadstatus_error,
		threadstatus_running,
		threadstatus_end,
	}threadstatus;

	threadstatus m_ThreadStatus;

	HANDLE m_hTestEvent;
	HWND m_PRCWnd;
	void SetThreadStatus(threadstatus status);

	static LRESULT CALLBACK PRCWndProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
	//BOOL InitPRCWnd();
	//BOOL ClosePRCWnd();

	static DWORD WINAPI _PRCThreadProc(LPVOID lParam);
	DWORD WINAPI InternalPRCThreadProc();

	BOOL StartupPRCServer();
	BOOL ShutdownPRCServer();

private:
	CTrafficStatistics m_traffic;
	struct SuspendedChildObservation
	{
		ULONGLONG processCreateTime;
		ULONGLONG cpuTime;
		DWORD consecutiveChecks;
	};
	void CheckSuspendedChildren();
	CString m_szLastError;

	HANDLE m_hPRCThread;
	DWORD m_dwPRCThreadId;
	CPRCTcpServer *m_pTcpServer;
	CPRCTcpServer *m_pTcpServer6;
	CPRCUdpServer *m_pUdpServer;
	CPRCPipeServer *m_pPipeServer;
	CProxyDataHandle *m_pProxyDataHandle;

	CTSList<PRCClient> m_RegisteredClient;
	IProxyProcessRegistry* m_processRegistry; // Borrowed for the GUI/module lifetime.
	std::map<DWORD, ULONGLONG> m_ReleasedChildren;
	std::map<DWORD, SuspendedChildObservation> m_SuspendedChildObservations;
	std::map<DWORD, ULONGLONG> m_ProcessedSuspendedChildren;
	CRITICAL_SECTION m_ReleasedChildrenLock;

public:

	CGlobalProxy *m_pGlobalProxy;

};
