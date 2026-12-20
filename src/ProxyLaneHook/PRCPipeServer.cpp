/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/

#include "stdafx.h"
#include "PRCPipeServer.h"
#include "BrowserQuicPolicy.h"
#include "ProcessCreationRecording.h"
#include "GlobalProxy.h"
#include "ProxyReceptionCentre.h"
#include "token.h"

#include <new>

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

//CString g_szPRCPipeServerName;
GUID g_GuidPipeName;

static BOOL AuthorizeAppContainerChild(CGlobalProxy *proxy,
	const HookNewProcessInfo& child, DWORD pipeClientPid)
{
	// A PID received from a client must not authorize an unrelated package.
	// Bind a package grant to the actual parent's PID and child's creation time.
	HANDLE process = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */,
		FALSE, child.dwProcessId);
	if (!process) process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, child.dwProcessId);
	if (!process)
	{
		// An alternate-user/elevated parent may hold an injection handle that
		// this PRC cannot obtain. Keep that existing path; do not grant any SID
		// when the target identity cannot be inspected.
		return GetLastError() == ERROR_ACCESS_DENIED;
	}
	std::vector<BYTE> sid;
	BOOL success = QueryProcessAppContainerSid(process, sid);
	DWORD error = success ? ERROR_SUCCESS : GetLastError();
	if (!success && error == ERROR_ACCESS_DENIED)
	{
		CloseHandle(process);
		return TRUE; // Same compatibility case as above; no authorization added.
	}
	if (success && !sid.empty())
	{
		struct ProcessBasicInfo
		{
			LONG exitStatus;
			PVOID peb;
			ULONG_PTR affinityMask;
			LONG basePriority;
			ULONG_PTR processId;
			ULONG_PTR parentProcessId;
		} info = { 0 };
		typedef LONG (WINAPI *QueryProcessInfo)(HANDLE, ULONG, PVOID, ULONG, PULONG);
		QueryProcessInfo query = reinterpret_cast<QueryProcessInfo>(GetProcAddress(
			GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
		FILETIME created, exited, kernel, user;
		ULARGE_INTEGER creation = { 0 };
		if (GetProcessTimes(process, &created, &exited, &kernel, &user))
		{
			creation.LowPart = created.dwLowDateTime;
			creation.HighPart = created.dwHighDateTime;
		}
		if (!pipeClientPid || !child.processCreateTime ||
			creation.QuadPart != child.processCreateTime || !query ||
			query(process, 0, &info, sizeof(info), NULL) < 0 ||
			info.processId != child.dwProcessId || info.parentProcessId != pipeClientPid)
		{
			success = FALSE;
			error = ERROR_ACCESS_DENIED;
		}
		else
		{
			success = proxy->GetPipeAccess().AuthorizePackageSid(&sid[0]);
			error = success ? ERROR_SUCCESS : GetLastError();
		}
	}
	CloseHandle(process);
	SetLastError(error);
	return success;
}

CPRCPipeServer::CPRCPipeServer(CProxyReceptionCentre *pPRC)
	: CPRCXServer(pPRC)
{
	m_hTestEvent = NULL;
	m_hPipeServer = NULL;
	m_hMainThread = NULL;
	m_dwThreadCount = 0;
	m_hNoThreadEvent = NULL;
	InitializeCriticalSection(&m_launchExecutionLock);
}

CPRCPipeServer::~CPRCPipeServer(void)
{
	ShutdownServer();
    BrowserQuicPolicy::Forget(m_pPRC);
    DeleteCriticalSection(&m_launchExecutionLock);
}


BOOL CPRCPipeServer::StartupServer()
{
	CString strGuid;
	GUID guid;
	CONST INT nGUIDLen = 16;
	UCHAR szGUID[nGUIDLen+1] = {0};

	memset(&guid, 0, sizeof(GUID));

	//每次进程第一次 启动 的时候 才创建一个 guid
	if(memcmp(&g_GuidPipeName, &guid, sizeof(GUID)) == 0)
	{
		if(CoCreateGuid(&g_GuidPipeName) != S_OK)
			return FALSE;
	}

	memcpy(&guid, &g_GuidPipeName, sizeof(GUID));
	memcpy(szGUID, &guid, nGUIDLen);

	strGuid.Format(_T("{%.2X%.2X%.2X%.2X-%.2X%.2X-%.2X%.2X-%.2X%.2X-%.2X%.2X%.2X%.2X%.2X%.2X}"),
		szGUID[0],szGUID[1],szGUID[2],szGUID[3],szGUID[4],szGUID[5],szGUID[6],szGUID[7],
		szGUID[8],szGUID[9],szGUID[10],szGUID[11],szGUID[12],szGUID[13],szGUID[14],szGUID[15]);

	m_szPipeName.Format(_T("\\\\.\\pipe\\PRCPipeName%s"), strGuid);

	//m_szPipeName.Format(_T("\\\\.\\pipe\\%s"), PRC_PIPESERVER_NAME);

	ATLTRACE(_T("PRCPipeName: %s\r\n"), m_szPipeName);

	m_hTestEvent = CreateEvent(0, 0, 0, 0);
	m_hNoThreadEvent = CreateEvent(0, 0, 1, 0);//初始化信号， 表示一开始没client pipe的线程
	if(m_hTestEvent == NULL || m_hNoThreadEvent == NULL)
	{
		if (m_hTestEvent)
			CloseHandle(m_hTestEvent);
		if (m_hNoThreadEvent)
			CloseHandle(m_hNoThreadEvent);
		m_hTestEvent = NULL;
		m_hNoThreadEvent = NULL;
		return FALSE;
	}

	m_bExitThread = FALSE;
	m_threadstatus = threadstatus_ok;
	m_hMainThread = CreateThread(0, 0, mainThread, this, 0, NULL);
	if(m_hMainThread == NULL)
	{
		CloseHandle(m_hTestEvent);
		CloseHandle(m_hNoThreadEvent);
		m_hTestEvent = NULL;
		m_hNoThreadEvent = NULL;
		return FALSE;
	}

	WaitForSingleObject(m_hTestEvent, INFINITE);
	if(m_threadstatus != threadstatus_ready)
	{
		WaitForSingleObject(m_hMainThread, INFINITE);
		CloseHandle(m_hMainThread);
		m_hMainThread = NULL;
		CloseHandle(m_hTestEvent);
		m_hTestEvent = NULL;
		CloseHandle(m_hNoThreadEvent);
		m_hNoThreadEvent = NULL;
		return FALSE;
	}

	return TRUE;
}


BOOL CPRCPipeServer::ShutdownServer()
{
	if(m_hMainThread)
	{
		m_bExitThread = TRUE;
		HANDLE hPipe = CreateFile( 
			m_szPipeName,   // pipe name 
			GENERIC_READ |  // read and write access 
			GENERIC_WRITE, 
			0,              // no sharing 
			NULL,           // no security attributes
			OPEN_EXISTING,  // opens existing pipe 
			0,              // default attributes 
			NULL);          // no template file

		if(hPipe != INVALID_HANDLE_VALUE)
			CloseHandle(hPipe);

		WaitForSingleObject(m_hMainThread, INFINITE);
		CloseHandle(m_hMainThread);
		m_hMainThread = NULL;

		if (m_hNoThreadEvent)
			WaitForSingleObject(m_hNoThreadEvent, INFINITE);

		ATLASSERT(m_dwThreadCount == 0);
		ATLASSERT(m_ChildThreadList.size() == 0);

	}
	if(m_hNoThreadEvent)
	{
		CloseHandle(m_hNoThreadEvent);
		m_hNoThreadEvent = NULL;
	}

	if(m_hTestEvent)
	{
		CloseHandle(m_hTestEvent);
		m_hTestEvent = NULL;
	}
	return TRUE;
}

CString CPRCPipeServer::GetPipeName()
{
	return m_szPipeName;
}

void CPRCPipeServer::SetThreadStatus(int status)
{
	m_threadstatus = status;
	SetEvent(m_hTestEvent); 
}

DWORD WINAPI CPRCPipeServer::mainThread(LPVOID lParam)
{
	return ((CPRCPipeServer*)lParam)->_mainThread();
}

DWORD WINAPI CPRCPipeServer::_mainThread()
{
	BOOL bInit = FALSE;

	CSecurityAttributes sa;

	if (!sa.CreatePipeSD())
	{
		SetThreadStatus(threadstatus_error);
		return 0;
	}

	for(;;)
	{
		m_hPipeServer = m_pPRC->m_pGlobalProxy->GetPipeAccess().CreateServerPipe(
			m_szPipeName,             // pipe name 
			PIPE_ACCESS_DUPLEX,       // read/write access 
			PIPE_TYPE_MESSAGE |       // message type pipe 
			PIPE_READMODE_MESSAGE |   // message-read mode 
			PIPE_WAIT | (IsVistaOrLater() ? PIPE_REJECT_REMOTE_CLIENTS : 0),
			PIPE_UNLIMITED_INSTANCES, // max. instances  
			MAXBUFSIZE,                  // output buffer size 
			MAXBUFSIZE,                  // input buffer size 
			INFINITE,                   // client time-out 
			sa);                    // baseline plus authorized AppContainer SIDs

		if (m_hPipeServer == INVALID_HANDLE_VALUE) 
		{
			ATLTRACE("CreatePipe failed: %d\r\n", GetLastError());
			SetThreadStatus(threadstatus_error);
			return 0;
		}

		if(!bInit)
		{
			SetThreadStatus(threadstatus_ready);
			bInit = TRUE;
		}

		BOOL fConnected = ConnectNamedPipe(m_hPipeServer, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED); 

		if(m_bExitThread)
		{
			if (fConnected)
				DisconnectNamedPipe(m_hPipeServer);
			m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(m_hPipeServer);
			m_hPipeServer = NULL;
			SetThreadStatus(threadstatus_abort);
			break;
		}

		if(fConnected)
		{
			DWORD_PTR *pParam = new (std::nothrow) DWORD_PTR[3];
			if (!pParam)
			{
				DisconnectNamedPipe(m_hPipeServer);
				m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(m_hPipeServer);
				m_hPipeServer = NULL;
				continue;
			}
			pParam[0] = (DWORD_PTR)this;
			pParam[1] = (DWORD_PTR)m_hPipeServer;
			pParam[2] = 0;
			HANDLE hThread = CreateThread(0, 0, InstanceThread, pParam, CREATE_SUSPENDED, NULL);
			if (!hThread)
			{
				delete[] pParam;
				DisconnectNamedPipe(m_hPipeServer);
				m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(m_hPipeServer);
				m_hPipeServer = NULL;
				continue;
			}
			pParam[2] = (DWORD_PTR)hThread;

			//清除信号
			InterlockedIncrement(&m_dwThreadCount);
			ResetEvent(m_hNoThreadEvent);
			{
				CTSList<HANDLE>::critical lc = m_ChildThreadList;
				m_ChildThreadList.push_back(hThread);
			}
			if (ResumeThread(hThread) == (DWORD)-1)
			{
				{
					CTSList<HANDLE>::critical lc = m_ChildThreadList;
					m_ChildThreadList.remove(hThread);
				}
				if (TerminateThread(hThread, 0))
					WaitForSingleObject(hThread, INFINITE);
				CloseHandle(hThread);
				delete[] pParam;
				DisconnectNamedPipe(m_hPipeServer);
				m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(m_hPipeServer);
				m_hPipeServer = NULL;
				if (InterlockedDecrement(&m_dwThreadCount) == 0)
					SetEvent(m_hNoThreadEvent);
				continue;
			}

			// 管道和线程句柄的所有权已交给 InstanceThread。
			m_hPipeServer = NULL;

		}
		else
		{
			m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(m_hPipeServer);
			m_hPipeServer = NULL;
		}
	}

	return 0;
}

DWORD WINAPI CPRCPipeServer::InstanceThread(LPVOID lParam) 
{
	DWORD_PTR *pParam = (DWORD_PTR*)lParam;
	CPRCPipeServer *_this = (CPRCPipeServer*)pParam[0];
	HANDLE hPipe = (HANDLE)pParam[1];
	HANDLE hThread = (HANDLE)pParam[2];
	delete[] pParam;
	return _this->_InstanceThread(hPipe, hThread);
}

DWORD WINAPI CPRCPipeServer::_InstanceThread(HANDLE hPipe, HANDLE hThread)
{
	BOOL bRet;
	PRCPipeDataHead hdr;
	ULONG pipeClientPid = 0;
	typedef BOOL (WINAPI *PFN_GET_NAMED_PIPE_CLIENT_PROCESS_ID)(HANDLE, PULONG);
	HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
	PFN_GET_NAMED_PIPE_CLIENT_PROCESS_ID getClientProcessId = kernel32
		? (PFN_GET_NAMED_PIPE_CLIENT_PROCESS_ID)GetProcAddress(kernel32,
			"GetNamedPipeClientProcessId") : NULL;
	if (getClientProcessId && !getClientProcessId(hPipe, &pipeClientPid))
		goto SEC_ERROR;
	
	for(; !m_bExitThread ;)
	{

		DWORD TotalBytesAvail = 0;

		if (!PeekNamedPipe(
			hPipe,
			NULL,
			NULL,
			NULL,
			&TotalBytesAvail,
			NULL)
			)
			break;

		if (!TotalBytesAvail)
		{
			Sleep(10);
			continue;
		}

		bRet = ReadPipe(hPipe, &hdr, sizeof(hdr));
		if(! bRet)
			break;

		switch(hdr.action)
		{
        case PRCPD_QUIC_STATUS:
        {
            BrowserQuicPolicy::Report r={};
            if(!pipeClientPid||hdr.flag!=1||hdr.dataSize!=sizeof(r)||!ReadPipe(hPipe,&r,sizeof(r)))goto SEC_ERROR;
            BrowserQuicPolicy::Observe(m_pPRC,pipeClientPid,r);
            hdr.action=PRCPD_REPLY;hdr.flag=1;hdr.dataSize=0;
            if(!WritePipe(hPipe,&hdr,sizeof(hdr)))goto SEC_ERROR;
            break;
        }
		case PRCPD_GETSTARTUPINFO:
			{
				const bool shellExtended=hdr.flag==4;
				const bool launcherExtended=hdr.flag==3 || shellExtended;
				const bool extended=hdr.flag==2 || launcherExtended;
				AppLauncherHostInfo launcher = {};
				if(launcherExtended) m_pPRC->m_pGlobalProxy->GetLogInstance()->GetAppLauncherHostInfo(&launcher);
				const DWORD launcherSize = shellExtended ? sizeof(launcher) : AppLauncherHostInfoV1Size;
				if(!shellExtended && launcher.version==2) launcher.version=1;
				PRCINFO info;
				if (!m_pPRC->GetStartupInfo(&info))
					goto SEC_ERROR;

				//先写协议头
				hdr.action = PRCPD_REPLY;
				hdr.flag = 1;// means true
				hdr.dataSize = sizeof(info)+(extended?sizeof(DWORD):0)+(launcherExtended?launcherSize:0);
				if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;
				//写数据
				if (! WritePipe(hPipe, &info, sizeof(info)))
					goto SEC_ERROR;
                if(extended) {
                    ProxySettingsInfo settings={};m_pPRC->GetProxySettingsInfo(&settings);
                    DWORD policy=BrowserQuicPolicy::Preference()&&settings.bHookUDP&&!settings.bBlockUDP?1:0;
                    if(!WritePipe(hPipe,&policy,sizeof(policy)))goto SEC_ERROR;
                }
                if(launcherExtended && !WritePipe(hPipe,&launcher,launcherSize))goto SEC_ERROR;

			}
			break;

		case PRCPD_REGISTERCLIENT:
			{
				//接收登记信息
				PRCClient client;
				//判断数据长度是否符合
				if (hdr.dataSize != sizeof(client))
					goto SEC_ERROR;

				if (! ReadPipe(hPipe, &client, hdr.dataSize))
					goto SEC_ERROR;
				if (pipeClientPid && client.dwPid != pipeClientPid)
					goto SEC_ERROR;

				client.routingFlags &= ~PRC_CLIENT_FLAG_UDP_STATE_SUPPORTED;
				if (client.sType == SOCK_DGRAM && pipeClientPid)
					client.routingFlags |= PRC_CLIENT_FLAG_UDP_STATE_SUPPORTED;
				else
					client.routingFlags &= ~(PRC_CLIENT_FLAG_UDP_UNCONNECTED | PRC_CLIENT_FLAG_UDP_CONNECTED);
				if(client.sType==SOCK_DGRAM && pipeClientPid) {
                    BrowserQuicPolicy::Report r={client.processCreateTime,client.reserved,0};
                    BrowserQuicPolicy::Observe(m_pPRC,pipeClientPid,r);
                }
                //将数据注册到PRC
				if (! m_pPRC->RegisterClient(&client))
				{
					DWORD registrationError = WSAGetLastError();
					if (!registrationError)
						registrationError = WSAEFAULT;
					hdr.action = PRCPD_REPLY;
					hdr.flag = 0;
					hdr.dataSize = sizeof(registrationError);
					if (!WritePipe(hPipe, &hdr, sizeof(hdr)) ||
						!WritePipe(hPipe, &registrationError,
							sizeof(registrationError)))
						goto SEC_ERROR;
					break;
				}

				//回复成功消息
				hdr.action = PRCPD_REPLY;
				hdr.flag = 1;

				//如果是登记 UDP的则 RegisterClient 会返回新的数据到client， 回复之
				if (client.sType == SOCK_DGRAM)
				{
					hdr.dataSize = sizeof(client);
					if(! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;

					if (! WritePipe(hPipe, &client, sizeof(client)))
						goto SEC_ERROR;
				}else
				{
					hdr.dataSize = 0;
					if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;
				}

			}
			break;
		
		case PRCPD_UDP_PEER_CHANGED:
		case PRCPD_UNREGISTER_CLIENT:
			{
				PRCClient client;
				//判断数据长度是否符合
				if(hdr.dataSize != sizeof(client))
					goto SEC_ERROR;

				if (! ReadPipe(hPipe, &client, hdr.dataSize))
					goto SEC_ERROR;
				if (pipeClientPid && client.dwPid != pipeClientPid)
					goto SEC_ERROR;

				if (hdr.action == PRCPD_UDP_PEER_CHANGED)
				{
					if (!pipeClientPid || client.sType != SOCK_DGRAM || !m_pPRC->UpdateUdpPeer(&client))
						goto SEC_ERROR;
				}
				else if (!m_pPRC->UnregisterClient(&client))
					goto SEC_ERROR;

				//回复成功消息
				hdr.action = PRCPD_REPLY;
				hdr.flag = 1;

				hdr.dataSize = 0;
				if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;

			}
			break;

		case PRCPD_CANPROXYME:
			{
				PRCClientInfo clientinfo;
				//判断数据长度是否符合
				if (hdr.dataSize != sizeof(clientinfo))
					goto SEC_ERROR;

				if(! ReadPipe(hPipe, &clientinfo, hdr.dataSize))
					goto SEC_ERROR;
				if (pipeClientPid && clientinfo.dwPid != pipeClientPid)
					goto SEC_ERROR;

				//查询PRC
				BOOL bFiltered = m_pPRC->IsFiltered(&clientinfo);

				//回复消息
				hdr.action = PRCPD_REPLY;
				//如果给过滤了则flag为 false, means can not
				hdr.flag = (BYTE)!bFiltered;
				hdr.dataSize = 0;
				if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;
			}
			break;

		case PRCPD_GET_SETTINGS_INFO:
			{
				ProxySettingsInfo psi = {};
				const DWORD requestedSize = hdr.dataSize;

				bRet = m_pPRC->GetProxySettingsInfo(&psi);

				//先写协议头
				hdr.action = PRCPD_REPLY;
				hdr.flag = bRet ? true : false;

				if(bRet)
				{
					hdr.dataSize = requestedSize == PROXY_SETTINGS_LEGACY_SIZE ||
						requestedSize == PROXY_SETTINGS_PRESET_SIZE ? requestedSize : sizeof(psi);
					if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;
					//写数据
					if (! WritePipe(hPipe, &psi, hdr.dataSize))
						goto SEC_ERROR;
				}else
				{
					hdr.dataSize = 0;
					if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;
				}

			}
			break;

		case PRCPD_LAUNCH_PACKAGED_APP:
            {
                AppLauncherRequest request = {};
                if(hdr.dataSize!=sizeof(request) || !ReadPipe(hPipe,&request,sizeof(request)))goto SEC_ERROR;
                AppLauncherResult result = HandleAppLaunch(request,pipeClientPid);
                hdr.action=PRCPD_REPLY; hdr.flag=1; hdr.dataSize=sizeof(result);
                if(!WritePipe(hPipe,&hdr,sizeof(hdr)) || !WritePipe(hPipe,&result,sizeof(result)))goto SEC_ERROR;
            }
            break;
		case PRCPD_RESOLVE_SHELL_LAUNCH:
			{
				if (hdr.dataSize != sizeof(ShellLaunchQueryRequest))
					goto SEC_ERROR;
				std::unique_ptr<ShellLaunchQueryRequest> request(new (std::nothrow) ShellLaunchQueryRequest());
				if (!request)
					goto SEC_ERROR;
				if (!ReadPipe(hPipe, request.get(), sizeof(*request)))
					goto SEC_ERROR;
				request->file[_countof(request->file) - 1] = L'\0';
				request->parameters[_countof(request->parameters) - 1] = L'\0';
				request->directory[_countof(request->directory) - 1] = L'\0';
				request->verb[_countof(request->verb) - 1] = L'\0';
				if (pipeClientPid) request->callerPid = pipeClientPid;

				ShellLaunchQueryResponse response = {};
				const BOOL handled = !m_bExitThread &&
					m_pPRC->m_pGlobalProxy->GetLogInstance()->ResolveShellLaunchDecision(*request, response);
				hdr.action = PRCPD_REPLY;
				hdr.flag = handled ? 1 : 0;
				hdr.dataSize = handled ? sizeof(response) : 0;
				if (!WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;
				if (handled && !WritePipe(hPipe, &response, sizeof(response)))
					goto SEC_ERROR;
			}
			break;
		case PRCPD_SHOULD_INJECT_NEW_PROCESS:
			{
				HookProcessCreationNotice notice;

				if (hdr.dataSize != sizeof(notice))
					goto SEC_ERROR;

				if(! ReadPipe(hPipe, &notice, hdr.dataSize))
					goto SEC_ERROR;

                const bool recordOnly = hdr.flag == 1;
                const bool queryOnly = hdr.flag == 2;
                HookNewProcessInfo& hnpi = notice.child;
                if (!queryOnly && hnpi.dwProcessId && hnpi.processCreateTime)
                    m_pPRC->MarkParentManagedChild(hnpi.dwProcessId, hnpi.processCreateTime);
                hnpi.szAppPath[_countof(hnpi.szAppPath)-1] = L'\0';
                hnpi.szCommandLine[_countof(hnpi.szCommandLine)-1] = L'\0';
                notice.parent.szAppPath[_countof(notice.parent.szAppPath)-1] = L'\0';
                // Record successful creation before injection/filter decisions.
                if (!queryOnly) RecordProcessCreation(m_pPRC->m_pGlobalProxy->GetTlsControl(),
                    notice, recordOnly ? "launcher" : "hook");
				//先写协议头
				hdr.action = PRCPD_REPLY;
				hdr.flag = false;
				hdr.dataSize = 0;

				hdr.flag = recordOnly || (BYTE)m_pPRC->m_pGlobalProxy->GetLogInstance()->ShouldInjectNewProcess(&hnpi);
				if (!recordOnly && !queryOnly && hdr.flag && !AuthorizeAppContainerChild(
					m_pPRC->m_pGlobalProxy, hnpi, pipeClientPid))
				{
					const DWORD error = GetLastError();
					CString text;
					text.Format(_T("Failed to authorize child PRC pipe access: PID %lu, error %lu.\r\n"),
						hnpi.dwProcessId, error);
					m_pPRC->m_pGlobalProxy->GetLogInstance()->LogText(text);
					hdr.flag = false;
				}

				if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;


			}
			break;

		case PRCPD_CHILD_INJECTION_RESULT:
			{
				HookNewProcessInfo hnpi;

				if (hdr.dataSize != sizeof(hnpi))
					goto SEC_ERROR;

				if(! ReadPipe(hPipe, &hnpi, hdr.dataSize))
					goto SEC_ERROR;

				if (hnpi.dwProcessId && hnpi.processCreateTime)
					m_pPRC->MarkParentManagedChild(hnpi.dwProcessId, hnpi.processCreateTime);
				m_pPRC->m_pGlobalProxy->GetLogInstance()->OnChildInjectionResult(
					&hnpi,
					hdr.flag != 0);
				if (hdr.flag == 2) {
					hnpi.szAppPath[_countof(hnpi.szAppPath)-1] = L'\0';
					m_pPRC->m_pGlobalProxy->GetLogInstance()->OnShellHelperChild(hnpi);
				}
			}
			break;

		case PRCPD_REGISTER_PROCESS_IDENTITY:
			{
				HookProcessIdentityInfo identity;
				if (hdr.dataSize != sizeof(identity))
					goto SEC_ERROR;

				if (!ReadPipe(hPipe, &identity, hdr.dataSize))
					goto SEC_ERROR;
				if (pipeClientPid && identity.dwProcessId != pipeClientPid)
					goto SEC_ERROR;

				identity.szAppPath[_countof(identity.szAppPath) - 1] = L'\0';
				m_pPRC->RegisterProcessIdentity(&identity);
			}
			break;

		case PRCPD_CHILD_RELEASED:
			{
				HookNewProcessInfo child;
				if (hdr.dataSize != sizeof(child))
					goto SEC_ERROR;
				if (!ReadPipe(hPipe, &child, hdr.dataSize))
					goto SEC_ERROR;
				m_pPRC->RegisterReleasedChild(&child);
			}
			break;

		case PRCPD_GET_CLIENT_UDPPORT_STATE:
			{
				UDPLocalProxyAddrInfo udpai;

				if (hdr.dataSize != sizeof(udpai))
					goto SEC_ERROR;

				if(! ReadPipe(hPipe, &udpai, hdr.dataSize))
					goto SEC_ERROR;

				//先写协议头
				hdr.action = PRCPD_REPLY;
				hdr.flag = (BYTE)m_pPRC->GetUDPClientPortState(&udpai);
				hdr.dataSize = 0;

				if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
					goto SEC_ERROR;

			}
			break;

		case PRCPD_GET_PROXYINFO:
			{
				ProxyInfo pi;

				//接收PRCClient信息
				PRCClient client;
				//判断数据长度是否符合
				if (hdr.dataSize != sizeof(client))
					goto SEC_ERROR;

				if (! ReadPipe(hPipe, &client, hdr.dataSize))
					goto SEC_ERROR;
				if (pipeClientPid && client.dwPid != pipeClientPid)
					goto SEC_ERROR;

				bRet = m_pPRC->GetProxyInfo(&client, &pi);

				hdr.action = PRCPD_REPLY;
				hdr.flag = bRet ? true : false;

				if(bRet)
				{
					// Injected processes only need routing policy.  Keep the profile
					// PSK inside the PRC process even though it is stored in the INI.
					SecureZeroMemory(pi.strTransportPsk.szbuf,
						sizeof(pi.strTransportPsk.szbuf));
					if (pi.sshAuth) SecureZeroMemory(pi.strProxyPass.szbuf, sizeof(pi.strProxyPass.szbuf));
					hdr.dataSize = PROXYINFO_PIPE_SIZE;
					if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;
					if (! WritePipe(hPipe, &pi, PROXYINFO_PIPE_SIZE))
						goto SEC_ERROR;
				}else
				{
					hdr.dataSize = 0;
					if (! WritePipe(hPipe, &hdr, sizeof(hdr)))
						goto SEC_ERROR;
				}
			}
			break;

		case PRCPD_HOOKWSOCK_RESULT:
		{
					HookWSockResult res;

					if (hdr.dataSize != sizeof(res))
						goto SEC_ERROR;

					if (!ReadPipe(hPipe, &res, hdr.dataSize))
						goto SEC_ERROR;
					if (pipeClientPid && res.dwProcessId != pipeClientPid)
						goto SEC_ERROR;

					m_pPRC->UpdateProcessHookResult(&res);
					m_pPRC->m_pGlobalProxy->GetLogInstance()->OnHookWsock(&res);
		}
			break;

		case PRCPD_BLOCKED_IPV6:
		case PRCPD_BLOCKED_UDP:
		{
			HookBlockedIPv6Info info;
			if (hdr.dataSize != sizeof(info) ||
				!ReadPipeExactly(hPipe, &info, sizeof(info)))
				goto SEC_ERROR;
			if ((pipeClientPid && info.processId != pipeClientPid) ||
				(hdr.action == PRCPD_BLOCKED_IPV6 && !info.destination.IsIPv6()) ||
				(hdr.action == PRCPD_BLOCKED_UDP && (info.socketType != SOCK_DGRAM ||
					(!info.destination.IsIPv4() && !info.destination.IsIPv6() &&
						info.destination.sa_family != AF_UNSPEC))) ||
				!memchr(info.domain, 0, sizeof(info.domain)) ||
				!wmemchr(info.processName, 0, _countof(info.processName)))
				goto SEC_ERROR;

			PRCClient client;
			client.zero();
			client.dwPid = info.processId;
			client.sType = info.socketType;
			client.dstAddr = info.destination;
			strcpy_s(client.szDomainName, info.domain);
			m_pPRC->m_pGlobalProxy->GetLogInstance()->OnConnectionEvent(
				hdr.action == PRCPD_BLOCKED_UDP ? IProxyLog::UDP_BLOCKED : IProxyLog::IPV6_BLOCKED,
				&client, info.processName);
		}
		break;

		case PRCPD_Logtext:
		{
			const DWORD fixedSize = FIELD_OFFSET(HookLogtext, str);
			const DWORD maxLogBytes = 64 * 1024;
			if (hdr.dataSize < fixedSize || hdr.dataSize > maxLogBytes ||
				hdr.dataSize > MAXDWORD - sizeof(WCHAR))
				goto SEC_ERROR;

			HookLogtext *textinfo = (HookLogtext*)malloc(hdr.dataSize + sizeof(WCHAR));
			if (!textinfo)
				goto SEC_ERROR;
			if (!ReadPipeExactly(hPipe, textinfo, hdr.dataSize))
			{
				free(textinfo);
				goto SEC_ERROR;
			}
			if (pipeClientPid && textinfo->dwProcessId != pipeClientPid)
			{
				free(textinfo);
				goto SEC_ERROR;
			}

			const DWORD payloadBytes = hdr.dataSize - fixedSize;
			if (textinfo->len < 0 || (textinfo->len & 1) != 0 ||
				(DWORD)textinfo->len > payloadBytes)
			{
				free(textinfo);
				goto SEC_ERROR;
			}
			textinfo->str[textinfo->len / sizeof(WCHAR)] = L'\0';
			textinfo->len /= sizeof(WCHAR);

			m_pPRC->m_pGlobalProxy->GetLogInstance()->OnHookLogtext(textinfo);
			free(textinfo);
            // Optional acknowledgment for short-lived diagnostic clients.
            // Existing flag=0 clients keep the original one-way log protocol.
            if(hdr.flag==1) {
                hdr.action=PRCPD_REPLY;hdr.dataSize=0;
                if(!WritePipe(hPipe,&hdr,sizeof(hdr)))goto SEC_ERROR;
            }

		}
		break;


		default:
			goto SEC_ERROR;
		}
	}

SEC_ERROR:
	DisconnectNamedPipe(hPipe);
	m_pPRC->m_pGlobalProxy->GetPipeAccess().CloseServerPipe(hPipe);

	CTSList<HANDLE>::critical lc = m_ChildThreadList;
	m_ChildThreadList.remove(hThread);
	CloseHandle(hThread);

	//如果当前线程退出后没线程了， 设置信号
	if (InterlockedDecrement(&m_dwThreadCount) == 0)
	{
		SetEvent(m_hNoThreadEvent);
	}

	return 0;
}

BOOL CPRCPipeServer::WritePipe(HANDLE hPipe, LPVOID lpBuf, int size)
{
	DWORD nWritten = 0;

	if(!WriteFile(hPipe, lpBuf, size, &nWritten, NULL))
		return FALSE;

	return nWritten == (DWORD)size;
}

static bool SameLaunchUser(DWORD clientPid)
{
    DWORD clientSession=0, ownSession=0;
    if(!clientPid || !ProcessIdToSessionId(clientPid,&clientSession) ||
        !ProcessIdToSessionId(GetCurrentProcessId(),&ownSession) || clientSession!=ownSession) return false;
    HANDLE process=OpenProcess(0x1000,FALSE,clientPid);
    if(!process) process=OpenProcess(PROCESS_QUERY_INFORMATION,FALSE,clientPid);
    HANDLE client=NULL, own=NULL; bool same=false;
    if(process && OpenProcessToken(process,TOKEN_QUERY,&client) && OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&own)) {
        BYTE a[1024]={},b[1024]={}; DWORD needed=0;
        if(GetTokenInformation(client,TokenUser,a,sizeof(a),&needed) && GetTokenInformation(own,TokenUser,b,sizeof(b),&needed))
            same=EqualSid(((TOKEN_USER*)a)->User.Sid,((TOKEN_USER*)b)->User.Sid)!=FALSE;
    }
    if(client)CloseHandle(client); if(own)CloseHandle(own); if(process)CloseHandle(process);
    return same;
}

CPRCPipeServer::LaunchHistory& CPRCPipeServer::GetLaunchHistory()
{
    static LaunchHistory history;
    return history;
}

AppLauncherResult CPRCPipeServer::HandleAppLaunch(const AppLauncherRequest& request, DWORD clientPid)
{
    // PRC may restart with the same pipe name inside this PL process. Retain
    // completed IDs across that restart so an uncertain retry cannot activate twice.
    LaunchHistory& history=GetLaunchHistory();
    AppLauncherResult result = {ERROR_INVALID_PARAMETER,0,0};
    const ULONGLONG now=AppLauncherProtocol::Now();
    // Win8+ only: the actual pipe client PID is available on all supported activation hosts.
    if(!AppLauncherProtocol::ValidId(request.id) || !AppLauncherProtocol::ValidAumid(request.aumid) ||
        request.hostPid!=GetCurrentProcessId() || request.hostCreationTime!=AppLauncherProtocol::ProcessTime(GetCurrentProcess()) ||
        request.submittedTime>now || now-request.submittedTime>120ULL*10000000 || !SameLaunchUser(clientPid)) return result;
    EnterCriticalSection(&history.lock);
    for(auto it=history.requests.begin();it!=history.requests.end();) {
        if(it->second.result.error!=ERROR_IO_PENDING && now-it->second.request.submittedTime>300ULL*10000000)
            it=history.requests.erase(it); else ++it;
    }
    auto found=history.requests.find(request.id);
    if(found!=history.requests.end()) {
        if(memcmp(&found->second.request,&request,sizeof(request))==0) result=found->second.result;
        LeaveCriticalSection(&history.lock); return result;
    }
    if(history.requests.size()>=128) { LeaveCriticalSection(&history.lock); result.error=ERROR_BUSY; return result; }
    LaunchRecord record={}; record.request=request; record.result.error=ERROR_IO_PENDING;
    history.requests[request.id]=record;
    LeaveCriticalSection(&history.lock);
    // This pipe instance already runs on its own worker. Other pipe instances,
    // including Hook initialization reports and retry queries, remain responsive.
    EnterCriticalSection(&m_launchExecutionLock);
    result.error=ERROR_NOT_SUPPORTED;
    try {
        if(!m_bExitThread) m_pPRC->m_pGlobalProxy->GetLogInstance()->LaunchAppFromShell(request,result);
        else result.error=ERROR_OPERATION_ABORTED;
    } catch(...) { result.error=ERROR_UNHANDLED_EXCEPTION; }
    LeaveCriticalSection(&m_launchExecutionLock);
    EnterCriticalSection(&history.lock); history.requests[request.id].result=result; LeaveCriticalSection(&history.lock);
    return result;
}

BOOL CPRCPipeServer::ReadPipe(HANDLE hPipe, LPVOID lpBuf, int size)
{
	DWORD nRead = 0;
	if(!ReadFile(hPipe, lpBuf, size, &nRead, NULL))
		return FALSE;

	return nRead == (DWORD)size;
}


BOOL CPRCPipeServer::ReadPipeExactly(HANDLE hPipe, LPVOID lpBuf, int size)
{
	DWORD  dwTotal = 0;
	while (dwTotal < (DWORD)size)
	{
		DWORD nRead = 0;
		if (!ReadFile(hPipe, (char*)lpBuf+dwTotal, size-dwTotal, &nRead, NULL) || !nRead)
			return FALSE;

		dwTotal += nRead;
	}

	return dwTotal == (DWORD)size;
}
