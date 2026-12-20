/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/


#include "stdafx.h"
#include "ProcessArchitecture.h"
#include "ProxyModule.h"
#include "GlobalProxy.h"
#include "HookWinsock.h"
#include <shlobj.h>
#include "InjectDll.h"
#include "InjectDllArm64.h"
#include "DeferredMitigationPolicy.h"
#include "ElevatedLauncher.h"
#include "token.h"

CGlobalProxy *g_pPMGlobalProxy = NULL;
CHookWinsock *g_pPMHookWs = NULL;
HMODULE g_hDllModule = NULL;
static WCHAR g_ChildGuardName[64] = L"";
static ULONGLONG g_ChildGuardGenerationTime = 0;

static BOOL InitializeChildGuardInfo()
{
	if (g_ChildGuardName[0] && g_ChildGuardGenerationTime)
		return TRUE;

	GUID guid;
	if (CoCreateGuid(&guid) != S_OK)
		return FALSE;

	const BYTE *bytes = reinterpret_cast<const BYTE *>(&guid);
	WCHAR variableName[64] = L"PLCG";
	WCHAR *writeAt = variableName + 4;
	for (size_t i = 0; i < sizeof(guid); ++i)
	{
		// Letters only keep the name valid on every supported Windows version.
		*writeAt++ = static_cast<WCHAR>(L'A' + (bytes[i] >> 4));
		*writeAt++ = static_cast<WCHAR>(L'A' + (bytes[i] & 0x0f));
	}
	*writeAt = L'\0';

	FILETIME created, exited, kernel, user;
	if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
		return FALSE;

	wcsncpy(g_ChildGuardName, variableName,
		_countof(g_ChildGuardName) - 1);
	g_ChildGuardName[_countof(g_ChildGuardName) - 1] = L'\0';
	g_ChildGuardGenerationTime =
		(static_cast<ULONGLONG>(created.dwHighDateTime) << 32) |
		created.dwLowDateTime;
	return TRUE;
}

const DWORD ProxyModuleVersion = 20080129;
//////////////////////////////////////////////////////////////////////////

//#pragma comment(linker, "/EXPORT:DllRegisterServer=_DllRegisterServer@0,PRIVATE")
//#pragma comment(linker, "/EXPORT:DllUnregisterServer=_DllUnregisterServer@0,PRIVATE")



STDAPI DllRegisterServer(void)
{
	HRESULT hr = S_OK;


	return hr;
}


STDAPI DllUnregisterServer(void)
{
	HRESULT hr = S_OK;


	return hr;
}



//////////////////////////////////////////////////////////////////////////
//
BOOL APIENTRY DllMain( HANDLE hModule, 
					  DWORD  ul_reason_for_call, 
					  LPVOID lpReserved
					  )
{
	switch (ul_reason_for_call)
	{
	case DLL_PROCESS_ATTACH:
		{
			g_hDllModule = (HMODULE)hModule;
			//WSADATA wsaData;
			//if(WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
			//	return FALSE;
			//char buf[100];
			//sprintf(buf, "pid=%d", GetCurrentProcessId());
			//MessageBoxA(0, buf, "", 0);
		}


		break;

	case DLL_PROCESS_DETACH:
		{
			// Hook installation pins this DLL. Process teardown needs no detach transaction.
			//WSACleanup();
		}

		break;
	}

	return TRUE;
}

//

IGlobalProxy* WINAPI GetGlobalProxyInstance()
{
	// ProxyLaneHook.dll remains loaded for the GUI process lifetime, so this
	// marker survives CGlobalProxy stop/start and recreation cycles.
	if (!InitializeChildGuardInfo())
		OutputDebugString(_T("ProxyLane child guard initialization failed.\r\n"));

	if(!g_pPMGlobalProxy)
		g_pPMGlobalProxy = new CGlobalProxy;

	g_pPMGlobalProxy->AddRef();
	return g_pPMGlobalProxy;
}

BOOL WINAPI ReleaseGlobalProxyInstance()
{
	if(!g_pPMGlobalProxy)
		return FALSE;

	if(g_pPMGlobalProxy->Release() == 0)
	{
		g_pPMGlobalProxy = NULL;
	}
	return TRUE;
}

BOOL GetProxyLaneChildGuardInfo(
	LPWSTR variableName,
	DWORD variableNameCount,
	ULONGLONG *generationTime)
{
	if (!variableName || variableNameCount == 0 || !generationTime ||
		!g_ChildGuardName[0] || !g_ChildGuardGenerationTime)
	{
		return FALSE;
	}
	wcsncpy(variableName, g_ChildGuardName, variableNameCount - 1);
	variableName[variableNameCount - 1] = L'\0';
	*generationTime = g_ChildGuardGenerationTime;
	return TRUE;
}

////////////////////////////////////////



namespace
{
	struct HookLifecycleLock
	{
		CRITICAL_SECTION value;
		HookLifecycleLock() { InitializeCriticalSection(&value); }
		~HookLifecycleLock() { DeleteCriticalSection(&value); }
	} hookLifecycleLock;
	struct HookLifecycleScope
	{
		HookLifecycleScope() { EnterCriticalSection(&hookLifecycleLock.value); }
		~HookLifecycleScope() { LeaveCriticalSection(&hookLifecycleLock.value); }
	};
}

BOOL WINAPI gp_HookWinsock(LPCSTR lpszPRCPipeName)
{
	HookLifecycleScope lifecycle;
	if (!lpszPRCPipeName || !lpszPRCPipeName[0])
	{ SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
	if (g_pPMHookWs && g_pPMHookWs->IsHookEnabled())
		return g_pPMHookWs->RebindPRC(lpszPRCPipeName);

	// Cached extension callbacks remain callable even after explicit hook removal.
	HMODULE pinned = NULL;
	if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN |
		GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
		reinterpret_cast<LPCWSTR>(&gp_HookWinsock), &pinned))
	{
		const DWORD error = GetLastError();
		HookFailureDiagnostics failure;
		failure.Set(error, "pin-hook-module", "kernel32.dll", "GetModuleHandleExW");
		WCHAR path[MAX_PATH] = {}, message[1536] = {};
		GetModuleFileNameW(NULL, path, _countof(path));
		path[_countof(path) - 1] = L'\0';
		failure.Format(message, _countof(message), path, GetCurrentProcessId());
		OutputDebugStringW(message);
		CPRCPipeClient client;
		if (client.Connect(CString(lpszPRCPipeName)))
		{
			client.PRCLogtext(message);
			FILETIME created, exited, kernel, user;
			ULONGLONG createdAt = 0;
			if (GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user))
				createdAt = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
			client.PRCNotifyHookWSockResult(error ? error : ERROR_GEN_FAILURE, createdAt);
		}
		client.Disconnect();
		SetLastError(error);
		return FALSE;
	}
	g_pPMHookWs = new CHookWinsock;
	g_pPMHookWs->SetPRCPipeName(lpszPRCPipeName);
	const BOOL result = g_pPMHookWs->EnableHook();
	const DWORD hookError = GetLastError();
	// Only failed installation may destroy this object; installed callbacks keep using it.
	if (!result && !g_pPMHookWs->IsHookEnabled())
	{
		delete g_pPMHookWs;
		g_pPMHookWs = NULL;
	}
	DeferredMitigationPolicy::RestoreCigPolicy();
	if (!result) SetLastError(hookError);
	return result;
}

BOOL WINAPI gp_UnhookWinsock()
{
	// Serializes lifecycle requests only. The caller must quiesce all affected
	// calls (including Bypass_* and cached extensions) before entering here.
	HookLifecycleScope lifecycle;
	if (!g_pPMHookWs)
	{ SetLastError(ERROR_NOT_FOUND); return FALSE; }
	if (!g_pPMHookWs->DisableHook())
		return FALSE;
	delete g_pPMHookWs;
	g_pPMHookWs = NULL;
	return TRUE;
}

static UINT get_arg(LPSTR lpszIn, LPCSTR lpszOpt, LPSTR lpszBuf, int size)
{
	LPSTR pOpt = strstr(lpszIn, lpszOpt);
	if (!pOpt)
		return 0;

	pOpt += strlen(lpszOpt);

	LPSTR pW = lpszBuf;

	while ( size > 0 )
	{
		if (*pOpt == '\0' || *pOpt == ' ')
		{
			*pW = 0;
			break;
		}

		*pW = *pOpt;
		pW++;
		pOpt++;
		size--;
	}

	return (UINT)(pW - lpszBuf);
}

BOOL WINAPI gp_InjectAndResumeShellChild(const PROCESS_INFORMATION* process,
	LPCWSTR application, LPCWSTR command, LPCSTR pipeName)
{
	// No gp_HookWinsock: this helper needs injection and PRC, not its own proxy.
	const DWORD error = [&]() -> DWORD {
		if (!process || !process->hProcess || !process->hThread || !application || !pipeName || !*pipeName)
			return ERROR_INVALID_PARAMETER;
		HookNewProcessInfo child = {};
		child.dwProcessId = process->dwProcessId;
		child.dwThreadId = process->dwThreadId;
		FILETIME created, exited, kernel, user;
		if (!GetProcessTimes(process->hProcess, &created, &exited, &kernel, &user)) return GetLastError();
		child.processCreateTime = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
		wcsncpy_s(child.szAppPath, application, _TRUNCATE);
		wcsncpy_s(child.szCommandLine, command ? command : L"", _TRUNCATE);
		CPRCPipeClient pipe;
		if (!pipe.Connect(CString(pipeName))) return pipe.GetLastError() ? pipe.GetLastError() : ERROR_PIPE_NOT_CONNECTED;
		bool replied = false;
		if (!pipe.PRCShouldInjectNewProcess(&child, false, false, &replied))
			return replied ? ERROR_ACCESS_DISABLED_BY_POLICY : ERROR_BROKEN_PIPE;
		SetLastError(ERROR_SUCCESS);
		const BOOL injected = ProxyLaneInjectSuspendedProcess(process->hProcess, process->hThread,
			process->dwProcessId, process->dwThreadId, pipeName, CreateProcessW);
		const DWORD injectionError = GetLastError();
		const BOOL notified = pipe.PRCNotifyChildInjectionResult(&child, injected, true);
		if (!injected) return injectionError ? injectionError : ERROR_DLL_INIT_FAILED;
		if (!notified) return ERROR_BROKEN_PIPE;
		// This is bootstrap preparation success, not a synchronous DLL-ready receipt.
		if (ResumeThread(process->hThread) == static_cast<DWORD>(-1)) return GetLastError();
		pipe.PRCNotifyChildReleased(&child);
		return ERROR_SUCCESS;
	}();
	SetLastError(error);
	return error == ERROR_SUCCESS;
}

DWORD WINAPI AttachToHandles(HANDLE hProcess, HANDLE hThread, LPCSTR szPipeName)
{
	DWORD dwExitCode = 0xf;
#if defined(_M_ARM64) && !defined(_M_ARM64EC)
	WCHAR myDllPath[32768];
	if (!hProcess || !hThread || !szPipeName || !szPipeName[0])
	{ SetLastError(ERROR_INVALID_PARAMETER); return dwExitCode; }
	DWORD length = GetModuleFileNameW(g_hDllModule, myDllPath, _countof(myDllPath));
	if (!length) return dwExitCode;
	if (length >= _countof(myDllPath)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return dwExitCode; }
	if (InjectDllArm64W(hProcess, hThread, myDllPath, szPipeName) == 1)
		dwExitCode = 0xFF01;
#else
	WCHAR myDllPath[MAX_PATH];

	if (!hProcess || !hThread || !szPipeName || !szPipeName[0])
		return dwExitCode;
	if (!ProcessArchitecture::RequireDirectInjection(hProcess)) return dwExitCode;

	DWORD pathLength = GetModuleFileNameW(g_hDllModule, myDllPath, _countof(myDllPath));
	if (!pathLength || pathLength >= _countof(myDllPath))
		return dwExitCode;
	myDllPath[MAX_PATH - 1] = '\0';

	if (InjectDll(hProcess, hThread, myDllPath, szPipeName) == 1)
		dwExitCode = 0xFF01;
#endif
	return dwExitCode;
}

DWORD WINAPI AttachToI(DWORD dwPid, DWORD dwTid, LPCSTR szPipeName)
{
#if defined(_M_ARM64) && !defined(_M_ARM64EC)
	WCHAR myDllPath[32768];
	DWORD length = GetModuleFileNameW(g_hDllModule, myDllPath, _countof(myDllPath));
	if (!length) return 0xf;
	if (length >= _countof(myDllPath)) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0xf; }
	HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
		PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE, FALSE, dwPid);
	if (!process) return 0xf;
	HANDLE thread = dwTid ? OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
		FALSE, dwTid) : NULL;
	int result = -1;
	if (!dwTid || thread) result = InjectDllArm64W(process, thread, myDllPath, szPipeName);
	DWORD error = GetLastError();
	if (thread) CloseHandle(thread);
	CloseHandle(process);
	SetLastError(error);
	return result == 1 ? 0xFF01 : 0xf;
#else
	DWORD dwExitCode = 0xf;
	HANDLE hProc = NULL;
	HANDLE hThread = NULL;
	WCHAR myDllPath[MAX_PATH];

	HANDLE hRemoteThread = NULL;
	PTHREAD_START_ROUTINE pfnThreadRtn = NULL;
	static unsigned char scspace[64];
	memset(scspace, 0x90, sizeof(scspace));
#ifdef _WIN64
	unsigned char sc_ret[] = { 0xC3 };
	memcpy(scspace + sizeof(scspace)-sizeof(sc_ret), sc_ret, sizeof(sc_ret));
#else
	unsigned char sc_ret[] = { 0xC2, 0x04, 0x00 };
	memcpy(scspace + sizeof(scspace)-sizeof(sc_ret), sc_ret, sizeof(sc_ret));
#endif

	DWORD pathLength = GetModuleFileNameW(g_hDllModule, myDllPath, _countof(myDllPath));
	if (!pathLength || pathLength >= _countof(myDllPath))
		return dwExitCode;
	myDllPath[MAX_PATH - 1] = '\0';

	hProc = OpenProcess(PROCESS_ALL_ACCESS, 0, dwPid);
	if (!hProc)
		goto __Cleanup;
	if (!ProcessArchitecture::RequireDirectInjection(hProc)) goto __Cleanup;

	if (dwTid != 0)
	{
		hThread = OpenThread(THREAD_ALL_ACCESS, 0, dwTid);
		if (!hThread)
			goto __Cleanup;
	}
	else
	{
		pfnThreadRtn = (PTHREAD_START_ROUTINE)
			VirtualAllocEx(hProc, NULL, sizeof(scspace), MEM_COMMIT, PAGE_EXECUTE_READWRITE);

		if (!pfnThreadRtn)
			goto __Cleanup;

		if (!::WriteProcessMemory(hProc, pfnThreadRtn,
			(PVOID)scspace, sizeof(scspace), NULL))
			goto __Cleanup;

		hRemoteThread = ::CreateRemoteThread(hProc, NULL, 0,
			pfnThreadRtn, NULL, CREATE_SUSPENDED, &dwTid);

		if (!hRemoteThread)
			goto __Cleanup;

		hThread = hRemoteThread;
	}

	if (InjectDll(hProc, hThread, myDllPath, szPipeName) == 1)
	{
		if (hRemoteThread)
		{
			if (ResumeThread(hRemoteThread) == (DWORD)-1)
				goto __Cleanup;
		}

		dwExitCode = 0xFF01;
	}

__Cleanup:
	const DWORD lastError = GetLastError();
	if (hRemoteThread && dwExitCode != 0xFF01)
	{
		// 该线程由本函数以挂起状态创建；注入失败时必须结束它，
		// 否则即使关闭句柄，目标进程中仍会遗留一个永久挂起的线程。
		if (TerminateThread(hRemoteThread, 0))
			WaitForSingleObject(hRemoteThread, INFINITE);
	}
	if (pfnThreadRtn && hProc && dwExitCode != 0xFF01)
		VirtualFreeEx(hProc, pfnThreadRtn, 0, MEM_RELEASE);
	if (hThread)
		CloseHandle(hThread);
	if (hProc)
		CloseHandle(hProc);

	if (dwExitCode != 0xFF01)
		SetLastError(lastError);

	return dwExitCode;
#endif
}

void CALLBACK AttachTo(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow)
{
// #ifdef _WIN64
// 	MessageBoxA(hwnd, "dbg", "", 0);
// #endif

	DWORD dwPid;
	DWORD dwTid;
	char szOpt[256];
	char szPipeName[128];

	memset(szOpt, 0, sizeof(szOpt));

	if (!get_arg(lpszCmdLine, "--pid=", szOpt, sizeof(szOpt)-1))
		return;

	dwPid = strtoul(szOpt, NULL, 10);

	if (!get_arg(lpszCmdLine, "--tid=", szOpt, sizeof(szOpt)-1))
		return;

	dwTid = strtoul(szOpt, NULL, 10);

	memset(szPipeName, 0, sizeof(szPipeName));
	if (!get_arg(lpszCmdLine, "--pipe=", szPipeName, sizeof(szPipeName)-1))
		return;

	if (get_arg(lpszCmdLine, "--process-handle=", szOpt, sizeof(szOpt)-1))
	{
		HANDLE process = ULongToHandle(strtoul(szOpt, NULL, 10));
		if (!get_arg(lpszCmdLine, "--thread-handle=", szOpt, sizeof(szOpt)-1))
			ExitProcess(ERROR_INVALID_PARAMETER);
		HANDLE thread = ULongToHandle(strtoul(szOpt, NULL, 10));
		// These handles came through an explicit inheritance allowlist.
		DWORD result = AttachToHandles(process, thread, szPipeName);
		CloseHandle(thread);
		CloseHandle(process);
		ExitProcess(result);
	}

	if (dwTid == 0)
		GrantPrivilege(SE_DEBUG_NAME, TRUE);

	ExitProcess(AttachToI(dwPid, dwTid, szPipeName));
}
