// Page3.cpp : 实现文件
//

#include "stdafx.h"
#include "ClipboardText.h"
#include "../ProxyLaneHook/RundllHost.h"
#include "ProxyLane.h"
#include "Page3.h"
#include "MainTab.h"
#include "Page2.h"
#include "AutomationOptions.h"
#include "LaunchShortcut.h"
#include "ShellUrlLaunch.h"
#include "../ProxyLaneHook/ShellLaunchDiagnostics.h"
#include "Localization.h"
#include "..\ProxyLaneHook\token.h"
#include "..\ProxyLaneHook\ElevatedLaunchProtocol.h"
#include "PackagedAppSupport.h"
#include "StoreLaunchHistory.h"
#include "ApplicationPicker.h"
#include "ProcessActions.h"
#include "ProcessImagePath.h"
#include "ProcessCommandLine.h"
#include "BrowserReuseDialog.h"
#include "ProxyLaneDlg.h"
#include "../ProxyLaneHook/ProcessCreationRecording.h"
#include "../ProxyLaneHook/ProcessCreationSnapshot.h"
#include "ScopedProcessSuspension.h"
#include "DirectGuard.h"
#include "AdminHelper.h"

#include "..\ProxyLaneHook\ProxyModule.h"

#include <list>

using namespace std;

#include <windows.h>
#include <Dbghelp.h>
#include <psapi.h>
#include <atlfile.h>
#include <stdio.h>
#include <tlhelp32.h>
#include <shlwapi.h>
#include <Dbghelp.h>
#include <shlobj.h>
#include <shellapi.h>

#pragma comment (lib,"Advapi32.lib")
#pragma comment (lib,"shlwapi.lib")
#pragma comment (lib, "psapi.lib")
#pragma comment(lib, "Dbghelp.lib")

#include <vector>
#include <algorithm>
#include "Page1.h"

// 由 Page1.cpp 定义的子进程注入过滤运行时快照
struct ChildInjectFilterSnapshot
{
	BOOL bEnabled;
	int  nMode;
	std::vector<CString> patterns;
};
extern ChildInjectFilterSnapshot g_ChildInjectFilter;
extern CCriticalSection g_childFilterLock;


using namespace ATL;

BEGIN_MESSAGE_MAP(CWindowFinderOverlay, CWnd)
	ON_WM_PAINT()
	ON_WM_ERASEBKGND()
	ON_WM_NCHITTEST()
END_MESSAGE_MAP()

CWindowFinderOverlay::CWindowFinderOverlay()
	: m_transparentColor(RGB(255, 0, 255))
{
}

BOOL CWindowFinderOverlay::ShowForWindow(HWND targetWindow, CWnd* ownerWindow)
{
	if (!targetWindow || !::IsWindow(targetWindow))
		return FALSE;

	CRect targetRect;
	if (!::GetWindowRect(targetWindow, &targetRect) || targetRect.IsRectEmpty())
		return FALSE;

	if (!GetSafeHwnd())
	{
		CString className = AfxRegisterWndClass(
			CS_HREDRAW | CS_VREDRAW,
			::LoadCursor(NULL, IDC_ARROW),
			NULL,
			NULL);
		CWnd* topLevelOwner = ownerWindow
			? ownerWindow->GetTopLevelParent()
			: NULL;
		CRect emptyRect(0, 0, 0, 0);
		if (!CreateEx(
			WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW |
				WS_EX_NOACTIVATE | WS_EX_TOPMOST,
			className,
			_T(""),
			WS_POPUP,
			emptyRect,
			topLevelOwner,
			0))
		{
			return FALSE;
		}
		::SetLayeredWindowAttributes(
			m_hWnd,
			m_transparentColor,
			255,
			LWA_COLORKEY);
		// WindowFromPoint 会忽略禁用窗口，确保覆盖层不会成为查找目标。
		EnableWindow(FALSE);
	}

	SetWindowPos(
		&wndTopMost,
		targetRect.left,
		targetRect.top,
		targetRect.Width(),
		targetRect.Height(),
		SWP_NOACTIVATE | SWP_SHOWWINDOW);
	Invalidate(FALSE);
	UpdateWindow();
	return TRUE;
}

void CWindowFinderOverlay::HideOverlay()
{
	if (GetSafeHwnd())
		ShowWindow(SW_HIDE);
}

void CWindowFinderOverlay::OnPaint()
{
	CPaintDC dc(this);
	CRect clientRect;
	GetClientRect(&clientRect);
	dc.FillSolidRect(clientRect, m_transparentColor);

	CBrush borderBrush(UiTheme::Accent());
	const int thickness = UiTheme::ScaleForWindow(m_hWnd, 3);
	CRect borderRect(clientRect);
	for (int index = 0; index < thickness && !borderRect.IsRectEmpty(); ++index)
	{
		dc.FrameRect(borderRect, &borderBrush);
		borderRect.DeflateRect(1, 1);
	}
}

BOOL CWindowFinderOverlay::OnEraseBkgnd(CDC*)
{
	return TRUE;
}

LRESULT CWindowFinderOverlay::OnNcHitTest(CPoint)
{
	return HTTRANSPARENT;
}

IMPLEMENT_DYNAMIC(CWindowFinderButton, CModernButton)

CWindowFinderButton::CWindowFinderButton()
	: m_tracking(FALSE)
{
}

BOOL CWindowFinderButton::IsTracking() const
{
	return m_tracking;
}

BEGIN_MESSAGE_MAP(CWindowFinderButton, CModernButton)
	ON_WM_LBUTTONDOWN()
	ON_WM_LBUTTONUP()
	ON_WM_MOUSEMOVE()
	ON_WM_CAPTURECHANGED()
	ON_WM_KEYDOWN()
	ON_WM_SETCURSOR()
END_MESSAGE_MAP()

void CWindowFinderButton::DrawItem(LPDRAWITEMSTRUCT info)
{
	CModernButton::DrawItem(info);

	CDC dc;
	dc.Attach(info->hDC);
	CRect rect(info->rcItem);
	const int centerX = rect.CenterPoint().x;
	const int centerY = rect.CenterPoint().y;
	const int radius = UiTheme::ScaleForWindow(m_hWnd, 5);
	const int arm = UiTheme::ScaleForWindow(m_hWnd, 9);
	COLORREF color = IsWindowEnabled()
		? (m_tracking || m_hot ? UiTheme::Accent() : UiTheme::TextPrimary())
		: RGB(160, 166, 177);
	CPen pen(PS_SOLID, UiTheme::ScaleForWindow(m_hWnd, 1), color);
	CPen* oldPen = dc.SelectObject(&pen);
	CBrush* oldBrush = static_cast<CBrush*>(dc.SelectStockObject(NULL_BRUSH));
	dc.Ellipse(centerX - radius, centerY - radius,
		centerX + radius + 1, centerY + radius + 1);
	dc.MoveTo(centerX - arm, centerY);
	dc.LineTo(centerX + arm + 1, centerY);
	dc.MoveTo(centerX, centerY - arm);
	dc.LineTo(centerX, centerY + arm + 1);
	dc.SelectObject(oldBrush);
	dc.SelectObject(oldPen);
	dc.Detach();
}

void CWindowFinderButton::OnLButtonDown(UINT, CPoint)
{
	if (!IsWindowEnabled() || m_tracking)
		return;

	SetFocus();
	m_tracking = TRUE;
	SetCapture();
	::SetCursor(::LoadCursor(NULL, IDC_CROSS));
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(WM_WINDOW_FINDER_BEGIN);
}

void CWindowFinderButton::OnMouseMove(UINT flags, CPoint point)
{
	if (!m_tracking)
	{
		CModernButton::OnMouseMove(flags, point);
		return;
	}

	POINT cursorPoint = { 0 };
	::GetCursorPos(&cursorPoint);
	HWND targetWindow = ::WindowFromPoint(cursorPoint);
	::SetCursor(::LoadCursor(NULL, IDC_CROSS));
	if (GetParent())
		GetParent()->SendMessage(
			WM_WINDOW_FINDER_UPDATE,
			0,
			reinterpret_cast<LPARAM>(targetWindow));
}

void CWindowFinderButton::OnLButtonUp(UINT, CPoint)
{
	if (!m_tracking)
		return;

	POINT cursorPoint = { 0 };
	::GetCursorPos(&cursorPoint);
	HWND targetWindow = ::WindowFromPoint(cursorPoint);
	m_tracking = FALSE;
	if (GetCapture() == this)
		ReleaseCapture();
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(
			WM_WINDOW_FINDER_COMPLETE,
			0,
			reinterpret_cast<LPARAM>(targetWindow));
}

void CWindowFinderButton::CancelTracking()
{
	if (!m_tracking)
		return;
	m_tracking = FALSE;
	if (GetCapture() == this)
		ReleaseCapture();
	Invalidate(FALSE);
	if (GetParent())
		GetParent()->SendMessage(WM_WINDOW_FINDER_CANCEL);
}

void CWindowFinderButton::OnCaptureChanged(CWnd* window)
{
	if (m_tracking)
	{
		m_tracking = FALSE;
		Invalidate(FALSE);
		if (GetParent())
			GetParent()->SendMessage(WM_WINDOW_FINDER_CANCEL);
	}
	CModernButton::OnCaptureChanged(window);
}

void CWindowFinderButton::OnKeyDown(UINT character, UINT repeatCount, UINT flags)
{
	if (character == VK_ESCAPE && m_tracking)
	{
		CancelTracking();
		return;
	}
	CModernButton::OnKeyDown(character, repeatCount, flags);
}

BOOL CWindowFinderButton::OnSetCursor(CWnd* window, UINT hitTest, UINT message)
{
	if (m_tracking)
	{
		::SetCursor(::LoadCursor(NULL, IDC_CROSS));
		return TRUE;
	}
	return CModernButton::OnSetCursor(window, hitTest, message);
}


BOOL DebugPrivilege(TCHAR *PName,BOOL bEnable)
{
	BOOL              bResult = TRUE;
	HANDLE            hToken;
	TOKEN_PRIVILEGES  TokenPrivileges;

	if(::OpenProcessToken(::GetCurrentProcess(),TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,&hToken) == 0)
	{
		//		printf("OpenProcessToken Error: %d\n",GetLastError());
		bResult = FALSE;
	}
	TokenPrivileges.PrivilegeCount           = 1;
	TokenPrivileges.Privileges[0].Attributes = bEnable ? SE_PRIVILEGE_ENABLED : 0;
	::LookupPrivilegeValue(NULL,PName,&TokenPrivileges.Privileges[0].Luid);
	bResult = ::AdjustTokenPrivileges(hToken,FALSE,&TokenPrivileges,sizeof(TOKEN_PRIVILEGES),NULL,NULL);
	if(!bResult)
	{
		bResult = FALSE;
	}
	CloseHandle(hToken);

	return bResult;
}

BOOL GetProcessFullPath(HANDLE hProc, LPTSTR buf, DWORD size)
{
	if (!hProc || !buf || size == 0)
		return FALSE;
	buf[0] = _T('\0');

	typedef
	BOOL WINAPI __QueryFullProcessImageName(
		HANDLE hProcess,
		DWORD dwFlags,
		LPTSTR lpExeName,
		PDWORD lpdwSize
		);

	static __QueryFullProcessImageName * QFIN = (__QueryFullProcessImageName*)-1;
	if (QFIN == (__QueryFullProcessImageName*)-1)
	{
		QFIN = (__QueryFullProcessImageName*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), 
#ifdef _UNICODE
			"QueryFullProcessImageNameW"
#else
			"QueryFullProcessImageNameA"
#endif
			);
	}

	if (QFIN)
	{
		DWORD pathSize = size;
		if (QFIN(hProc, 0, buf, &pathSize) && buf[0])
			return TRUE;
		buf[0] = _T('\0');
	}

	// XP 兼容回退；hModule 为 NULL 时直接查询目标进程的主程序路径。
	if (GetModuleFileNameEx(hProc, NULL, buf, size) > 0)
	{
		buf[size - 1] = _T('\0');
		return buf[0] != _T('\0');
	}
	buf[0] = _T('\0');
	return FALSE;
}

// 保存进程创建时间，并同时生成列表中的本地时间文本。
static BOOL SetProcessStartTime(ULONGLONG startTimeValue, _myPROCESSINFO& processInfo)
{
	ULARGE_INTEGER timeValue;
	timeValue.QuadPart = startTimeValue;
	FILETIME creationTime;
	creationTime.dwLowDateTime = timeValue.LowPart;
	creationTime.dwHighDateTime = timeValue.HighPart;

	FILETIME localTime;
	SYSTEMTIME systemTime;
	if (!FileTimeToLocalFileTime(&creationTime, &localTime)
		|| !FileTimeToSystemTime(&localTime, &systemTime))
	{
		return FALSE;
	}

	processInfo.hasStartTime = TRUE;
	processInfo.startTimeValue = startTimeValue;
	_sntprintf(processInfo.startTimeText, _countof(processInfo.startTimeText) - 1,
		_T("%04u-%02u-%02u %02u:%02u:%02u"),
		systemTime.wYear, systemTime.wMonth, systemTime.wDay,
		systemTime.wHour, systemTime.wMinute, systemTime.wSecond);
	processInfo.startTimeText[_countof(processInfo.startTimeText) - 1] = _T('\0');
	return TRUE;
}

int GetProcessList(list<_myPROCESSINFO> &ls, LPCTSTR unknownProcess = NULL)
{
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot)) return -1;
	const BOOL queryByPid = IsVistaOrLater();
	ProcessImagePath::Resolver pathResolver;
	if (queryByPid) pathResolver.Refresh();
	list<_myPROCESSINFO> rows;
	int count = 0;
	for (size_t i = 0; i < snapshot.processes.size(); ++i)
	{
		const ProxyProcessIdentity::Process& process = snapshot.processes[i];
		_myPROCESSINFO info = {};
		info.pid = process.pid;
		info.parentPid = process.parentPid;
		// Keep the previous insertion-at-head order using the native snapshot.
		info.defaultOrder = -count;
		info.treeOrder = -1;
		const CString name = !process.name.empty() ? CString(process.name.c_str()) :
			(process.pid == 0 ? CString(_T("[System Process]")) : (unknownProcess ? CString(unknownProcess) : Localization::Get(_T("page3.unknown_process"))));
		_tcsncpy_s(info.proname, _countof(info.proname), name, _TRUNCATE);
		if (process.creationTime) SetProcessStartTime(process.creationTime, info);

		if (queryByPid)
		{
			std::wstring nativePath;
			if (process.creationTime && ProcessImagePath::Query(process.pid, nativePath))
			{
				const CString path(pathResolver.Convert(nativePath).c_str());
				// Do not expose a truncated path as an actionable executable path.
				if (path.GetLength() < _countof(info.propath))
					_tcscpy_s(info.propath, _countof(info.propath), path);
			}
		}
		else
		{
			// XP/Server 2003 compatibility only. Modern path queries never open a process.
			HANDLE handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process.pid);
			if (!handle) handle = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, process.pid);
			if (handle)
			{
				if (process.creationTime && ProcessActions::CreationTime(handle) == process.creationTime)
					GetProcessFullPath(handle, info.propath, MAX_PATH);
				CloseHandle(handle);
			}
		}
		rows.push_back(info);
		++count;
	}
	if (queryByPid)
	{
		// One batch recheck after all PID-only queries, not a snapshot per row.
		// A failed recheck leaves names/times available but discards unverified paths.
		ProxyProcessIdentity::Snapshot after;
		ProxyProcessIdentity::QuerySnapshot(after);
		for (auto row = rows.begin(); row != rows.end(); ++row)
		{
			const auto found = after.creationTimes.find(row->pid);
			if (!after.complete || !row->startTimeValue || found == after.creationTimes.end() ||
				found->second != row->startTimeValue) row->propath[0] = _T('\0');
		}
	}
	ls.splice(ls.end(), rows);
	return count;
}

void CPage3::OnHookWsock(LPHookWSockResult)
{
	// Do not trigger child-watch bursts here: bursts are triggered only on
	// Shell UIAccess executable passthroughs, with steady-state fallback
	// handled by TIMER_PROCESS_REGISTRY.
}

BOOL CPage3::GetRunningHookedProcesses(std::vector<_myPROCESSINFO>& processes)
{
	processes.clear();
	if (!m_processRegistry) return FALSE;
	// Fetch anew every round so hooks registered while the dialog is open are
	// included. Retry a growing registry without accepting a truncated snapshot.
	std::vector<HookProcessIdentityInfo> identities(64);
	bool complete = false;
	for (int attempt = 0; attempt < 8; ++attempt)
	{
		const DWORD count = m_processRegistry->SnapshotHooked(&identities[0],
			static_cast<DWORD>(identities.size()));
		if (count <= identities.size())
		{
			identities.resize(count);
			complete = true;
			break;
		}
		identities.resize(static_cast<size_t>(count) + 64);
	}
	if (!complete) return FALSE;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!identities.empty() && !ProxyProcessIdentity::QuerySnapshot(snapshot)) return FALSE;
	for (size_t i = 0; i < identities.size(); ++i)
	{
		const HookProcessIdentityInfo& identity = identities[i];
		if (snapshot.HasExited(identity)) continue;
		_myPROCESSINFO process = {};
		process.pid = identity.dwProcessId;
		process.hasStartTime = TRUE;
		process.startTimeValue = identity.processCreateTime;
		_tcsncpy_s(process.propath, _countof(process.propath), identity.szAppPath, _TRUNCATE);
		const TCHAR* name = _tcsrchr(process.propath, _T('\\'));
		name = name ? name + 1 : process.propath;
		const CString displayName = *name ? CString(name) : Localization::Get(_T("page3.unknown_process"));
		_tcsncpy_s(process.proname, _countof(process.proname), displayName, _TRUNCATE);
		processes.push_back(process);
	}
	return TRUE;
}

BOOL InjectDll2(HANDLE hProc, DWORD dwPid, DWORD dwTid, LPCSTR lpszPipeName)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return FALSE;
	CString strProxyLaneHook = ChooseProxyLaneHookModule(hProc);
	CString strRundll = ChooseRundll32(hProc);
	if (strProxyLaneHook.IsEmpty() || strRundll.IsEmpty()) return FALSE;
	CStringW command;
	command.Format(L"\"%s\" \"%s\",AttachTo --pid=%lu --tid=%lu --pipe=%s",
		(LPCWSTR)CStringW(strRundll), (LPCWSTR)CStringW(strProxyLaneHook), dwPid, dwTid,
		(LPCWSTR)CStringW(lpszPipeName));
	RundllHost::Attributes attributes;
	if (!attributes.Initialize(target)) return FALSE;
	PROCESS_INFORMATION pi = {};
	BOOL created = RundllHost::Create(target, command.GetBuffer(), attributes, pi);
	command.ReleaseBuffer();
	if (!created) return FALSE;

	DWORD dwEC = 0;

	WaitForSingleObject(pi.hProcess, INFINITE);
	GetExitCodeProcess(pi.hProcess, &dwEC);

	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);

	if (dwEC == 0xFF01) return TRUE;
	SetLastError(ERROR_DLL_INIT_FAILED);
	return FALSE;
}

BOOL InjectDll(HANDLE hProc, DWORD dwPid, DWORD dwTid, LPCSTR lpszPipeName)
{
	IProxyReceptionCentre *prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
	if (!prc || !prc->AuthorizeProcessPipeAccess(hProc))
	{
		const DWORD error = prc ? GetLastError() : ERROR_PIPE_NOT_CONNECTED;
		CString text;
		text.Format(_T("Failed to authorize PRC pipe access: PID %lu, error %lu.\r\n"),
			dwPid, error);
		if (g_GlobalProxy) g_GlobalProxy->GetLogInstance()->LogText(text);
		SetLastError(error);
		return FALSE;
	}
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return FALSE;
	switch (ProcessArchitecture::Route(ProcessArchitecture::CurrentModule(), target))
	{
	case ProcessArchitecture::Direct:
		return AttachToI(dwPid, dwTid, lpszPipeName) == 0xFF01;
	case ProcessArchitecture::Helper:
		return InjectDll2(hProc, dwPid, dwTid, lpszPipeName);
	default:
		SetLastError(ERROR_NOT_SUPPORTED);
		return FALSE;
	}
}

BOOL HookProcess(DWORD pid, LPCSTR pipeName, ULONGLONG expectedCreationTime = 0)
{
	BOOL bOK = FALSE;
	HANDLE hRemoteProcess = NULL;
	DWORD error = ERROR_SUCCESS;

	hRemoteProcess = ::OpenProcess(
		PROCESS_ALL_ACCESS,	FALSE, pid);

	if(hRemoteProcess == NULL)
	{
		error = GetLastError();
		if (error == ERROR_ACCESS_DENIED && expectedCreationTime)
		{
			HookProcessIdentityInfo identity = { 0 };
			identity.dwProcessId = pid;
			identity.processCreateTime = expectedCreationTime;
			if (ProxyProcessIdentity::HasExited(identity))
				error = ERROR_NOT_FOUND;
		}
		ATLTRACE("OpenProcess Error. %d\r\n", error);
		SetLastError(error);
		return 0;
	}

	do 
	{
		// UI actions refer to the selected lifetime, never a new
		// process that has since acquired its PID. Hold this handle through injection.
		if (expectedCreationTime && (ProcessActions::CreationTime(hRemoteProcess) != expectedCreationTime ||
			WaitForSingleObject(hRemoteProcess, 0) != WAIT_TIMEOUT))
		{
			error = ERROR_NOT_FOUND;
			break;
		}
		const ULONGLONG creationTime = expectedCreationTime
			? expectedCreationTime
			: ProcessActions::CreationTime(hRemoteProcess);
		if (creationTime && g_GlobalProxy && g_GlobalProxy->GetProcessRegistry())
			g_GlobalProxy->GetProcessRegistry()->MarkLateAttached(pid, creationTime);
		if (!InjectDll(hRemoteProcess, pid, 0, pipeName))
		{
			error = GetLastError();
			break;
		}

		bOK = TRUE;
	} while (FALSE);

	if (hRemoteProcess)
		CloseHandle(hRemoteProcess);

	if (!bOK)
		SetLastError(error ? error : ERROR_GEN_FAILURE);
	return bOK;
}

static CString GetProxyLaneHookModulePath(ProcessArchitecture::Architecture arch)
{
	LPCTSTR fileName = ProcessArchitecture::HookFileName(arch);
	if (!fileName) { SetLastError(ERROR_NOT_SUPPORTED); return CString(); }
	TCHAR modulePath[MAX_PATH] = { 0 };
	DWORD length = GetModuleFileName(NULL, modulePath, _countof(modulePath));
	if (!length || length >= _countof(modulePath)) return CString();
	CString directory(modulePath);
	const int slash = directory.ReverseFind(_T('\\'));
	if (slash < 0) return CString();
	return directory.Left(slash + 1) + fileName;
}

BOOL myWow64DisableWow64FsRedirection(__out PVOID *OldValue)
{
	typedef BOOL WINAPI __Wow64DisableWow64FsRedirection(
		_Out_  PVOID *OldValue
		);

	static __Wow64DisableWow64FsRedirection *FN = NULL;
	if (!FN)
	{
		FN = (__Wow64DisableWow64FsRedirection*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), "Wow64DisableWow64FsRedirection");

		if (!FN)
			return FALSE;
	}

	return FN(OldValue);
}

BOOL myWow64RevertWow64FsRedirection( _In_  PVOID OldValue )
{
	typedef BOOL WINAPI __Wow64RevertWow64FsRedirection(
		_In_  PVOID OldValue
		);

	static __Wow64RevertWow64FsRedirection *FN = NULL;

	if (!FN)
	{
		FN = (__Wow64RevertWow64FsRedirection*)GetProcAddress(
			GetModuleHandle(TEXT("kernel32")), "Wow64RevertWow64FsRedirection");

		if (!FN)
			return FALSE;
	}

	return FN(OldValue);
}

CString ChooseProxyLaneHookModule(HANDLE hProc)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return CString();
	return GetProxyLaneHookModulePath(target.process);
}

CString ChooseRundll32(HANDLE hProc)
{
	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(hProc, target)) return CString();
	LPCTSTR directory = ProcessArchitecture::SystemRundllDirectory(target);
	if (!directory) { SetLastError(ERROR_NOT_SUPPORTED); return CString(); }
	TCHAR windows[MAX_PATH] = { 0 };
	UINT length = GetWindowsDirectory(windows, _countof(windows));
	if (!length || length >= _countof(windows)) return CString();
	return CString(windows) + _T("\\") + directory + _T("\\rundll32.exe");
}


static BOOL ResolveChildAppPath(HANDLE hChildProc, LPWSTR szOut, DWORD cchOut)
{
	return GetProcessFullPath(hChildProc, szOut, cchOut);
}


// CPage3 对话框

IMPLEMENT_DYNAMIC(CPage3, CModernDialog)

CPage3::CPage3(CWnd* pParent /*=NULL*/)
	: CModernDialog(CPage3::IDD, pParent)
	, m_sortColumn(-1)
	, m_sortState(PROCESS_SORT_NONE)
	, m_processNameSearchTick(0)
	, m_finderTargetWindow(NULL)
	, m_terminating(FALSE)
	, m_launchedProcessId(0)
	, m_launchedProcessTime(0)
	, m_launchSelectionTick(0)
	, m_processRegistry(NULL)
	, m_processesExpanded(FALSE)
	, m_recentLoad(NULL)
	, m_recentConsumed(TRUE)
	, m_recentReadFailed(FALSE)
	, m_recentLaunching(FALSE)
{
	//m_pEdit = NULL;
	//m_pEdit = new CMyEdit;

}

CPage3::~CPage3()
{
	ClearWindowFinderHighlight();
	if (m_recentLoad) m_recentLoad->Release();
	RecentApplications::ReleaseIcons(m_recentEntries);
}

void CPage3::DoDataExchange(CDataExchange* pDX)
{
	CDialog::DoDataExchange(pDX);
	DDX_Control(pDX, IDC_PSLIST, m_ListCtrl);
	DDX_Control(pDX, IDC_WINDOW_FINDER, m_btnWindowFinder);
	DDX_Control(pDX, IDC_INJECTDLL, m_btnInject);
	DDX_Control(pDX, IDC_SELECT_APP, m_btnSelectApp);
	DDX_Control(pDX, IDC_TERMINATE_PROCESS, m_btnTerminate);

	//DDX_Control(pDX, IDC_CHECK1, m_btnAuto);
}

BOOL CPage3::OnInitDialog()
{
	CModernDialog::OnInitDialog();
	// Acquire the module-lifetime registry once; never consult the transient
	// g_GlobalProxy pointer from cleanup workers or drawing after service stop.
	IGlobalProxy* proxy = GetGlobalProxyInstance();
	if (proxy)
	{
		m_processRegistry = proxy->GetProcessRegistry();
		ReleaseGlobalProxyInstance();
	}
	SetTimer(TIMER_PROCESS_REGISTRY, 30000, NULL);
	DragAcceptFiles(FALSE);
	m_ListCtrl.DragAcceptFiles(FALSE);
	m_btnWindowFinder.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnSelectApp.SetVisualStyle(CModernButton::STYLE_PRIMARY);
	m_btnSelectApp.SetBackdropColor(UiTheme::Surface());
	m_btnInject.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	m_btnTerminate.SetVisualStyle(CModernButton::STYLE_DANGER);
	m_btnTerminate.EnableWindow(FALSE);
	RestoreProcessPageSubtitle();

	// The launch panel paints itself; without this the page background erase
	// would wipe it whenever the page is invalidated after the panel painted.
	ModifyStyle(0, WS_CLIPCHILDREN);
	m_processToggle.Create(Localization::Get(_T("launch.processes_show")),
		WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
		CRect(0, 0, 0, 0), this, IDC_PROCESS_TOGGLE);
	m_processToggle.SetFont(&m_uiFont, FALSE);
	m_processToggle.SetVisualStyle(CModernButton::STYLE_SECONDARY);
	// Lets the user stop the proxy where they started it from.
	m_btnStopProxy.Create(Localization::Get(_T("action.stop_proxy")),
		WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(0, 0, 0, 0), this, IDC_STOP_PROXY_APP);
	m_btnStopProxy.SetFont(&m_uiFont, FALSE);
	m_btnStopProxy.SetVisualStyle(CModernButton::STYLE_DANGER);
	m_btnStopProxy.SetBackdropColor(UiTheme::Surface());
	// Lets the user check the selected profile before enabling it.
	m_btnTestProxy.Create(Localization::Get(_T("action.test_current")),
		WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(0, 0, 0, 0), this, IDC_TEST_PROXY_APP);
	m_btnTestProxy.SetFont(&m_uiFont, FALSE);
	m_btnTestProxy.SetVisualStyle(CModernButton::STYLE_SOFT);
	m_btnTestProxy.SetIcon(CModernButton::ICON_GAUGE);
	m_btnTestProxy.SetBackdropColor(UiTheme::Surface());
	if (m_launchPanel.Create(this, IDC_LAUNCH_PANEL))
		m_launchPanel.SetWindowPos(&wndBottom, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
	SetTimer(TIMER_LAUNCH_PANEL, 500, NULL);
	m_storeLaunchLog.SetNotifyWindow(GetSafeHwnd(), WM_STORE_LAUNCH_EVENT);
	RefreshLaunchPanel();
 m_processSearch.Create(WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL, CRect(), this, 0x2410);
 m_processSearch.SetFont(&m_uiFont);
 m_processSearch.SendMessage(EM_SETCUEBANNER, TRUE, (LPARAM)(LPCWSTR)Localization::Get(L"process.filter_short"));
 m_onlyHooked.Create(Localization::Get(L"process.only_hooked"), WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), this, 0x2411);
 m_onlyHooked.SetFont(&m_uiFont);
 m_filterEmpty.Create(Localization::Get(L"process.no_match"), WS_CHILD | SS_CENTER, CRect(), this, 0x2413);
 m_filterEmpty.SetFont(&m_uiFont);
	SetProcessesExpanded(FALSE);
	if (m_windowFinderToolTip.Create(this, TTS_ALWAYSTIP | TTS_NOPREFIX))
	{
		m_windowFinderToolTip.AddTool(
			&m_btnWindowFinder,
			Localization::Get(_T("page3.finder_tip")));
		m_windowFinderToolTip.SetMaxTipWidth(UiTheme::ScaleForWindow(m_hWnd, 320));
		m_windowFinderToolTip.AddTool(&m_processSearch, Localization::Get(L"process.filter"));
	}
	// 资源模板为兼容旧版本仍可能带有单选样式，初始化时统一启用多选。
	// Clip the list background against the overlaid empty-results label.
	m_ListCtrl.ModifyStyle(LVS_SINGLESEL, WS_CLIPSIBLINGS);
	m_ListCtrl.EnableSnapshotAccessibility();

	m_ListCtrl.InsertColumn(0, _T("PID"), 0, 50);
	m_ListCtrl.InsertColumn(1, Localization::Get(_T("page3.column_process")), 0, 180);
	m_ListCtrl.InsertColumn(2, Localization::Get(_T("page3.column_started")), 0, 150);
	m_ListCtrl.InsertColumn(3, Localization::Get(_T("page3.column_path")), 0, 200);

	DWORD dwStyle = m_ListCtrl.GetExtendedStyle();
	dwStyle |= LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER;
	m_ListCtrl.SetExtendedStyle(dwStyle);

	DebugPrivilege(SE_DEBUG_NAME, TRUE);

	SetTimer(TIMER_PSLIST, 2000, NULL);
	if (g_MainTab && g_MainTab->IsProxyRunning())
		OnProxyStateChanged(TRUE);

	m_ListCtrl.ThrowUnhandledMessage(TRUE);

	// snapshot for adaptive layout
	CRect rcClient;
	GetClientRect(&rcClient);
	m_szInit = rcClient.Size();

	if (m_ListCtrl.GetSafeHwnd())
	{
		CRect rc;
		m_ListCtrl.GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcListInit = rc;
	}
	if (CWnd *pBtn = GetDlgItem(IDC_INJECTDLL))
	{
		CRect rc;
		pBtn->GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcBtnInjectInit = rc;
	}
	if (CWnd *pHint = GetDlgItem(IDC_HINT_DROPFILE))
	{
		CRect rc;
		pHint->GetWindowRect(&rc);
		ScreenToClient(&rc);
		m_rcHintInit = rc;
	}

	// Do not call a message handler directly from WM_INITDIALOG: MFC's
	// OnSize base implementation calls Default() for the *current* message,
	// which would dispatch WM_INITDIALOG again and recurse until stack overflow.
	LayoutProcessPage();
	return TRUE;
}

static AppLaunchResult LaunchElevatedAndProxy(
	HWND ownerWindow,
	LPCTSTR targetPath,
	LPCTSTR commandLine,
	LPCTSTR workingDirectory,
	DWORD& launchedPid,
	ULONGLONG& launchedTime)
{
	launchedPid = 0;
	launchedTime = 0;
	if (!targetPath || !commandLine ||
		_tcslen(targetPath) >= PROXYLANE_ELEVATED_TARGET_CCH ||
		_tcslen(commandLine) >= PROXYLANE_ELEVATED_COMMAND_CCH ||
		(workingDirectory &&
		 _tcslen(workingDirectory) >= PROXYLANE_ELEVATED_DIRECTORY_CCH))
	{
		return APP_LAUNCH_INVALID_TARGET;
	}

	IProxyReceptionCentre* receptionCentre = NULL;
	char pipeName[PROXYLANE_ELEVATED_PIPE_CCH] = { 0 };
	if (!g_GlobalProxy ||
		!(receptionCentre = g_GlobalProxy->GetPRCInstance()) ||
		!receptionCentre->GetPRCPipeName(pipeName, _countof(pipeName)))
	{
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}

	const WCHAR* wideFields[] =
	{
		targetPath,
		commandLine,
		workingDirectory ? workingDirectory : L""
	};
	std::vector<BYTE> utf8Fields[_countof(wideFields)];
	const DWORD utf8ConversionFlags = IsVistaOrLater()
		? WC_ERR_INVALID_CHARS
		: 0;
	for (size_t index = 0; index < _countof(wideFields); ++index)
	{
		const int wideLength = static_cast<int>(wcslen(wideFields[index]));
		if (!wideLength)
			continue;
		const int utf8Length = WideCharToMultiByte(
			CP_UTF8,
			utf8ConversionFlags,
			wideFields[index],
			wideLength,
			NULL,
			0,
			NULL,
			NULL);
		if (utf8Length <= 0)
			return APP_LAUNCH_ELEVATED_HELPER_FAILED;
		utf8Fields[index].resize(utf8Length);
		if (WideCharToMultiByte(
			CP_UTF8,
			utf8ConversionFlags,
			wideFields[index],
			wideLength,
			reinterpret_cast<char*>(&utf8Fields[index][0]),
			utf8Length,
			NULL,
			NULL) != utf8Length)
		{
			return APP_LAUNCH_ELEVATED_HELPER_FAILED;
		}
	}

	const size_t pipeNameLength = strlen(pipeName);
	const size_t wireSize = sizeof(ProxyLaneElevatedLaunchWireHeader) +
		utf8Fields[0].size() + utf8Fields[1].size() + utf8Fields[2].size() +
		pipeNameLength;
	if (wireSize > PROXYLANE_ELEVATED_MAX_WIRE_BYTES || wireSize > MAXDWORD)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	ProxyLaneElevatedLaunchWireHeader header = { 0 };
	header.magic = PROXYLANE_ELEVATED_REQUEST_MAGIC;
	header.version = PROXYLANE_ELEVATED_REQUEST_VERSION;
	header.headerSize = sizeof(header);
	header.totalSize = static_cast<DWORD>(wireSize);
	header.targetPathBytes = static_cast<DWORD>(utf8Fields[0].size());
	header.commandLineBytes = static_cast<DWORD>(utf8Fields[1].size());
	header.workingDirectoryBytes = static_cast<DWORD>(utf8Fields[2].size());
	header.pipeNameBytes = static_cast<DWORD>(pipeNameLength);

	std::vector<BYTE> wireRequest(wireSize);
	size_t wireOffset = 0;
	memcpy(&wireRequest[wireOffset], &header, sizeof(header));
	wireOffset += sizeof(header);
	for (size_t index = 0; index < _countof(utf8Fields); ++index)
	{
		if (!utf8Fields[index].empty())
		{
			memcpy(&wireRequest[wireOffset], &utf8Fields[index][0], utf8Fields[index].size());
			wireOffset += utf8Fields[index].size();
		}
	}
	memcpy(&wireRequest[wireOffset], pipeName, pipeNameLength);

	const size_t encodedLength = ProxyLaneBase64UrlEncodedLength(wireRequest.size());
	CStringA encodedRequest;
	char* encodedBuffer = encodedRequest.GetBuffer(static_cast<int>(encodedLength));
	size_t actualEncodedLength = 0;
	if (!ProxyLaneBase64UrlEncode(
		&wireRequest[0],
		wireRequest.size(),
		encodedBuffer,
		encodedLength + 1,
		&actualEncodedLength) || actualEncodedLength != encodedLength)
	{
		encodedRequest.ReleaseBuffer(0);
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}
	encodedRequest.ReleaseBuffer(static_cast<int>(actualEncodedLength));

	CString hookPath = GetProxyLaneHookModulePath(ProcessArchitecture::CurrentModule());
	if (hookPath.IsEmpty()) return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	if (hookPath.Find(_T(',')) >= 0)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	const DWORD hookAttributes = GetFileAttributes(hookPath);
	if (hookAttributes == INVALID_FILE_ATTRIBUTES ||
		(hookAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}

	CString rundllPath = ChooseRundll32(GetCurrentProcess());
	if (rundllPath.IsEmpty()) return APP_LAUNCH_ELEVATED_HELPER_FAILED;
	CString encodedRequestWide;
	WCHAR* encodedWideBuffer = encodedRequestWide.GetBuffer(encodedRequest.GetLength());
	const int convertedLength = MultiByteToWideChar(
		CP_ACP,
		0,
		encodedRequest,
		encodedRequest.GetLength(),
		encodedWideBuffer,
		encodedRequest.GetLength());
	encodedRequestWide.ReleaseBuffer(convertedLength > 0 ? convertedLength : 0);
	if (convertedLength <= 0)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	CString parameters;
	parameters.Format(
		_T("\"%s\",ElevatedLaunch --request=%s"),
		(LPCTSTR)hookPath,
		(LPCTSTR)encodedRequestWide);

	SHELLEXECUTEINFO shellInfo = { 0 };
	shellInfo.cbSize = sizeof(shellInfo);
	shellInfo.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
	shellInfo.hwnd = ownerWindow;
	shellInfo.lpVerb = _T("runas");
	shellInfo.lpFile = rundllPath;
	shellInfo.lpParameters = parameters;
	shellInfo.nShow = SW_HIDE;

	if (!ShellExecuteEx(&shellInfo))
	{
		return GetLastError() == ERROR_CANCELLED
			? APP_LAUNCH_UAC_CANCELLED
			: APP_LAUNCH_ELEVATED_HELPER_FAILED;
	}
	if (!shellInfo.hProcess)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	const DWORD waitResult = WaitForSingleObject(shellInfo.hProcess, INFINITE);
	DWORD helperExitCode = PROXYLANE_ELEVATED_INTERNAL_ERROR;
	const BOOL gotExitCode = waitResult == WAIT_OBJECT_0 &&
		GetExitCodeProcess(shellInfo.hProcess, &helperExitCode);
	if (gotExitCode && helperExitCode == PROXYLANE_ELEVATED_SUCCESS)
	{
		// Keep the helper handle alive while matching its immediate child.
		// A process name alone is not a safe launch identity.
		const DWORD helperPid = GetProcessId(shellInfo.hProcess);
		const ULONGLONG helperTime = ProcessActions::CreationTime(shellInfo.hProcess);
		list<_myPROCESSINFO> processes;
		GetProcessList(processes);
		for (list<_myPROCESSINFO>::const_iterator it = processes.begin(); it != processes.end(); ++it)
		{
			if (helperPid && helperTime && it->parentPid == helperPid && it->hasStartTime &&
				it->startTimeValue >= helperTime && _tcsicmp(it->propath, targetPath) == 0)
			{
				launchedPid = it->pid;
				launchedTime = it->startTimeValue;
				break;
			}
		}
	}
	CloseHandle(shellInfo.hProcess);
	if (!gotExitCode)
		return APP_LAUNCH_ELEVATED_HELPER_FAILED;

	if (helperExitCode == PROXYLANE_ELEVATED_SUCCESS)
		return APP_LAUNCH_SUCCESS;
	if (helperExitCode == PROXYLANE_ELEVATED_INVALID_TARGET)
		return APP_LAUNCH_INVALID_TARGET;
	if (helperExitCode == PROXYLANE_ELEVATED_INJECTION_FAILED)
		return APP_LAUNCH_INJECTION_FAILED;
	if (helperExitCode == PROXYLANE_ELEVATED_CREATE_FAILED)
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	return APP_LAUNCH_ELEVATED_HELPER_FAILED;
}

static bool AttachElevatedTargets(
	HWND ownerWindow,
	LPCSTR pipeName,
	const std::vector<ProxyLaneElevatedAttachTarget>& targets,
	std::vector<DWORD>& results,
	bool& uacCancelled)
{
	results.assign(targets.size(), ERROR_GEN_FAILURE);
	uacCancelled = false;
	if (!pipeName || !pipeName[0] || targets.empty() ||
		targets.size() > PROXYLANE_ELEVATED_ATTACH_MAX_TARGETS)
	{
		return false;
	}

	CString hookPath = GetProxyLaneHookModulePath(ProcessArchitecture::CurrentModule());
	if (hookPath.IsEmpty() || hookPath.Find(_T(',')) >= 0)
		return false;
	const DWORD hookAttributes = GetFileAttributes(hookPath);
	if (hookAttributes == INVALID_FILE_ATTRIBUTES || (hookAttributes & FILE_ATTRIBUTE_DIRECTORY))
		return false;

	CString rundllPath = ChooseRundll32(GetCurrentProcess());
	if (rundllPath.IsEmpty())
		return false;

	static LONG s_resultPipeSequence = 0;
	const LONG sequence = InterlockedIncrement(&s_resultPipeSequence);
	CStringA resultPipeName;
	resultPipeName.Format("%s%lu_%lu_%ld",
		PROXYLANE_ELEVATED_ATTACH_RESULT_PIPE_PREFIX,
		GetCurrentProcessId(),
		GetTickCount(),
		sequence);

	CSecurityAttributes pipeSecurity;
	if (!pipeSecurity.CreatePipeSD())
		return false;

	const DWORD pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
		(IsVistaOrLater() ? PIPE_REJECT_REMOTE_CLIENTS : 0);
	HANDLE resultPipe = CreateNamedPipeW(
		CA2W(resultPipeName),
		PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
		pipeMode,
		1,
		0,
		65536,
		0,
		&pipeSecurity);
	if (resultPipe == INVALID_HANDLE_VALUE)
		return false;

	HANDLE pipeEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
	if (!pipeEvent)
	{
		CloseHandle(resultPipe);
		return false;
	}

	OVERLAPPED ov = {};
	ov.hEvent = pipeEvent;
	bool connected = false;
	bool connectPending = false;
	if (!ConnectNamedPipe(resultPipe, &ov))
	{
		const DWORD err = GetLastError();
		if (err == ERROR_IO_PENDING)
			connectPending = true;
		else if (err == ERROR_PIPE_CONNECTED)
			connected = true;
		else
		{
			CloseHandle(pipeEvent);
			CloseHandle(resultPipe);
			return false;
		}
	}
	else
	{
		connected = true;
	}

	const size_t wireCapacity = ProxyLaneElevatedAttachWireSize(
		strlen(pipeName),
		static_cast<size_t>(resultPipeName.GetLength()),
		targets.size());
	std::vector<BYTE> wireRequest(wireCapacity);
	size_t wireSize = 0;
	if (!wireCapacity || !ProxyLaneEncodeElevatedAttachRequest(
		pipeName,
		resultPipeName,
		&targets[0],
		targets.size(),
		&wireRequest[0],
		wireRequest.size(),
		&wireSize))
	{
		CancelIo(resultPipe);
		CloseHandle(pipeEvent);
		CloseHandle(resultPipe);
		return false;
	}

	const size_t encodedLength = ProxyLaneBase64UrlEncodedLength(wireSize);
	CStringA encodedRequest;
	char* encodedBuffer = encodedRequest.GetBuffer(static_cast<int>(encodedLength));
	size_t actualEncodedLength = 0;
	if (!ProxyLaneBase64UrlEncode(
		&wireRequest[0],
		wireSize,
		encodedBuffer,
		encodedLength + 1,
		&actualEncodedLength) || actualEncodedLength != encodedLength)
	{
		encodedRequest.ReleaseBuffer(0);
		CancelIo(resultPipe);
		CloseHandle(pipeEvent);
		CloseHandle(resultPipe);
		return false;
	}
	encodedRequest.ReleaseBuffer(static_cast<int>(actualEncodedLength));

	CString encodedRequestWide(encodedRequest);
	CString parameters;
	parameters.Format(
		_T("\"%s\",ElevatedAttach --request=%s"),
		static_cast<LPCTSTR>(hookPath),
		static_cast<LPCTSTR>(encodedRequestWide));

	if (g_GlobalProxy && g_GlobalProxy->GetProcessRegistry())
	{
		for (size_t i = 0; i < targets.size(); ++i)
		{
			if (targets[i].pid && targets[i].creationTime)
				g_GlobalProxy->GetProcessRegistry()->MarkLateAttached(targets[i].pid, targets[i].creationTime);
		}
	}

	SHELLEXECUTEINFO shellInfo = { 0 };
	shellInfo.cbSize = sizeof(shellInfo);
	shellInfo.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
	shellInfo.hwnd = ownerWindow;
	shellInfo.lpVerb = _T("runas");
	shellInfo.lpFile = rundllPath;
	shellInfo.lpParameters = parameters;
	shellInfo.nShow = SW_HIDE;

	if (!ShellExecuteEx(&shellInfo))
	{
		if (GetLastError() == ERROR_CANCELLED)
			uacCancelled = true;
		CancelIo(resultPipe);
		CloseHandle(pipeEvent);
		CloseHandle(resultPipe);
		return false;
	}
	if (!shellInfo.hProcess)
	{
		CancelIo(resultPipe);
		CloseHandle(pipeEvent);
		CloseHandle(resultPipe);
		return false;
	}

	if (connectPending)
	{
		HANDLE waits[2] = { pipeEvent, shellInfo.hProcess };
		const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
		DWORD ignored = 0;
		if (wait == WAIT_OBJECT_0 ||
			(wait == WAIT_OBJECT_0 + 1 && WaitForSingleObject(pipeEvent, 100) == WAIT_OBJECT_0))
		{
			if (GetOverlappedResult(resultPipe, &ov, &ignored, FALSE))
				connected = true;
		}
		if (!connected)
			CancelIo(resultPipe);
	}

	const size_t expectedBytes = targets.size() * sizeof(ProxyLaneElevatedAttachResultEntry);
	std::vector<BYTE> payload;
	if (connected)
	{
		payload.reserve(expectedBytes);
		BYTE chunk[4096];
		while (payload.size() < expectedBytes)
		{
			ResetEvent(pipeEvent);
			ZeroMemory(&ov, sizeof(ov));
			ov.hEvent = pipeEvent;
			const DWORD toRead = static_cast<DWORD>(
				min(sizeof(chunk), expectedBytes - payload.size()));
			DWORD readBytes = 0;
			BOOL ok = ReadFile(resultPipe, chunk, toRead, &readBytes, &ov);
			if (!ok)
			{
				const DWORD err = GetLastError();
				if (err == ERROR_IO_PENDING)
				{
					HANDLE waits[2] = { pipeEvent, shellInfo.hProcess };
					const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
					if (wait == WAIT_OBJECT_0 ||
						(wait == WAIT_OBJECT_0 + 1 && WaitForSingleObject(pipeEvent, 100) == WAIT_OBJECT_0))
					{
						ok = GetOverlappedResult(resultPipe, &ov, &readBytes, FALSE);
					}
					else
					{
						CancelIo(resultPipe);
						break;
					}
				}
				else
				{
					break;
				}
			}
			if (!ok || readBytes == 0)
				break;
			payload.insert(payload.end(), chunk, chunk + readBytes);
		}
		DisconnectNamedPipe(resultPipe);
	}

	const DWORD waitResult = WaitForSingleObject(shellInfo.hProcess, INFINITE);
	DWORD helperExitCode = PROXYLANE_ELEVATED_ATTACH_INTERNAL_ERROR;
	const BOOL gotExitCode = waitResult == WAIT_OBJECT_0 &&
		GetExitCodeProcess(shellInfo.hProcess, &helperExitCode);
	CloseHandle(shellInfo.hProcess);
	CloseHandle(pipeEvent);
	CloseHandle(resultPipe);

	if (payload.size() == expectedBytes)
	{
		const ProxyLaneElevatedAttachResultEntry* entries =
			reinterpret_cast<const ProxyLaneElevatedAttachResultEntry*>(&payload[0]);
		for (size_t i = 0; i < targets.size(); ++i)
		{
			if (entries[i].pid == targets[i].pid)
				results[i] = entries[i].error;
		}
		return true;
	}

	if (gotExitCode && helperExitCode == PROXYLANE_ELEVATED_ATTACH_SUCCESS)
	{
		results.assign(targets.size(), ERROR_SUCCESS);
		return true;
	}
	return false;
}

BOOL CPage3::PreTranslateMessage(MSG* message)
{
	if (message && message->message == WM_LBUTTONDOWN && message->hwnd != m_launchPanel.GetSafeHwnd())
		m_launchPanel.FinishOrganizing();
	if (message && m_windowFinderToolTip.GetSafeHwnd())
		m_windowFinderToolTip.RelayEvent(message);

	if (message && m_btnWindowFinder.IsTracking() &&
		(message->message == WM_KEYDOWN || message->message == WM_SYSKEYDOWN) &&
		message->wParam == VK_ESCAPE)
	{
		m_btnWindowFinder.CancelTracking();
		return TRUE;
	}

	if (!message || !m_ListCtrl.GetSafeHwnd() || message->hwnd != m_ListCtrl.m_hWnd)
		return CModernDialog::PreTranslateMessage(message);
	if (message->message == WM_LBUTTONDOWN || message->message == WM_RBUTTONDOWN ||
		message->message == WM_MBUTTONDOWN || message->message == WM_KEYDOWN)
		CancelLaunchSelection();

	if (message->message == WM_LBUTTONDOWN
		|| message->message == WM_RBUTTONDOWN
		|| message->message == WM_MBUTTONDOWN)
	{
		// 鼠标重新定位后，下一次字符输入应当开始新的搜索。
		m_processNameSearchText.Empty();
		m_processNameSearchTick = 0;
		return CModernDialog::PreTranslateMessage(message);
	}

	if (message->message != WM_CHAR)
		return CModernDialog::PreTranslateMessage(message);

	TCHAR inputCharacter = static_cast<TCHAR>(message->wParam);
	DWORD currentTick = GetTickCount();
	const DWORD searchTimeout = 1500;
	if (m_processNameSearchTick == 0
		|| currentTick - m_processNameSearchTick > searchTimeout)
	{
		m_processNameSearchText.Empty();
	}
	m_processNameSearchTick = currentTick;

	if (inputCharacter == VK_ESCAPE)
	{
		m_processNameSearchText.Empty();
		m_processNameSearchTick = 0;
		return TRUE;
	}

	if (inputCharacter == VK_BACK)
	{
		if (!m_processNameSearchText.IsEmpty())
			m_processNameSearchText.Delete(m_processNameSearchText.GetLength() - 1);
		if (!m_processNameSearchText.IsEmpty())
			SelectFirstProcessByNamePrefix(m_processNameSearchText);
		return TRUE;
	}

	if (inputCharacter < _T(' ')
		|| (GetKeyState(VK_CONTROL) & 0x8000) != 0
		|| (GetKeyState(VK_MENU) & 0x8000) != 0)
	{
		return CModernDialog::PreTranslateMessage(message);
	}

	m_processNameSearchText.AppendChar(inputCharacter);
	SelectFirstProcessByNamePrefix(m_processNameSearchText);
	// 阻止列表控件继续按第一列 PID 执行默认增量搜索。
	return TRUE;
}

BOOL CPage3::SelectFirstProcessByNamePrefix(const CString& prefix)
{
	if (prefix.IsEmpty())
		return FALSE;

	for (int item = 0; item < m_ListCtrl.GetItemCount(); ++item)
	{
		DWORD pid = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
		if (process == m_processSortData.end())
			continue;

		CString processName(process->second.proname);
		if (processName.GetLength() < prefix.GetLength()
			|| processName.Left(prefix.GetLength()).CompareNoCase(prefix) != 0)
		{
			continue;
		}

		// 键盘定位表示一次新的目标选择，不保留此前的多选状态。
		m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
		m_ListCtrl.SetItemState(
			item,
			LVIS_SELECTED | LVIS_FOCUSED,
			LVIS_SELECTED | LVIS_FOCUSED);
		m_ListCtrl.SetSelectionMark(item);
		m_ListCtrl.EnsureVisible(item, FALSE);
		return TRUE;
	}
	return FALSE;
}

BEGIN_MESSAGE_MAP(CPage3, CModernDialog)
 ON_EN_CHANGE(0x2410, &CPage3::OnProcessFilterChanged)
 ON_BN_CLICKED(0x2411, &CPage3::OnProcessFilterChanged)
	ON_WM_SHOWWINDOW()
	ON_WM_DESTROY()
	ON_MESSAGE(WM_PROCESS_LIST_REQUEST, &CPage3::OnProcessListRequest)
	ON_MESSAGE(WM_SHELL_HELPER_CHILD, &CPage3::OnShellHelperChildMessage)
	ON_MESSAGE(WM_STORE_LAUNCH_EVENT, &CPage3::OnStoreLaunchEvent)
	ON_MESSAGE(WM_HOOKED_CHILD_BURST, &CPage3::OnHookedChildBurst)
	ON_MESSAGE(WM_HELPER_REPLY, &CPage3::OnHelperReply)
	ON_MESSAGE(ProcessListAccessibility::ChangedMessage, &CPage3::OnProcessAccessibilityChanged)
	ON_MESSAGE(ProcessListAccessibility::RequestMessage, &CPage3::OnProcessAccessibilityRequest)
	ON_WM_SIZE()
	ON_BN_CLICKED(IDC_INJECTDLL, &CPage3::OnBnClickedInjectdll)
	ON_BN_CLICKED(IDC_SELECT_APP, &CPage3::OnBnClickedSelectApp)
	ON_BN_CLICKED(IDC_TERMINATE_PROCESS, &CPage3::OnBnClickedTerminateProcess)
	ON_NOTIFY(LVN_ITEMCHANGED, IDC_PSLIST, &CPage3::OnProcessSelectionChanged)
	ON_WM_CONTEXTMENU()
	ON_NOTIFY(LVN_COLUMNCLICK, IDC_PSLIST, &CPage3::OnLvnColumnClickProcessList)
	ON_NOTIFY(NM_CUSTOMDRAW, IDC_PSLIST, &CPage3::OnNMCustomdrawProcessList)
	ON_MESSAGE(WM_LAUNCH_PANEL_TILE, &CPage3::OnLaunchPanelTile)
	ON_MESSAGE(WM_LAUNCH_PANEL_PROFILE, &CPage3::OnLaunchPanelProfile)
	ON_MESSAGE(WM_LAUNCH_PANEL_EDIT, &CPage3::OnLaunchPanelEdit)
	ON_MESSAGE(WM_LAUNCH_PANEL_SHORTCUT, &CPage3::OnLaunchPanelShortcut)
	ON_BN_CLICKED(IDC_PROCESS_TOGGLE, &CPage3::OnBnClickedProcessToggle)
	ON_BN_CLICKED(IDC_STOP_PROXY_APP, &CPage3::OnBnClickedStopProxy)
	ON_BN_CLICKED(IDC_TEST_PROXY_APP, &CPage3::OnBnClickedTestProxy)
	ON_MESSAGE(WM_RECENT_APPLICATIONS_CHANGED, &CPage3::OnRecentApplicationsChanged)
	ON_MESSAGE(WM_WINDOW_FINDER_BEGIN, &CPage3::OnWindowFinderBegin)
	ON_MESSAGE(WM_WINDOW_FINDER_UPDATE, &CPage3::OnWindowFinderUpdate)
	ON_MESSAGE(WM_WINDOW_FINDER_COMPLETE, &CPage3::OnWindowFinderComplete)
	ON_MESSAGE(WM_WINDOW_FINDER_CANCEL, &CPage3::OnWindowFinderCancel)
	ON_WM_TIMER()
END_MESSAGE_MAP()


// CPage3 消息处理程序

void CPage3::OnSize(UINT nType, int cx, int cy)
{
	CModernDialog::OnSize(nType, cx, cy);
	LayoutProcessPage();
}

void CPage3::LayoutProcessPage()
{
	if (!GetSafeHwnd()) return;
	LayoutPageHeader();
	CRect rcClient;
	GetClientRect(&rcClient);
	if (rcClient.Width() <= 0 || rcClient.Height() <= 0)
		return;

	const int margin = UiTheme::ScaleForWindow(m_hWnd, 8);
	const int gap = UiTheme::ScaleForWindow(m_hWnd, 6);
	const int buttonHeight = UiTheme::ScaleForWindow(m_hWnd, UiTheme::ControlHeightDip);

	auto textWidth = [this](CModernButton& button, int minimum)
	{
		if (!button.GetSafeHwnd()) return UiTheme::ScaleForWindow(m_hWnd, minimum);
		CString text;
		button.GetWindowText(text);
		CClientDC dc(&button);
		CFont* font = button.GetFont();
		CFont* oldFont = font ? dc.SelectObject(font) : NULL;
		const int width = max(UiTheme::ScaleForWindow(m_hWnd, minimum),
			dc.GetTextExtent(text).cx + UiTheme::ScaleForWindow(m_hWnd, 28));
		if (oldFont) dc.SelectObject(oldFont);
		return width;
	};

	// Launch panel with the primary action inside it.
	int top = UiTheme::ScaleForWindow(m_hWnd, 66);
	if (m_launchPanel.GetSafeHwnd())
	{
		m_launchPanel.SetCompact(m_processesExpanded);
		// The short "Enable" (with icon) does not need the wide primary slot.
		const int actionWidth = m_btnSelectApp.IconWidth()
			? textWidth(m_btnSelectApp, 96) + m_btnSelectApp.IconWidth() : textWidth(m_btnSelectApp, 150);
		const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
		const int stopWidth = running ? textWidth(m_btnStopProxy, 96) : 0;
		const BOOL testing = !running && HasConfiguredProxy();
		const int testWidth = testing ? textWidth(m_btnTestProxy, 88) + m_btnTestProxy.IconWidth() : 0;
		const int secondaryWidth = running ? stopWidth : testWidth;
		m_launchPanel.SetActionWidth(actionWidth + (secondaryWidth ? secondaryWidth + UiTheme::ScaleForWindow(m_hWnd, 10) : 0));
		const int panelHeight = m_launchPanel.PreferredHeight(rcClient.Width() - margin * 2);
		CRect panel(margin, top, rcClient.right - margin, top + panelHeight);
		m_launchPanel.MoveWindow(&panel);
		const int actionHeight = UiTheme::ScaleForWindow(m_hWnd, 34);
		CRect slot = m_launchPanel.ActionSlot(actionWidth, actionHeight);
		if (m_btnSelectApp.GetSafeHwnd())
			m_btnSelectApp.MoveWindow(panel.left + slot.left, panel.top + slot.top, actionWidth, actionHeight);
		if (m_btnStopProxy.GetSafeHwnd() && g_MainTab && g_MainTab->IsProxyRunning())
		{
			m_btnStopProxy.MoveWindow(panel.left + slot.left - stopWidth - UiTheme::ScaleForWindow(m_hWnd, 10),
				panel.top + slot.top, stopWidth, actionHeight);
		}
		if (m_btnTestProxy.GetSafeHwnd() && testing)
		{
			m_btnTestProxy.MoveWindow(panel.left + slot.left - testWidth - UiTheme::ScaleForWindow(m_hWnd, 10),
				panel.top + slot.top, testWidth, actionHeight);
		}
		top = panel.bottom + UiTheme::ScaleForWindow(m_hWnd, 16);
	}

	// Process section: heading on the left, tools on the right.
	auto compactWidth = [this](CWnd& control, int padding, int minimum) {
		if (!control.GetSafeHwnd()) return UiTheme::ScaleForWindow(m_hWnd, max(padding, minimum));
		CString label; control.GetWindowText(label);
		CClientDC dc(&control);
		CFont* font = control.GetFont();
		CFont* old = font ? dc.SelectObject(font) : NULL;
		const int width = max(UiTheme::ScaleForWindow(m_hWnd, minimum),
			dc.GetTextExtent(label).cx + UiTheme::ScaleForWindow(m_hWnd, padding));
		if (old) dc.SelectObject(old);
		return width;
	};
	const int finderWidth = UiTheme::ScaleForWindow(m_hWnd, 30);
	const int injectWidth = compactWidth(m_btnInject, 20, 72);
	const int terminateWidth = compactWidth(m_btnTerminate, 20, 72);
	const int toolbarWidth = finderWidth + injectWidth + terminateWidth + gap * 2;
	const int headingWidth = compactWidth(m_processToggle, 20, 0);
	const int onlyWidth = compactWidth(m_onlyHooked, 44, 0);
	const int preferredSearchWidth = UiTheme::ScaleForWindow(m_hWnd, 120);
	const int minimumSearchWidth = UiTheme::ScaleForWindow(m_hWnd, 80);
	const int availableSearchWidth = rcClient.Width() - margin * 2 - toolbarWidth - headingWidth - onlyWidth - gap * 3;
	// Shrink the search field before moving the action buttons to another row.
	const BOOL separateRow = availableSearchWidth < minimumSearchWidth;
	const int firstRowSpace = rcClient.Width() - margin * 2 - headingWidth - onlyWidth - gap * 2;
	const int searchWidth = separateRow ? min(preferredSearchWidth, max(minimumSearchWidth, firstRowSpace))
		: min(preferredSearchWidth, availableSearchWidth);

	if (m_processToggle.GetSafeHwnd())
		m_processToggle.MoveWindow(margin, top, headingWidth, buttonHeight);
	if (m_processSearch.GetSafeHwnd())
	{
		m_processSearch.ShowWindow(m_processesExpanded ? SW_SHOW : SW_HIDE);
		m_onlyHooked.ShowWindow(m_processesExpanded ? SW_SHOW : SW_HIDE);
		m_processSearch.MoveWindow(margin + headingWidth + gap, top, searchWidth, buttonHeight);
		m_onlyHooked.MoveWindow(margin + headingWidth + gap * 2 + searchWidth, top, onlyWidth, buttonHeight);
	}
	if (!m_processesExpanded)
		return;
	int left = separateRow ? margin : rcClient.right - margin - toolbarWidth;
	int toolbarTop = top;
	if (separateRow)
		toolbarTop = top + buttonHeight + gap;
	CWnd* buttons[] = { &m_btnWindowFinder, &m_btnInject, &m_btnTerminate };
	const int widths[] = { finderWidth, injectWidth, terminateWidth };
	for (int i = 0; i < _countof(buttons); ++i)
	{
		if (separateRow && left > margin && left + widths[i] > rcClient.right - margin)
		{
			left = margin;
			toolbarTop += buttonHeight + gap;
		}
		if (buttons[i]->GetSafeHwnd()) buttons[i]->MoveWindow(left, toolbarTop, widths[i], buttonHeight);
		left += widths[i] + gap;
	}
	const int listTop = toolbarTop + buttonHeight + gap + UiTheme::ScaleForWindow(m_hWnd, 2);

 if (m_filterEmpty.GetSafeHwnd()) m_filterEmpty.SetWindowPos(&wndTop, margin + gap, listTop + buttonHeight + gap,
  max(0, rcClient.Width() - margin * 2 - gap * 2), buttonHeight, SWP_NOACTIVATE);

	if (m_ListCtrl.GetSafeHwnd())
	{
		CRect rc(margin, listTop, rcClient.right - margin, max(listTop, rcClient.bottom - margin));
		m_ListCtrl.MoveWindow(&rc);
		int pathWidth = rc.Width() - UiTheme::ScaleForWindow(m_hWnd, 445);
		if (pathWidth > UiTheme::ScaleForWindow(m_hWnd, 140)) m_ListCtrl.SetColumnWidth(3, pathWidth);
	}
}

void CPage3::OnProcessSelectionChanged(NMHDR*, LRESULT* result)
{
	if (m_applyingProcesses) { *result = 0; return; }
	if (m_ListCtrl.GetSelectedCount() > 0 && !m_btnWindowFinder.IsTracking()) RestoreProcessPageSubtitle();
	if (m_btnTerminate.GetSafeHwnd())
		m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
	*result = 0;
}

void CPage3::OnBnClickedTerminateProcess()
{
	if (m_terminating || m_applyingProcesses) return;
	CancelLaunchSelection();
	struct Target { DWORD pid; CString name; HANDLE handle; DWORD error; };
	std::vector<Target> targets;
	struct Cleanup
	{
		std::vector<Target>& targets;
		BOOL& busy;
		CWnd& button;
		CListCtrl& list;
		Cleanup(std::vector<Target>& t, BOOL& b, CWnd& c, CListCtrl& l)
			: targets(t), busy(b), button(c), list(l) { busy = TRUE; button.EnableWindow(FALSE); }
		~Cleanup() { for (size_t i = 0; i < targets.size(); ++i)
			if (targets[i].handle) CloseHandle(targets[i].handle);
			busy = FALSE; button.EnableWindow(list.GetSelectedCount() > 0); }
	} cleanup(targets, m_terminating, m_btnTerminate, m_ListCtrl);
	POSITION position = m_ListCtrl.GetFirstSelectedItemPosition();
	while (position)
	{
		const int item = m_ListCtrl.GetNextSelectedItem(position);
		const DWORD pid = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		std::map<DWORD, _myPROCESSINFO>::const_iterator it = m_processSortData.find(pid);
		if (it == m_processSortData.end()) continue;
		Target target = { pid, CString(it->second.proname), NULL, ERROR_SUCCESS };
		targets.push_back(target);
		Target& stored = targets.back();
		stored.handle = ProcessActions::OpenForTermination(pid,
			it->second.hasStartTime ? it->second.startTimeValue : 0);
		if (!stored.handle) stored.error = GetLastError();
	}
	if (targets.empty()) return;
	CString names;
	for (size_t i = 0; i < targets.size() && i < 10; ++i)
	{
		CString line;
		line.Format(_T("%s (PID %lu)\r\n"), static_cast<LPCTSTR>(targets[i].name), targets[i].pid);
		names += line;
	}
	if (targets.size() > 10) names += _T("...\r\n");
	if (MessageBox(Localization::Format(_T("page3.end_confirm"),
		static_cast<int>(targets.size()), static_cast<LPCTSTR>(names)),
		Localization::Get(_T("action.end_process")), MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES)
		return;
	int succeeded = 0, failed = 0;
	CString errors;
	for (size_t i = 0; i < targets.size(); ++i)
	{
		Target& target = targets[i];
		if (target.handle)
		{
			if (WaitForSingleObject(target.handle, 0) == WAIT_OBJECT_0 || TerminateProcess(target.handle, 1))
			{ ++succeeded; continue; }
			target.error = GetLastError();
		}
		++failed;
		if (failed <= 10) errors += Localization::Format(_T("page3.end_error"),
			static_cast<LPCTSTR>(target.name), target.pid, target.error);
	}
	CString summary = Localization::Format(_T("page3.end_summary"), succeeded, failed);
	if (failed) MessageBox(summary + _T("\r\n\r\n") + errors,
		Localization::Get(_T("action.end_process")), MB_OK | MB_ICONWARNING);
	else if (g_MainTab) g_MainTab->ShowTransientStatus(summary, CStatusLabel::TONE_SUCCESS);
	UpdatePslist(FALSE);
}

void CPage3::ReloadRecentApplications(BOOL force)
{
	if (m_recentLaunching) return;
	// Mirrors the shared cache protocol used by the proxy page: the cache owns
	// background loading; this page only clones what is ready to show.
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	const CString profile = running ? g_MainTab->GetRunningProfileName() :
		(settings ? settings->GetSelectedProfileName() : CString());
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() :
		(settings ? settings->GetSelectedRecentProfileId() : CString());
	if (m_launchPanel.IsInteracting() && identity == m_recentProfileId) return;
	BOOL changed = force || identity != m_recentProfileId;
	if (identity != m_recentProfileId)
	{
		RecentApplications::ReleaseIcons(m_recentEntries);
		m_recentEntries.clear();
		if (m_recentLoad) { m_recentLoad->Release(); m_recentLoad = NULL; }
		m_recentProfileId = identity;
		m_recentConsumed = TRUE;
		m_recentReadFailed = FALSE;
	}
	if (!identity.IsEmpty())
	{
		RecentApplications::Load* latest = RecentApplications::AcquireLoad(profile, RecentApplications::DefaultPath(), identity);
		if (latest != m_recentLoad)
		{
			RecentApplications::Load* ready = RecentApplications::AcquireReadyLoad(profile, RecentApplications::DefaultPath(), identity);
			if (ready)
			{
				RecentApplications::ReleaseIcons(m_recentEntries);
				m_recentEntries.clear();
				RecentApplications::Clone(ready->entries, m_recentEntries);
				ready->Release();
			}
			if (m_recentLoad) m_recentLoad->Release();
			m_recentLoad = latest;
			m_recentConsumed = FALSE;
			changed = TRUE;
		}
		else latest->Release();
		EnterCriticalSection(&m_recentLoad->lock);
		const BOOL done = m_recentLoad->done;
		LeaveCriticalSection(&m_recentLoad->lock);
		if (done && !m_recentConsumed)
		{
			m_recentReadFailed = !m_recentLoad->succeeded;
			if (!m_recentReadFailed)
			{
				RecentApplications::ReleaseIcons(m_recentEntries);
				m_recentEntries.clear();
				RecentApplications::Clone(m_recentLoad->entries, m_recentEntries);
			}
			m_recentConsumed = TRUE;
			changed = TRUE;
		}
	}
	if (!changed) return;

	// The picker and Home receive the same user-defined order from the cache.
	std::vector<CLaunchPanel::Tile> tiles;
	for (size_t i = 0; i < m_recentEntries.size(); ++i)
	{
		CLaunchPanel::Tile tile;
		tile.id = m_recentEntries[i].id;
		tile.icon = m_recentEntries[i].app.icon;
		tile.name = m_recentEntries[i].app.name;
		tile.tip = RecentApplications::Description(m_recentEntries[i]);
		tile.elevated = m_recentEntries[i].elevated;
		tile.pinned = m_recentEntries[i].pinned;
		tile.available = m_recentEntries[i].available;
		tile.packaged = m_recentEntries[i].app.IsPackaged();
		tiles.push_back(tile);
	}
	const int oldPanelHeight = m_launchPanel.PreferredHeight();
	m_launchPanel.SetTiles(tiles);
	if (oldPanelHeight != m_launchPanel.PreferredHeight())
		LayoutProcessPage();
}

BOOL CPage3::HasConfiguredProxy() const
{
	return g_MainTab && g_MainTab->GetPage1() && g_MainTab->GetPage1()->m_cfgls.GetCount() > 0;
}

LRESULT CPage3::OnLaunchPanelEdit(WPARAM, LPARAM parameter)
{
	const CLaunchPanel::Edit edit = *reinterpret_cast<const CLaunchPanel::Edit*>(parameter);
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || m_recentLaunching) return 0;
	const BOOL running = g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() : settings->GetSelectedRecentProfileId();
	if (identity.IsEmpty() || identity != m_recentProfileId) { RefreshLaunchPanel(); return 0; }
	RecentApplications::Store store(profile, RecentApplications::DefaultPath(), identity);
	const BOOL saved = edit.remove ? store.Remove(edit.id) : store.MoveTo(edit.id, edit.targetId);
	if (!saved) MessageBox(Localization::Get(L"recent.write_failed"), Localization::Get(L"recent.title"), MB_OK | MB_ICONWARNING);
	ReloadRecentApplications(TRUE);
	settings->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
	return saved;
}

LRESULT CPage3::OnLaunchPanelShortcut(WPARAM, LPARAM parameter)
{
	const CString id = *reinterpret_cast<const CString*>(parameter);
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || m_recentLaunching) return 0;
	const BOOL running = g_MainTab->IsProxyRunning();
	const CString profile = running ? g_MainTab->GetRunningProfileName() : settings->GetSelectedProfileName();
	const CString identity = running ? g_MainTab->GetRunningRecentProfileId() : settings->GetSelectedRecentProfileId();
	if (profile.IsEmpty() || identity.IsEmpty() || identity != m_recentProfileId) return 0;
	size_t index = 0;
	while (index < m_recentEntries.size() && m_recentEntries[index].id != id) ++index;
	if (index == m_recentEntries.size()) return 0;
	RecentApplications::Entry entry = m_recentEntries[index]; entry.app.icon = NULL;
	m_recentLaunching = TRUE;
	struct Reset { BOOL& value; ~Reset() { value = FALSE; } } reset = { m_recentLaunching };
	auto stillCurrent = [this, settings, running, profile, identity]() -> BOOL {
		if (running != g_MainTab->IsProxyRunning()) return FALSE;
		return identity == m_recentProfileId && (running ?
			(profile == g_MainTab->GetRunningProfileName() && identity == g_MainTab->GetRunningRecentProfileId()) :
			(profile == settings->GetSelectedProfileName() && identity == settings->GetSelectedRecentProfileId()));
	};
	if (settings->GetSelectedProfileName() == profile && settings->HasUnsavedProfileChanges())
	{
		if (MessageBox(Localization::Get(L"shortcut.save_profile"), Localization::Get(L"shortcut.title"),
			MB_OKCANCEL | MB_ICONQUESTION) != IDOK || !stillCurrent() ||
			settings->GetSelectedProfileName() != profile || !settings->SavePendingProfile()) return 0;
	}
	if (LaunchShortcut::PromptCreate(this, profile, entry, stillCurrent))
		g_MainTab->ShowTransientStatus(Localization::Get(L"shortcut.created"), CStatusLabel::TONE_SUCCESS);
	return 0;
}

void CPage3::RefreshLaunchPanel()
{
	if (!m_launchPanel.GetSafeHwnd()) return;
	const int oldPanelHeight = m_launchPanel.PreferredHeight();
	const BOOL running = g_MainTab && g_MainTab->IsProxyRunning();
	const BOOL configured = HasConfiguredProxy();
	ReloadRecentApplications(FALSE);
	CString empty = Localization::Get(!m_recentConsumed ? L"apps.loading_list" :
		(m_recentReadFailed ? L"recent.read_failed" : L"recent.empty"));
	LPCTSTR titleKey = running ? _T("launch.title_ready") : (configured ? _T("launch.title_offline") : _T("launch.title_unconfigured"));
	LPCTSTR bodyKey = running ? _T("launch.body_ready") : (configured ? _T("launch.body_offline") : _T("launch.body_unconfigured"));
	CString body = Localization::Get(bodyKey);
	COLORREF bodyColor = CLR_NONE;
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	const BOOL testAvailable = !running && configured && settings;
	if (!testAvailable) m_showTestStatus = FALSE;
	if (m_showTestStatus)
	{
		CStatusLabel::Tone tone;
		const CString status = settings->GetProxyTestStatus(tone);
		// Editing or switching the profile resets Page1 to a neutral status.
		if (settings->IsProxyTesting() || (tone != CStatusLabel::TONE_NEUTRAL && !status.IsEmpty()))
		{
			body = status;
			bodyColor = tone == CStatusLabel::TONE_SUCCESS ? UiTheme::Success() :
				tone == CStatusLabel::TONE_DANGER ? UiTheme::Danger() :
				tone == CStatusLabel::TONE_WARNING ? RGB(180, 83, 9) :
				tone == CStatusLabel::TONE_INFO ? UiTheme::Accent() : CLR_NONE;
		}
		else if (!settings->IsProxyTesting())
			m_showTestStatus = FALSE;
	}
	m_launchPanel.SetText(Localization::Get(titleKey), body,
		Localization::Get(_T("recent.title")), empty);
	m_launchPanel.SetBodyColor(bodyColor);
	m_launchPanel.SetEnabledState(running);
	m_launchPanel.SetProfileSummary(!running && configured ?
		g_MainTab->GetPage1()->GetSelectedProfileSummary() : CString());
	if (m_btnStopProxy.GetSafeHwnd())
		m_btnStopProxy.ShowWindow(running ? SW_SHOW : SW_HIDE);
	BOOL relayout = FALSE;
	if (m_btnTestProxy.GetSafeHwnd())
	{
		const BOOL wasVisible = m_btnTestProxy.IsWindowVisible();
		m_btnTestProxy.ShowWindow(testAvailable ? SW_SHOW : SW_HIDE);
		const CString testText = Localization::Get(testAvailable && settings->IsProxyTesting()
			? _T("launch.action_cancel_test") : _T("launch.action_test"));
		CString currentTest;
		m_btnTestProxy.GetWindowText(currentTest);
		if (currentTest != testText) { m_btnTestProxy.SetWindowText(testText); relayout = TRUE; }
		if (wasVisible != testAvailable) relayout = TRUE;
	}

	// One action button whose meaning follows the state of the proxy.
	// Beside the header that names the profile, short verbs are enough.
	LPCTSTR actionKey = running ? _T("apps.select") : (configured ? _T("launch.action_enable") : _T("launch.goto_proxy"));
	m_btnSelectApp.SetIcon(!running && configured ? CModernButton::ICON_POWER : CModernButton::ICON_NONE);
	const CString actionText = Localization::Get(actionKey);
	CString current;
	m_btnSelectApp.GetWindowText(current);
	if (current != actionText)
	{
		m_btnSelectApp.SetWindowText(actionText);
		LayoutProcessPage();
	}
	else if (relayout || oldPanelHeight != m_launchPanel.PreferredHeight())
		LayoutProcessPage();
}

void CPage3::OnBnClickedTestProxy()
{
	CPage1* settings = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!settings || g_MainTab->IsProxyRunning()) return;
	// Same test as the proxy page: it uses the selected profile, including
	// unsaved edits, and a second click cancels a running test.
	settings->OnBnClickedTestproxy();
	m_showTestStatus = TRUE;
	RefreshLaunchPanel();
}

void CPage3::OnBnClickedStopProxy()
{
	if (g_MainTab && g_MainTab->GetPage1())
		g_MainTab->GetPage1()->OnBnClickedCancel();
}

void CPage3::OnBnClickedProcessToggle()
{
	SetProcessesExpanded(!m_processesExpanded);
}

void CPage3::SetProcessesExpanded(BOOL expanded)
{
	m_processesExpanded = expanded;
	if (expanded) ReadProcessFilter();
	// Prepare geometry and rows while hidden. Showing the template rectangle
	// first briefly covers the recent-app tiles on the first expansion.
	const BOOL freezeRedraw = IsWindowVisible();
	if (freezeRedraw) SetRedraw(FALSE);
	if (!expanded) { CancelLaunchSelection(); CancelProcessRefresh(); }
	RestoreProcessPageSubtitle();
	if (m_processToggle.GetSafeHwnd())
		m_processToggle.SetWindowText(Localization::Get(expanded ? _T("launch.processes_hide") : _T("launch.processes_show")));
	LayoutProcessPage();
	const int show = expanded ? SW_SHOWNA : SW_HIDE;
	m_ListCtrl.ShowWindow(show);
	m_btnWindowFinder.ShowWindow(show);
	m_btnInject.ShowWindow(show);
	m_btnTerminate.ShowWindow(show);
	m_processSearch.ShowWindow(show); m_onlyHooked.ShowWindow(show);
	m_filterEmpty.ShowWindow(SW_HIDE);
	if (freezeRedraw)
	{
		SetRedraw(TRUE);
		RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
	}
	// WM_SETREDRAW(FALSE) temporarily removes WS_VISIBLE from this page.
	// Request the initial snapshot only after restoring the page's visibility.
	if (expanded) UpdatePslist(TRUE);
	PublishProcessAccessibility(false);
}

LRESULT CPage3::OnLaunchPanelProfile(WPARAM, LPARAM)
{
	if (g_MainTab && !g_MainTab->IsProxyRunning() && !m_recentLaunching)
	{
		g_MainTab->SelectPage(CMainTab::PAGE_PROXY);
		g_MainTab->GetPage1()->m_cfgls.SetFocus();
	}
	return 0;
}

LRESULT CPage3::OnLaunchPanelTile(WPARAM index, LPARAM mode)
{
	if (m_recentLaunching || !g_MainTab || index >= m_recentEntries.size()) return 0;
	RecentApplications::Entry entry = m_recentEntries[index];
	// Change only the launch copy. Remember() commits this preference after a
	// successful launch, retaining the tile's identity, pin and position.
	if (mode == CLaunchPanel::LAUNCH_NORMAL) entry.elevated = FALSE;
	else if (mode == CLaunchPanel::LAUNCH_ADMIN && !entry.app.IsPackaged()) entry.elevated = TRUE;
	m_recentLaunching = TRUE;
	struct Reset {
		BOOL& flag; CLaunchPanel& panel;
		~Reset() { flag = FALSE; panel.SetBusyTile(-1); }
	} reset = { m_recentLaunching, m_launchPanel };
	if (!g_MainTab->IsProxyRunning())
	{
		CPage1* settings = g_MainTab->GetPage1();
		const CString profile = settings ? settings->GetSelectedProfileName() : CString();
		if (profile.IsEmpty() || entry.profileId != settings->GetSelectedRecentProfileId())
		{
			g_MainTab->ShowTransientStatus(Localization::Get(L"launch.profile_changed"), CStatusLabel::TONE_NEUTRAL);
			return 0;
		}
		CString prompt = Localization::Format(L"launch.confirm_start_app",
			static_cast<LPCTSTR>(profile), static_cast<LPCTSTR>(entry.app.name));
		if (settings->HasUnsavedProfileChanges()) prompt += L"\r\n\r\n" + Localization::Get(L"launch.confirm_draft");
		if (MessageBox(prompt, Localization::Get(L"launch.confirm_title"), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES) return 0;
		// A modal confirmation can pump messages: never silently use a different profile.
		if (profile != settings->GetSelectedProfileName() || entry.profileId != settings->GetSelectedRecentProfileId())
		{
			g_MainTab->ShowTransientStatus(Localization::Get(L"launch.profile_changed"), CStatusLabel::TONE_NEUTRAL);
			return 0;
		}
		m_launchPanel.SetBusyTile(static_cast<int>(index));
		InstalledApplications::Application target;
		if (!RecentApplications::Resolve(entry, target))
		{
			MessageBox(Localization::Get(L"recent.unavailable"), Localization::Get(L"recent.title"), MB_OK | MB_ICONWARNING);
			return 0;
		}
		if (!g_MainTab->IsProxyRunning() && !settings->StartProxy(TRUE)) return 0;
	}
	m_launchPanel.SetBusyTile(static_cast<int>(index));
	LaunchRecentApplication(entry); // Revalidates the running identity and application target.
	return 0;
}

LRESULT CPage3::OnRecentApplicationsChanged(WPARAM, LPARAM)
{
	ReloadRecentApplications(TRUE);
	return 0;
}

void CPage3::OnBnClickedSelectApp()
{
	if (!g_MainTab || !g_MainTab->IsProxyRunning())
	{
		// Not running: start the configured proxy, or lead the user to configure one.
		if (HasConfiguredProxy())
			g_MainTab->GetPage1()->OnBnClickedOk();
		else if (g_MainTab)
			g_MainTab->SelectPage(CMainTab::PAGE_PROXY);
		return;
	}
	CApplicationPicker picker(this);
	if (picker.DoModal() != IDOK) return;
	if (!picker.m_selectedRecent.id.IsEmpty())
	{
		LaunchRecentApplication(picker.m_selectedRecent);
		return;
	}
	const InstalledApplications::Application& app = picker.m_selectedApplication;
	ShowApplicationLaunchResult(app.name, LaunchInteractiveApplication(app));
}

AppLaunchResult CPage3::LaunchInteractiveApplication(const InstalledApplications::Application& app,
	AppLaunchElevationMode elevationMode, const RecentApplications::Entry* saved)
{
	m_launchInjectionError = ERROR_SUCCESS;
	if (!g_MainTab || !g_MainTab->IsProxyRunning()) return APP_LAUNCH_CREATE_PROCESS_FAILED;
	const CString runningProfile = g_MainTab->GetRunningProfileName();
	const CString runningIdentity = g_MainTab->GetRunningRecentProfileId();
	RecentApplications::Entry entry = saved ? *saved : RecentApplications::FromApplication(app,
		elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN);
	InstalledApplications::Application resolved;
	if (!RecentApplications::Resolve(entry, resolved)) return APP_LAUNCH_INVALID_TARGET;
	AutomationOptions shortcutOptions;
	InstalledApplications::Application original;
	const LaunchShortcut::DecodeResult shortcutState = LaunchShortcut::Decode(resolved, original, shortcutOptions);
	if (shortcutState == LaunchShortcut::Invalid) return APP_LAUNCH_SHORTCUT_INVALID;
	if (shortcutState == LaunchShortcut::Decoded)
	{
		if (shortcutOptions.elevated) elevationMode = APP_LAUNCH_ELEVATION_FORCE_ADMIN;
		shortcutOptions.elevated = elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN;
		if (shortcutOptions.profileName.CompareNoCase(runningProfile) != 0)
		{
			const int answer = LaunchShortcut::ChooseProfile(GetSafeHwnd(), shortcutOptions.profileName, runningProfile);
			if (answer == IDCANCEL) return APP_LAUNCH_CANCELLED;
			if (answer == IDYES)
			{
				shortcutOptions.shortcut = TRUE;
				return LaunchShortcut::Start(shortcutOptions) ? APP_LAUNCH_FORWARDED : APP_LAUNCH_CREATE_PROCESS_FAILED;
			}
			if (!g_MainTab->IsProxyRunning() || runningIdentity != g_MainTab->GetRunningRecentProfileId()) return APP_LAUNCH_CANCELLED;
		}
		resolved = original;
		// Do not remember a wrapper or its source .lnk: future launches must target the app.
		entry = RecentApplications::FromApplication(resolved, elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN);
	}
	const CString name = entry.app.name;
	entry.app = resolved;
	entry.app.icon = NULL;
	if (entry.app.name.IsEmpty()) entry.app.name = name;
	std::vector<CString> arguments;
	const AppLaunchResult result = resolved.IsPackaged() ?
		LaunchPackagedAppById(resolved.aumid, resolved.arguments) :
		LaunchAndProxyApp(resolved.path, arguments, TRUE, elevationMode, resolved.arguments, resolved.workingDirectory);
	if (result == APP_LAUNCH_SUCCESS)
	{
		if (!runningIdentity.IsEmpty() && !RecentApplications::Store(runningProfile, RecentApplications::DefaultPath(), runningIdentity).Remember(entry))
		{
			CString text;
			text.Format(L"Failed to save recently launched application: error %lu.\r\n", GetLastError());
			g_MainTab->AddLogText(0, text);
		}
		g_MainTab->GetPage1()->PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
		PostMessage(WM_RECENT_APPLICATIONS_CHANGED);
	}
	return result;
}

void CPage3::LaunchRecentApplication(const RecentApplications::Entry& entry)
{
	if (!g_MainTab || !g_MainTab->IsProxyRunning()) return;
	if (entry.profileId != g_MainTab->GetRunningRecentProfileId()) return;
	const AppLaunchResult result = LaunchInteractiveApplication(entry.app,
		entry.elevated ? APP_LAUNCH_ELEVATION_FORCE_ADMIN : APP_LAUNCH_ELEVATION_AUTO, &entry);
	if (result == APP_LAUNCH_INVALID_TARGET)
	{
		MessageBox(Localization::Get(L"recent.unavailable"), Localization::Get(L"recent.title"), MB_OK | MB_ICONWARNING);
		return;
	}
	ShowApplicationLaunchResult(entry.app.name, result);
}

CString CPage3::InjectionFailureMessage() const
{
	CString message = Localization::Get(L"dialog.drop_inject_failed");
	if (m_launchInjectionError)
	{
		WCHAR description[512] = {};
		FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
			NULL, m_launchInjectionError, 0, description, _countof(description), NULL);
		CString detail(description);
		detail.Trim();
		message += L"\r\n\r\n";
		message += Localization::Format(L"dialog.injection_error_detail", m_launchInjectionError,
			m_launchInjectionError, static_cast<LPCTSTR>(detail));
	}
	return message;
}

void CPage3::ShowApplicationLaunchResult(const CString& name, AppLaunchResult result)
{
	if (result == APP_LAUNCH_POLICY_BLOCKED)
	{
		MessageBox(Localization::Format(L"dialog.launch_policy_blocked", static_cast<LPCTSTR>(name)),
			Localization::Get(L"dialog.launch_policy_title"), MB_OK | MB_ICONWARNING);
		return;
	}
	if (result == APP_LAUNCH_CANCELLED || result == APP_LAUNCH_FORWARDED) return;
	if (result == APP_LAUNCH_SUCCESS)
	{
		g_MainTab->ShowTransientStatus(Localization::Format(_T("dialog.started_proxy"),
			static_cast<LPCTSTR>(name)), CStatusLabel::TONE_SUCCESS);
		return;
	}
	LPCTSTR messageKey = _T("dialog.drop_launch_failed");
	if (result == APP_LAUNCH_INVALID_TARGET) messageKey = _T("dialog.drop_invalid");
	else if (result == APP_LAUNCH_SHORTCUT_INVALID) messageKey = L"shortcut.recursive";
	else if (result == APP_LAUNCH_UAC_CANCELLED) messageKey = _T("dialog.drop_uac_cancelled");
	else if (result == APP_LAUNCH_ELEVATED_HELPER_FAILED) messageKey = _T("dialog.drop_elevated_failed");
	else if (result == APP_LAUNCH_INJECTION_FAILED)
		messageKey = _T("dialog.drop_inject_failed");
	else if (result == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
		messageKey = _T("apps.packaged_injection_failed");
	MessageBox(result == APP_LAUNCH_INJECTION_FAILED ? InjectionFailureMessage() : Localization::Get(messageKey),
		Localization::Get(_T("dialog.drop_failed_title")), MB_OK | MB_ICONERROR);
}

static BOOL ResolveWindowFinderTarget(
	HWND targetWindow,
	DWORD& processId,
	HWND& highlightWindow)
{
	processId = 0;
	highlightWindow = NULL;
	if (!targetWindow || !::IsWindow(targetWindow))
		return FALSE;

	::GetWindowThreadProcessId(targetWindow, &processId);
	if (processId <= 4 || processId == ::GetCurrentProcessId())
		return FALSE;

	highlightWindow = ::GetAncestor(targetWindow, GA_ROOT);
	if (!highlightWindow)
		highlightWindow = targetWindow;
	if (highlightWindow == ::GetDesktopWindow() ||
		highlightWindow == ::GetShellWindow())
	{
		return FALSE;
	}

	TCHAR className[64] = { 0 };
	::GetClassName(highlightWindow, className, _countof(className));
	if (_tcsicmp(className, _T("Shell_TrayWnd")) == 0 ||
		_tcsicmp(className, _T("Progman")) == 0 ||
		_tcsicmp(className, _T("WorkerW")) == 0)
	{
		return FALSE;
	}
	return TRUE;
}

void CPage3::ClearWindowFinderHighlight()
{
	m_finderOverlay.HideOverlay();
	m_finderTargetWindow = NULL;
}

void CPage3::UpdateWindowFinderHighlight(HWND targetWindow)
{
	DWORD processId = 0;
	HWND highlightWindow = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, processId, highlightWindow))
	{
		ClearWindowFinderHighlight();
		return;
	}

	m_finderTargetWindow = targetWindow;
	if (!m_finderOverlay.ShowForWindow(highlightWindow, this))
		ClearWindowFinderHighlight();
}

BOOL CPage3::SelectProcessByPid(DWORD processId)
{
	if (!m_processesExpanded) SetProcessesExpanded(TRUE);
	std::vector<DWORD> processIds;
	if (processId)
		processIds.push_back(processId);
	return SelectProcessesByPid(processIds);
}

BOOL CPage3::IsBrowserCandidateHooked(const BrowserLaunchWatch::Identity& identity) const
{
	HookProcessIdentityInfo record = {};
	return m_processRegistry && m_processRegistry->Get(identity.pid, identity.time, &record) &&
		record.hookState == PROCESS_HOOK_STATE_SUCCEEDED;
}

static std::vector<BrowserLaunchWatch::Node> ReadBrowserNodes(
	const ProxyProcessIdentity::Snapshot& snapshot, const std::wstring& path, DWORD sessionId,
	unsigned* unreadable = NULL)
{
	std::vector<BrowserLaunchWatch::Node> nodes;
	if (unreadable) *unreadable = 0;
	if (!snapshot.complete) return nodes;
	const std::wstring name = path.substr(path.find_last_of(L"\\/") + 1);
	const BOOL modern = IsVistaOrLater();
	ProcessImagePath::Resolver resolver;
	if (modern) resolver.Refresh();
	for (const auto& process : snapshot.processes)
	{
		if (!process.creationTime || process.sessionId != sessionId || _wcsicmp(process.name.c_str(), name.c_str())) continue;
		std::wstring actualPath;
		if (modern)
		{
			if (!ProcessImagePath::Query(process.pid, actualPath))
			{
				if (unreadable) ++*unreadable;
				continue;
			}
			actualPath = resolver.Convert(actualPath);
		}
		else
		{
			ProcessCommandLine::Handle handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process.pid));
			TCHAR buffer[MAX_PATH] = {};
			if (!handle.value || !ProcessCommandLine::SameLifetime(handle.value, process.creationTime) ||
				!GetProcessFullPath(handle.value, buffer, _countof(buffer)))
			{
				if (unreadable) ++*unreadable;
				continue;
			}
			actualPath = buffer;
		}
		if (_wcsicmp(actualPath.c_str(), path.c_str())) continue;
		std::wstring commandLine;
		const auto role = ProcessCommandLine::Query(process.pid, process.creationTime, commandLine) ?
			BrowserLaunchWatch::Classify(commandLine) : BrowserLaunchWatch::Unknown;
		nodes.push_back({ {process.pid, process.creationTime}, process.parentPid, process.sessionId, actualPath, role });
	}
	// Path queries use a PID. Discard exited/reused identities after enrichment.
	ProxyProcessIdentity::Snapshot after;
	ProxyProcessIdentity::QuerySnapshot(after);
	nodes.erase(std::remove_if(nodes.begin(), nodes.end(), [&](const BrowserLaunchWatch::Node& node) {
		return !BrowserLaunchWatch::Matches(after, node.identity);
	}), nodes.end());
	return nodes;
}

BrowserLaunchWatch::Observation CPage3::CaptureBrowserCandidates(LPCTSTR path, BOOL shellLaunch)
{
	BrowserLaunchWatch::Observation observation;
	if (!BrowserLaunchWatch::Supported(path) || !m_processRegistry ||
		(theApp.GetAutomationOptions().enabled && !shellLaunch) || !g_MainTab || !g_MainTab->IsProxyRunning()) return observation;
	TCHAR fullPath[MAX_PATH];
	const DWORD length = GetFullPathName(path, _countof(fullPath), fullPath, NULL);
	if (!length || length >= _countof(fullPath)) return observation;
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot))
	{
		g_MainTab->AddLogText(0, Localization::Get(_T("browser_reuse.log_scan_failed")));
		return observation;
	}
	bool foundSession = false;
	for (const auto& process : snapshot.processes)
	{
		if (process.pid != GetCurrentProcessId()) continue;
		observation.sessionId = process.sessionId;
		foundSession = true;
		break;
	}
	if (!foundSession) return observation;
	observation.path = fullPath;
	// Keep already-hooked roots too: their existing/restarted network service may not be hooked.
	unsigned unreadable = 0;
	for (const auto& instance : BrowserLaunchWatch::Instances(ReadBrowserNodes(snapshot, observation.path, observation.sessionId, &unreadable)))
		observation.candidates.push_back(instance.main.identity);
	g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_candidates"),
		fullPath, static_cast<unsigned>(observation.candidates.size()), unreadable));
	return observation;
}

void CPage3::WatchBrowserLaunch(BrowserLaunchWatch::Observation observation,
	DWORD pid, ULONGLONG time, DWORD started)
{
	if (!pid || !time || observation.candidates.empty()) return;
	observation.launched = { pid, time };
	observation.started = started;
	m_browserLaunches.push_back(observation);
	SetTimer(TIMER_BROWSER_LAUNCH, 250, NULL);
}

void CPage3::CheckBrowserLaunches()
{
	if (m_showingBrowserWarning) return;
	if (!g_MainTab || !g_MainTab->IsProxyRunning())
	{
		ClearBrowserNotifications();
		KillTimer(TIMER_BROWSER_LAUNCH);
		return;
	}
	if (!m_browserLaunches.empty())
	{
		ProxyProcessIdentity::Snapshot snapshot;
		ProxyProcessIdentity::QuerySnapshot(snapshot);
		const auto hooked = [this](const BrowserLaunchWatch::Identity& identity) { return IsBrowserCandidateHooked(identity); };
		for (size_t index = 0; index < m_browserLaunches.size();)
		{
			std::vector<BrowserLaunchWatch::Identity> candidates;
			const auto result = BrowserLaunchWatch::Evaluate(m_browserLaunches[index], GetTickCount(), snapshot, candidates);
			if (result == BrowserLaunchWatch::Pending) { ++index; continue; }
			auto observation = m_browserLaunches[index];
			m_browserLaunches.erase(m_browserLaunches.begin() + index);
			if (result != BrowserLaunchWatch::Suggest)
			{
				g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_discarded"), observation.path.c_str()));
				continue;
			}
			const auto instances = BrowserLaunchWatch::IncompleteInstances(
				ReadBrowserNodes(snapshot, observation.path, observation.sessionId), candidates, hooked);
			if (instances.empty())
			{
				g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_resolved"), observation.path.c_str()));
				continue;
			}
			g_MainTab->AddLogText(0, Localization::Format(_T("browser_reuse.log_risk"), observation.path.c_str()));
			observation.candidates.clear();
			for (const auto& instance : instances) observation.candidates.push_back(instance.main.identity);
			// Merge repeated launches into the same still-visible notification only
			// when the browser lifetime is shared. A restarted browser is a new event.
			bool merged = false;
			for (auto& notice : m_browserNotifications)
			{
				if (notice.sessionId != observation.sessionId || _wcsicmp(notice.path.c_str(), observation.path.c_str())) continue;
				bool overlap = false;
				for (const auto& a : notice.candidates)
					for (const auto& b : observation.candidates) overlap |= a.pid == b.pid && a.time == b.time;
				if (!overlap) continue;
				for (const auto& identity : observation.candidates)
				{
					const auto found = std::find_if(notice.candidates.begin(), notice.candidates.end(),
						[&](const BrowserLaunchWatch::Identity& old) { return old.pid == identity.pid && old.time == identity.time; });
					if (found == notice.candidates.end()) notice.candidates.push_back(identity);
				}
				merged = true;
				break;
			}
			if (!merged) m_browserNotifications.push_back(observation);
		}
	}
	if (!m_browserNotificationActive && !m_browserNotifications.empty())
	{
		const auto& notice = m_browserNotifications.front();
		const CString name(notice.path.substr(notice.path.find_last_of(L"\\/") + 1).c_str());
		m_browserNotificationActive = TRUE;
		CProxyLaneDlg* owner = static_cast<CProxyLaneDlg*>(GetTopLevelParent());
		if (!owner || !owner->ShowBrowserNotification(name)) DismissBrowserNotification();
	}
	// Waiting for a notification click/timeout does not poll system processes.
	if (m_browserLaunches.empty() && (m_browserNotificationActive || m_browserNotifications.empty()))
		KillTimer(TIMER_BROWSER_LAUNCH);
}

void CPage3::DismissBrowserNotification()
{
	if (!m_browserNotificationActive) return;
	m_browserNotificationActive = FALSE;
	if (!m_browserNotifications.empty()) m_browserNotifications.erase(m_browserNotifications.begin());
	if (!m_browserNotifications.empty()) SetTimer(TIMER_BROWSER_LAUNCH, 250, NULL);
}

void CPage3::ClearBrowserNotifications()
{
	m_pendingBrowserSelection.clear();
	const BOOL active = m_browserNotificationActive;
	m_browserNotificationActive = FALSE;
	m_browserNotifications.clear();
	m_browserLaunches.clear();
	if (active)
	{
		CProxyLaneDlg* owner = static_cast<CProxyLaneDlg*>(GetTopLevelParent());
		if (owner) owner->HideBrowserNotification();
	}
}

void CPage3::OpenBrowserNotification()
{
	if (!m_browserNotificationActive || m_browserNotifications.empty()) return;
	const auto observation = m_browserNotifications.front();
	DismissBrowserNotification();
	static_cast<CProxyLaneDlg*>(GetTopLevelParent())->HideBrowserNotification();
	CWnd* owner = GetTopLevelParent();
	if (!owner || !owner->IsWindowEnabled() || m_showingBrowserWarning || m_terminating ||
		m_btnWindowFinder.IsTracking() || !g_MainTab || !g_MainTab->IsProxyRunning()) return;
	ProxyProcessIdentity::Snapshot snapshot;
	ProxyProcessIdentity::QuerySnapshot(snapshot);
	if (!snapshot.complete)
	{
		MessageBox(Localization::Get(_T("browser_reuse.check_failed")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONINFORMATION);
		return;
	}
	const auto hooked = [this](const BrowserLaunchWatch::Identity& identity) { return IsBrowserCandidateHooked(identity); };
	const auto candidates = observation.candidates;
	const auto nodes = ReadBrowserNodes(snapshot, observation.path, observation.sessionId);
	const auto instances = BrowserLaunchWatch::IncompleteInstances(nodes, candidates, hooked);
	if (instances.empty())
	{
		MessageBox(Localization::Get(_T("browser_reuse.resolved")),
			Localization::Get(_T("browser_reuse.title")), MB_OK | MB_ICONINFORMATION);
		return;
	}
	CString details;
	const CString name(observation.path.substr(observation.path.find_last_of(L"\\/") + 1).c_str());
	const auto append = [&](const BrowserLaunchWatch::Identity& identity, LPCTSTR role, bool child) {
		if (child) details += _T("   ");
		details += Localization::Format(_T("browser_reuse.process"), static_cast<LPCTSTR>(name),
			identity.pid, static_cast<LPCTSTR>(Localization::Get(role)), static_cast<LPCTSTR>(Localization::Get(hooked(identity) ?
				_T("browser_reuse.hooked") : _T("browser_reuse.unhooked"))));
	};
	for (const auto& instance : instances)
	{
		append(instance.main.identity, instance.main.role == BrowserLaunchWatch::Main ?
			_T("browser_reuse.main") : _T("browser_reuse.unknown_root"), false);
		for (const auto& network : instance.networks) append(network, _T("browser_reuse.network"), true);
		if (instance.networks.empty()) details += Localization::Get(_T("browser_reuse.unknown_network"));
		details += _T("\r\n");
	}
	m_showingBrowserWarning = TRUE;
	CBrowserReuseDialog dialog(name, details, owner);
	const INT_PTR choice = dialog.DoModal();
	if (choice == IDC_BROWSER_REUSE_TERMINATE || choice == IDC_BROWSER_REUSE_PROXY)
	{
		// Freeze the scope to the main/network identities actually shown. Do
		// not add new children or another browser instance after the user clicks.
		std::vector<BrowserLaunchWatch::Identity> targets;
		for (const auto& instance : instances)
		{
			targets.push_back(instance.main.identity);
			targets.insert(targets.end(), instance.networks.begin(), instance.networks.end());
		}
		g_MainTab->HideTransientStatus();
		ApplyBrowserProcessAction(name, targets, choice == IDC_BROWSER_REUSE_TERMINATE);
	}
	if (choice == IDOK)
	{
		g_MainTab->HideTransientStatus();
		CancelLaunchSelection();
		g_MainTab->SelectPage(CMainTab::PAGE_APPLICATIONS);
		ProxyProcessIdentity::Snapshot current;
		ProxyProcessIdentity::QuerySnapshot(current);
		const auto remaining = BrowserLaunchWatch::IncompleteInstances(
			ReadBrowserNodes(current, observation.path, observation.sessionId), candidates, hooked);
		for (const auto& instance : remaining)
		{
			std::vector<BrowserLaunchWatch::Identity> related = instance.networks;
			related.push_back(instance.main.identity);
			for (const auto& candidate : related)
				m_pendingBrowserSelection.push_back(candidate);
		}
		m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
		// A background host may not have populated the list yet. Select only
		// after its asynchronous snapshot has been applied, rechecking identities.
		if (!m_processesExpanded) SetProcessesExpanded(TRUE);
		UpdatePslist(FALSE);
		if (m_pendingBrowserSelection.empty())
			SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(_T("browser_reuse.gone")));
	}
	m_showingBrowserWarning = FALSE;
}

void CPage3::ApplyBrowserProcessAction(const CString& name,
	const std::vector<BrowserLaunchWatch::Identity>& targets, BOOL terminate)
{
	CWnd* owner = GetTopLevelParent();
	const CString title = Localization::Get(terminate ? _T("browser_reuse.terminate") : _T("browser_reuse.proxy"));
	ProxyProcessIdentity::Snapshot snapshot;
	if (!ProxyProcessIdentity::QuerySnapshot(snapshot))
	{
		owner->MessageBox(Localization::Get(_T("page3.read_failed")), title, MB_OK | MB_ICONWARNING);
		return;
	}
	std::vector<BrowserLaunchWatch::Identity> active;
	int skipped = 0;
	for (const auto& target : targets)
	{
		if (!BrowserLaunchWatch::Matches(snapshot, target) || (!terminate && IsBrowserCandidateHooked(target)))
			++skipped;
		else active.push_back(target);
	}
	if (terminate && !active.empty())
	{
		CString names;
		for (size_t i = 0; i < active.size() && i < 10; ++i)
		{
			CString line;
			line.Format(_T("%s (PID %lu)\r\n"), static_cast<LPCTSTR>(name), active[i].pid);
			names += line;
		}
		if (active.size() > 10) names += _T("...\r\n");
		if (owner->MessageBox(Localization::Format(_T("page3.end_confirm"),
			static_cast<int>(active.size()), static_cast<LPCTSTR>(names)), title,
			MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return;
	}
	std::vector<DWORD> errors;
	if (terminate)
	{
		std::vector<ProcessActions::TerminationTarget> exact;
		for (const auto& target : active) exact.push_back({ target.pid, target.time });
		errors = ProcessActions::TerminateExactProcesses(exact);
	}
	else if (!active.empty())
	{
		char pipe[MAX_PATH] = {};
		IProxyReceptionCentre* prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
		if (!g_MainTab->IsProxyRunning() || !prc || !prc->GetPRCPipeName(pipe, MAX_PATH))
		{
			owner->MessageBox(Localization::Get(_T("page3.start_proxy_first")), title, MB_OK | MB_ICONWARNING);
			return;
		}
		for (const auto& target : active)
		{
			SetLastError(ERROR_SUCCESS);
			const BOOL hooked = HookProcess(target.pid, pipe, target.time);
			const DWORD error = GetLastError();
			errors.push_back(hooked ? ERROR_SUCCESS : (error ? error : ERROR_GEN_FAILURE));
		}
	}
	int succeeded = 0, failed = 0;
	CString failures;
	for (size_t i = 0; i < errors.size(); ++i)
	{
		if (!errors[i]) ++succeeded;
		else if (++failed <= 10) failures += Localization::Format(_T("page3.end_error"),
			static_cast<LPCTSTR>(name), active[i].pid, errors[i]);
	}
	CString summary = Localization::Format(_T("page3.result_summary"),
		static_cast<int>(targets.size()), succeeded, failed, skipped);
	if (skipped) summary += _T("\r\n") + Localization::Get(_T("browser_reuse.skipped"));
	if (failed) summary += _T("\r\n\r\n") + failures;
	summary += _T("\r\n\r\n") + Localization::Get(terminate ?
		_T("browser_reuse.restart") : _T("browser_reuse.connections"));
	owner->MessageBox(summary, title, MB_OK | (failed ? MB_ICONWARNING : MB_ICONINFORMATION));
	UpdatePslist(FALSE);
}

void CPage3::CancelLaunchSelection()
{
	m_pendingBrowserSelection.clear();
	KillTimer(TIMER_LAUNCHED_PROCESS);
	m_launchedProcessId = 0;
	m_launchedProcessTime = 0;
}

BOOL CPage3::TrySelectLaunchedProcess()
{
	if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible())
	{
		CancelLaunchSelection();
		return FALSE;
	}
	std::map<DWORD, _myPROCESSINFO>::const_iterator process =
		m_processSortData.find(m_launchedProcessId);
	if (process == m_processSortData.end() || !process->second.hasStartTime ||
		process->second.startTimeValue != m_launchedProcessTime) return FALSE;
	const DWORD pid = m_launchedProcessId;
	CancelLaunchSelection();
	return SelectProcessByPid(pid);
}

void CPage3::RefreshLaunchedProcess(DWORD pid, HANDLE process, ULONGLONG creationTime)
{
	CancelLaunchSelection();
	// Launching from another page or a background instance must not switch
	// pages, enumerate hidden processes, or schedule a later forced selection.
	if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible()) return;
	HANDLE queried = NULL;
	if (pid && !process && !creationTime)
	{
		queried = OpenProcess(0x1000, FALSE, pid);
		if (!queried) queried = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
		process = queried;
	}
	if (!creationTime && process) creationTime = ProcessActions::CreationTime(process);
	if (queried) CloseHandle(queried);
	m_launchedProcessId = pid;
	m_launchedProcessTime = creationTime;
	m_launchSelectionTick = GetTickCount();
	UpdatePslist(FALSE);
	if (!pid || !creationTime || TrySelectLaunchedProcess()) CancelLaunchSelection();
	else SetTimer(TIMER_LAUNCHED_PROCESS, 150, NULL);
}

BOOL CPage3::SelectProcessesByPid(const std::vector<DWORD>& processIds)
{
	if (!m_processesExpanded) SetProcessesExpanded(TRUE);
	if (processIds.empty() || !m_ListCtrl.GetSafeHwnd())
		return FALSE;

	std::set<DWORD> targetIds(processIds.begin(), processIds.end());
	m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
	int firstSelectedItem = -1;
	int selectedCount = 0;
	const int itemCount = m_ListCtrl.GetItemCount();
	for (int item = 0; item < itemCount; ++item)
	{
		DWORD itemProcessId = static_cast<DWORD>(m_ListCtrl.GetItemData(item));
		if (targetIds.find(itemProcessId) == targetIds.end())
			continue;
		m_ListCtrl.SetItemState(
			item,
			LVIS_SELECTED | (firstSelectedItem < 0 ? LVIS_FOCUSED : 0),
			LVIS_SELECTED | LVIS_FOCUSED);
		if (firstSelectedItem < 0)
			firstSelectedItem = item;
		++selectedCount;
	}
	if (firstSelectedItem >= 0)
	{
		m_ListCtrl.SetSelectionMark(firstSelectedItem);
		m_ListCtrl.EnsureVisible(firstSelectedItem, FALSE);
		m_ListCtrl.SetFocus();
	}
	return selectedCount > 0;
}

void CPage3::CollectDescendantProcessIds(
	DWORD rootProcessId,
	std::vector<DWORD>& descendants) const
{
	descendants.clear();
	if (!rootProcessId ||
		m_processSortData.find(rootProcessId) == m_processSortData.end())
	{
		return;
	}

	std::map<DWORD, std::vector<DWORD> > children;
	for (std::map<DWORD, _myPROCESSINFO>::const_iterator process =
		m_processSortData.begin(); process != m_processSortData.end(); ++process)
	{
		const _myPROCESSINFO& child = process->second;
		std::map<DWORD, _myPROCESSINFO>::const_iterator parent =
			m_processSortData.find(child.parentPid);
		BOOL validParent = child.parentPid != 0
			&& child.parentPid != child.pid
			&& parent != m_processSortData.end();
		if (validParent && parent->second.hasStartTime && child.hasStartTime &&
			parent->second.startTimeValue > child.startTimeValue)
		{
			validParent = FALSE;
		}
		if (validParent)
			children[child.parentPid].push_back(child.pid);
	}

	std::set<DWORD> visited;
	visited.insert(rootProcessId);
	std::vector<DWORD> pending;
	pending.push_back(rootProcessId);
	for (size_t pendingIndex = 0; pendingIndex < pending.size(); ++pendingIndex)
	{
		std::map<DWORD, std::vector<DWORD> >::const_iterator childList =
			children.find(pending[pendingIndex]);
		if (childList == children.end())
			continue;
		for (size_t childIndex = 0;
			childIndex < childList->second.size(); ++childIndex)
		{
			DWORD childProcessId = childList->second[childIndex];
			if (!visited.insert(childProcessId).second)
				continue;
			descendants.push_back(childProcessId);
			pending.push_back(childProcessId);
		}
	}

	std::sort(
		descendants.begin(),
		descendants.end(),
		[this](DWORD leftProcessId, DWORD rightProcessId)
		{
			std::map<DWORD, _myPROCESSINFO>::const_iterator left =
				m_processSortData.find(leftProcessId);
			std::map<DWORD, _myPROCESSINFO>::const_iterator right =
				m_processSortData.find(rightProcessId);
			if (left != m_processSortData.end() && right != m_processSortData.end() &&
				left->second.treeOrder != right->second.treeOrder)
			{
				return left->second.treeOrder < right->second.treeOrder;
			}
			return leftProcessId < rightProcessId;
		});
}

void CPage3::RestoreProcessPageSubtitle()
{
	// The selection tip only makes sense while the process list is shown.
	SetDlgItemText(
		IDC_STATIC_PAGE_SUBTITLE,
		Localization::Get(m_processesExpanded ? _T("page3.list_tip") : _T("page3.subtitle")));
}

LRESULT CPage3::OnWindowFinderBegin(WPARAM, LPARAM)
{
	CancelProcessRefresh();
	// The drag may start before the filter debounce timer fired.
	ReadProcessFilter();
	KillTimer(TIMER_PSLIST);
	ClearWindowFinderHighlight();
	if (m_windowFinderToolTip.GetSafeHwnd())
		m_windowFinderToolTip.Pop();
	SetDlgItemText(
		IDC_STATIC_PAGE_SUBTITLE,
		Localization::Get(_T("page3.finder_active_tip")));
	return 0;
}

LRESULT CPage3::OnWindowFinderUpdate(WPARAM, LPARAM parameter)
{
	UpdateWindowFinderHighlight(reinterpret_cast<HWND>(parameter));
	return 0;
}

LRESULT CPage3::OnWindowFinderComplete(WPARAM, LPARAM parameter)
{
	HWND targetWindow = reinterpret_cast<HWND>(parameter);
	ClearWindowFinderHighlight();
	RestoreProcessPageSubtitle();
	SetTimer(TIMER_PSLIST, 2000, NULL);

	DWORD pid = 0; HWND highlight = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, pid, highlight)) return 0;
	HANDLE process = OpenProcess(IsVistaOrLater() ? 0x1000 : PROCESS_QUERY_INFORMATION, FALSE, pid);
	const ULONGLONG time = process ? ProcessActions::CreationTime(process) : 0;
	if (process) CloseHandle(process);
	// Bind the delayed action to the process lifetime observed at the drop.
	if (!time)
	{
		MessageBox(Localization::Get(L"page3.target_exited"), Localization::Get(L"page3.target_unavailable"), MB_ICONWARNING);
		return 0;
	}
	m_pendingFinderTarget = targetWindow;
	m_pendingFinderPid = pid;
	m_pendingFinderTime = time;
	UpdatePslist(TRUE);
	return 0;
}

LRESULT CPage3::FinishWindowFinder(HWND targetWindow, DWORD expectedPid, ULONGLONG expectedTime)
{
	DWORD processId = 0;
	HWND highlightWindow = NULL;
	if (!ResolveWindowFinderTarget(targetWindow, processId, highlightWindow))
	{
		MessageBox(
			Localization::Get(_T("page3.no_window")),
			Localization::Get(_T("page3.no_target_title")),
			MB_ICONINFORMATION);
		return 0;
	}

	const auto identity = m_processSortData.find(processId);
	if (processId != expectedPid || identity == m_processSortData.end() ||
		!identity->second.hasStartTime || identity->second.startTimeValue != expectedTime)
	{
		MessageBox(
			Localization::Get(_T("page3.target_exited")),
			Localization::Get(_T("page3.target_unavailable")),
			MB_ICONWARNING);
		return 0;
	}

	// The list is a filtered view. Freeze the exact window owner and descendants
	// before the modal prompt, which can pump another list refresh.
	std::vector<SelectedProcessTarget> targets;
	targets.push_back({processId, CString(identity->second.proname), expectedTime});
	SelectProcessByPid(processId); // Highlight only if visible.
	std::vector<DWORD> descendantProcessIds;
	CollectDescendantProcessIds(processId, descendantProcessIds);
	if (!descendantProcessIds.empty())
	{
		for (DWORD pid : descendantProcessIds) {
			const auto& row = m_processSortData.at(pid);
			targets.push_back({pid, CString(row.proname), row.startTimeValue});
		}
		CString confirmationText;
		confirmationText = Localization::Format(
			_T("page3.children_header"),
			(LPCTSTR)targets.front().name,
			processId,
			static_cast<unsigned int>(descendantProcessIds.size()));
		const size_t maxDisplayedChildren = 5;
		for (size_t index = 0;
			index < descendantProcessIds.size() && index < maxDisplayedChildren;
			++index)
		{
			const auto& child = targets[index + 1];
			CString childLine;
			childLine = Localization::Format(
				_T("page3.child_line"),
				static_cast<unsigned int>(index + 1),
				(LPCTSTR)child.name,
				child.pid);
			confirmationText += childLine;
		}
		if (descendantProcessIds.size() > maxDisplayedChildren)
		{
			CString omittedText;
			omittedText = Localization::Format(
				_T("page3.children_more"),
				static_cast<unsigned int>(
					descendantProcessIds.size() - maxDisplayedChildren));
			confirmationText += omittedText;
		}
		confirmationText += Localization::Get(_T("page3.children_question"));

		const int confirmation = MessageBox(
			confirmationText,
			Localization::Get(_T("page3.children_title")),
			MB_YESNOCANCEL | MB_ICONQUESTION);
		if (confirmation != IDYES && confirmation != IDNO)
			return 0;
		if (!ResolveWindowFinderTarget(targetWindow, processId, highlightWindow) || processId != expectedPid)
		{
			MessageBox(Localization::Get(L"page3.target_exited"), Localization::Get(L"page3.target_unavailable"), MB_ICONWARNING);
			return 0;
		}
		if (confirmation == IDNO) targets.resize(1);
		else if (!m_applyingProcesses) {
			descendantProcessIds.push_back(processId);
			SelectProcessesByPid(descendantProcessIds);
		}
	}

	ProxySelection(targets, 0);
	return 0;
}

LRESULT CPage3::OnWindowFinderCancel(WPARAM, LPARAM)
{
	m_pendingFinderTarget = NULL;
	ClearWindowFinderHighlight();
	RestoreProcessPageSubtitle();
	SetTimer(TIMER_PSLIST, 2000, NULL);
	return 0;
}

int CPage3::UpdatePslist(BOOL bRefresh)
{
	if (!m_processesExpanded || !IsWindowVisible() || m_applyingProcesses ||
		m_btnWindowFinder.IsTracking() || m_terminating) return 0;
	const CString unknown = Localization::Get(L"page3.unknown_process");
	if (m_processQuery.Request([unknown](std::list<_myPROCESSINFO>& rows) {
		try { return GetProcessList(rows, unknown) >= 0; }
		catch (CException* error) { error->Delete(); return false; }
	}))
	{
		m_processQueryTick = GetTickCount();
		m_processSlowShown = FALSE;
		if (bRefresh || m_displayedProcesses.empty())
		{
			SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(L"page3.loading_processes"));
			m_processStatusShown = TRUE;
		}
	}
	// Also poll a previous in-flight query after collapse/reopen. Never create a second worker.
	if (!m_pollingProcesses) m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 100, NULL) != 0;
	return 0;
}

void CPage3::OnShowWindow(BOOL show, UINT status)
{
	CModernDialog::OnShowWindow(show, status);
	if (!show) CancelProcessRefresh();
	else PostMessage(WM_PROCESS_LIST_REQUEST);
}

void CPage3::OnDestroy()
{
	m_helperRequests.clear();
	KillTimer(TIMER_STORE_LAUNCH);
	KillTimer(TIMER_HOOKED_CHILD_WATCH);
	m_storeLaunchLog.ClearNotifyWindow();
	m_storeLaunchLog.Stop();
	m_storeLaunchAttempted.clear();
	m_hookedChildAttempted.clear();
	m_hookedChildObserved.clear();
	m_elevatedChildDeclined.Reset();
	m_hookedChildWatchStartTime = 0;
	m_childWatchBurstUntil = 0;
	m_childWatchIntervalMs = 0;
	{
		CSingleLock lock(&m_shellChildLock, TRUE);
		m_shellChildStopped = true;
		m_shellChildren.clear();
	}
	CancelProcessRefresh();
	CModernDialog::OnDestroy();
}

LRESULT CPage3::OnProcessListRequest(WPARAM, LPARAM)
{
	UpdatePslist(TRUE);
	return 0;
}

void CPage3::CancelProcessRefresh()
{
	m_pendingBrowserSelection.clear();
	KillTimer(TIMER_PROCESS_FILTER);
	KillTimer(TIMER_PROCESS_RESULT);
	m_pollingProcesses = FALSE;
	m_processQuery.Cancel();
	m_pendingFinderTarget = NULL;
	m_pendingProcessRows.clear();
	if (m_applyingProcesses)
	{
		// A partially installed snapshot must not become actionable after reopening.
		m_ListCtrl.DeleteAllItems();
		m_processSortData.clear();
		m_displayedProcesses.clear();
		m_processTreePrefixes.clear();
	}
	m_applyingProcesses = FALSE;
	if (m_btnInject.GetSafeHwnd()) m_btnInject.EnableWindow(TRUE);
	if (m_btnWindowFinder.GetSafeHwnd()) m_btnWindowFinder.EnableWindow(TRUE);
	if (m_btnTerminate.GetSafeHwnd()) m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
}

CString CPage3::ProcessDisplayName(const _myPROCESSINFO& info) const
{
	CString name;
	if (m_sortState == PROCESS_SORT_NONE)
	{
		const auto prefix = m_processTreePrefixes.find(info.pid);
		if (prefix != m_processTreePrefixes.end()) name = prefix->second;
	}
	return name + info.proname;
}

void CPage3::PollProcessList()
{
	if (!IsWindowVisible() || !m_processesExpanded) { CancelProcessRefresh(); return; }
	if (m_terminating || m_btnWindowFinder.IsTracking()) return;
	if (m_applyingProcesses) { ApplyProcessBatch(); return; }
	auto result = m_processQuery.Take();
	if (!result)
	{
		if (m_processQuery.Busy())
		{
			if (!m_processSlowShown && GetTickCount() - m_processQueryTick >= 1500)
			{
				m_processSlowShown = TRUE;
				m_processStatusShown = TRUE;
				SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(L"page3.slow_processes"));
			}
			return;
		}
		KillTimer(TIMER_PROCESS_RESULT);
		m_pollingProcesses = FALSE;
		// This can be an invalidated result after reopening. Schedule a fresh scan.
		UpdatePslist(FALSE);
		return;
	}
	if (!result->succeeded)
	{
		m_pendingBrowserSelection.clear();
		KillTimer(TIMER_PROCESS_RESULT);
		m_pollingProcesses = FALSE;
		m_pendingFinderTarget = NULL;
		SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(L"page3.process_read_failed"));
		m_processStatusShown = TRUE;
		return;
	}
	m_processSortData.clear();
	for (const auto& row : result->value) m_processSortData[row.pid] = row;
	BuildProcessTree();
	BeginFilteredUpdate(false);
}

void CPage3::ApplyProcessBatch(bool filterChanged)
{
	struct RedrawPause
	{
		CListCtrl& list;
		bool paused = false;
		void Pause()
		{
			if (paused || !list.IsWindowVisible()) return;
			paused = true;
			list.SetRedraw(FALSE);
		}
		void Resume()
		{
			if (!paused) return;
			paused = false;
			list.SetRedraw(TRUE);
			list.RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN);
		}
		~RedrawPause() { Resume(); }
	} redraw = { m_ListCtrl };

	const int oldTop = filterChanged ? m_ListCtrl.GetTopIndex() : 0;
	const bool hasTop = oldTop > 0 && oldTop < static_cast<int>(m_displayedProcesses.size());
	const DWORD topPid = hasTop ? m_displayedProcesses[oldTop].pid : 0;
	const ULONGLONG topTime = hasTop ? m_displayedProcesses[oldTop].startTime : 0;

	if (m_pendingProcessRows.empty() && m_processApplyIndex > 0 &&
		m_processApplyIndex == static_cast<int>(m_displayedProcesses.size()))
	{
		redraw.Pause();
		m_ListCtrl.DeleteAllItems();
		m_displayedProcesses.clear();
		m_processApplyIndex = 0;
	}

	// Publish user filters in one paint. Periodic snapshots still yield between
	// batches because native row updates can be expensive under UI Automation.
	const DWORD start = GetTickCount();
	int processed = 0;
	while (filterChanged || (processed < 64 && GetTickCount() - start < 8))
	{
		if (m_processApplyIndex > 0)
		{
			// Delete from the end so removed rows do not shift an entire suffix.
			const int row = --m_processApplyIndex;
			auto& displayed = m_displayedProcesses[row];
			const DWORD pid = displayed.pid;
			const auto next = m_pendingProcessRows.find(pid);
			if (next == m_pendingProcessRows.end() ||
				displayed.startTime != next->second.startTimeValue)
			{
				redraw.Pause();
				m_ListCtrl.DeleteItem(row);
				m_displayedProcesses.erase(m_displayedProcesses.begin() + row);
				++processed;
				continue;
			}
			const auto& info = next->second;
			const CString values[] = { ProcessDisplayName(info), CString(info.startTimeText), CString(info.propath) };
			for (int column = 1; column <= 3; ++column)
				if (displayed.columns[column - 1] != values[column - 1])
				{
					redraw.Pause();
					m_ListCtrl.SetItemText(row, column, values[column - 1]);
					displayed.columns[column - 1] = values[column - 1];
					++processed;
				}
			m_pendingProcessRows.erase(next);
		}
		else if (!m_pendingProcessRows.empty())
		{
			const auto next = m_pendingProcessRows.begin();
			const auto& info = next->second;
			CString pid; pid.Format(L"%lu", info.pid);
			redraw.Pause();
			const int row = m_ListCtrl.InsertItem(LVIF_TEXT | LVIF_PARAM,
				static_cast<int>(m_displayedProcesses.size()), pid, 0, 0, 0, info.pid);
			if (row >= 0)
			{
				DisplayedProcess displayed = { info.pid, info.startTimeValue,
					{ ProcessDisplayName(info), CString(info.startTimeText), CString(info.propath) } };
				for (int column = 1; column <= 3; ++column)
					m_ListCtrl.SetItemText(row, column, displayed.columns[column - 1]);
				m_displayedProcesses.insert(m_displayedProcesses.begin() + row, displayed);
			}
			m_pendingProcessRows.erase(next);
			processed += 4; // Insert and three columns.
		}
		else break;
	}
	if (m_processApplyIndex > 0 || !m_pendingProcessRows.empty())
	{
		// Actions already check m_applyingProcesses. Disable their buttons only
		// when installation actually spans another message-loop turn.
		m_btnInject.EnableWindow(FALSE);
		m_btnTerminate.EnableWindow(FALSE);
		m_btnWindowFinder.EnableWindow(FALSE);
		return;
	}
	SortDisplayedProcesses();
	redraw.Resume();
	if (hasTop)
	{
		const auto anchor = std::find_if(m_displayedProcesses.begin(), m_displayedProcesses.end(),
			[topPid, topTime](const DisplayedProcess& row) { return row.pid == topPid && row.startTime == topTime; });
		if (anchor != m_displayedProcesses.end())
		{
			const int offset = static_cast<int>(anchor - m_displayedProcesses.begin()) - m_ListCtrl.GetTopIndex();
			CRect rowRect;
			if (offset && m_ListCtrl.GetItemRect(0, &rowRect, LVIR_BOUNDS))
				m_ListCtrl.Scroll(CSize(0, offset * rowRect.Height()));
		}
	}
	m_ListCtrl.Invalidate(FALSE); // Refresh age shading once per completed snapshot.
	m_applyingProcesses = FALSE;
	// An explicit filter can finish while an enumeration is running or ready.
	if (m_processQuery.HasPendingResult())
		m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 100, NULL) != 0;
	else
	{
		KillTimer(TIMER_PROCESS_RESULT);
		m_pollingProcesses = FALSE;
	}
	if (!m_btnInject.IsWindowEnabled()) m_btnInject.EnableWindow(TRUE);
	if (!m_btnWindowFinder.IsWindowEnabled()) m_btnWindowFinder.EnableWindow(TRUE);
	m_btnTerminate.EnableWindow(!m_terminating && m_ListCtrl.GetSelectedCount() > 0);
	if (m_processStatusShown)
	{
		RestoreProcessPageSubtitle();
		m_processStatusShown = FALSE;
	}
	if (m_launchedProcessId) TrySelectLaunchedProcess();
	if (!m_pendingBrowserSelection.empty())
	{
		std::vector<DWORD> selected;
		for (const auto& identity : m_pendingBrowserSelection)
		{
			const auto row = m_processSortData.find(identity.pid);
			if (row != m_processSortData.end() && row->second.startTimeValue == identity.time)
				selected.push_back(identity.pid);
		}
		m_pendingBrowserSelection.clear();
		SelectProcessesByPid(selected);
		SetDlgItemText(IDC_STATIC_PAGE_SUBTITLE, Localization::Get(selected.empty() ?
			_T("browser_reuse.gone") : _T("browser_reuse.selected")));
	}
	if (m_pendingFinderTarget)
	{
		const HWND target = m_pendingFinderTarget;
		m_pendingFinderTarget = NULL;
		FinishWindowFinder(target, m_pendingFinderPid, m_pendingFinderTime);
	}
	const bool showEmpty = m_displayedProcesses.empty() && (!m_filterText.IsEmpty() || m_filterHooked);
	if (showEmpty != (m_filterEmpty.IsWindowVisible() != FALSE))
		m_filterEmpty.ShowWindow(showEmpty ? SW_SHOWNA : SW_HIDE);
	PublishProcessAccessibility(true);
	if (m_ListCtrl.AccessibilityBridge()) PostMessage(ProcessListAccessibility::RequestMessage);
}

int CALLBACK CPage3::CompareProcessItems(LPARAM leftParam, LPARAM rightParam, LPARAM sortParam)
{
	CPage3* page = reinterpret_cast<CPage3*>(sortParam);
	if (!page)
		return 0;

	DWORD leftPid = static_cast<DWORD>(leftParam);
	DWORD rightPid = static_cast<DWORD>(rightParam);
	std::map<DWORD, _myPROCESSINFO>::const_iterator leftIt =
		page->m_processSortData.find(leftPid);
	std::map<DWORD, _myPROCESSINFO>::const_iterator rightIt =
		page->m_processSortData.find(rightPid);

	// 快照中缺失的项目统一排在末尾，下一次刷新时会被移除。
	if (leftIt == page->m_processSortData.end()
		|| rightIt == page->m_processSortData.end())
	{
		if (leftIt == rightIt)
			return 0;
		return leftIt == page->m_processSortData.end() ? 1 : -1;
	}

	const _myPROCESSINFO& left = leftIt->second;
	const _myPROCESSINFO& right = rightIt->second;
	int result = 0;

	if (page->m_sortState == PROCESS_SORT_NONE || page->m_sortColumn < 0)
	{
		if (left.treeOrder < right.treeOrder)
			result = -1;
		else if (left.treeOrder > right.treeOrder)
			result = 1;
	}
	else
	{
		switch (page->m_sortColumn)
		{
		case 0:
			if (left.pid < right.pid)
				result = -1;
			else if (left.pid > right.pid)
				result = 1;
			break;

		case 1:
			result = _tcsicmp(left.proname, right.proname);
			break;

		case 2:
			// 无法读取启动时间的进程始终放在有时间的进程之后。
			if (left.hasStartTime != right.hasStartTime)
				return left.hasStartTime ? -1 : 1;
			if (left.hasStartTime)
			{
				if (left.startTimeValue < right.startTimeValue)
					result = -1;
				else if (left.startTimeValue > right.startTimeValue)
					result = 1;
			}
			break;

		case 3:
			result = _tcsicmp(left.propath, right.propath);
			break;
		}

		if (page->m_sortState == PROCESS_SORT_DESCENDING)
			result = -result;
	}

	// 主排序值相同时使用 PID 保持结果稳定。
	if (result == 0)
	{
		if (left.pid < right.pid)
			result = -1;
		else if (left.pid > right.pid)
			result = 1;
	}
	return result;
}

namespace
{
	// 父子树中的同级进程沿用原列表的默认顺序。
	struct ProcessDefaultOrderLess
	{
		const std::map<DWORD, _myPROCESSINFO>* processData;

		bool operator()(DWORD leftPid, DWORD rightPid) const
		{
			std::map<DWORD, _myPROCESSINFO>::const_iterator left = processData->find(leftPid);
			std::map<DWORD, _myPROCESSINFO>::const_iterator right = processData->find(rightPid);
			if (left == processData->end() || right == processData->end())
				return leftPid < rightPid;
			if (left->second.defaultOrder != right->second.defaultOrder)
				return left->second.defaultOrder < right->second.defaultOrder;
			return leftPid < rightPid;
		}
	};
}

void CPage3::BuildProcessTree()
{
	m_processTreePrefixes.clear();

	std::map<DWORD, std::vector<DWORD> > children;
	std::vector<DWORD> roots;
	for (std::map<DWORD, _myPROCESSINFO>::iterator it = m_processSortData.begin();
		it != m_processSortData.end(); ++it)
	{
		_myPROCESSINFO& process = it->second;
		process.treeOrder = -1;

		std::map<DWORD, _myPROCESSINFO>::const_iterator parent =
			m_processSortData.find(process.parentPid);
		BOOL validParent = process.parentPid != 0
			&& process.parentPid != process.pid
			&& parent != m_processSortData.end();

		// PID 可能在父进程退出后被复用；能读取到时间时排除明显无效的父子关系。
		if (validParent
			&& parent->second.hasStartTime
			&& process.hasStartTime
			&& parent->second.startTimeValue > process.startTimeValue)
		{
			validParent = FALSE;
		}

		if (validParent)
			children[process.parentPid].push_back(process.pid);
		else
			roots.push_back(process.pid);
	}

	ProcessDefaultOrderLess orderLess;
	orderLess.processData = &m_processSortData;
	std::sort(roots.begin(), roots.end(), orderLess);
	for (std::map<DWORD, std::vector<DWORD> >::iterator it = children.begin();
		it != children.end(); ++it)
	{
		std::sort(it->second.begin(), it->second.end(), orderLess);
	}

	std::set<DWORD> visited;
	int nextTreeOrder = 0;
	for (size_t rootIndex = 0; rootIndex < roots.size(); ++rootIndex)
	{
		AppendProcessTree(
			roots[rootIndex], _T(""), _T(""), children, visited, nextTreeOrder);
	}

	// 极少数异常快照可能形成循环；将未访问进程作为新的根节点，保证每行都能显示。
	std::vector<DWORD> remaining;
	for (std::map<DWORD, _myPROCESSINFO>::const_iterator it = m_processSortData.begin();
		it != m_processSortData.end(); ++it)
	{
		if (visited.find(it->first) == visited.end())
			remaining.push_back(it->first);
	}
	std::sort(remaining.begin(), remaining.end(), orderLess);
	for (size_t index = 0; index < remaining.size(); ++index)
	{
		if (visited.find(remaining[index]) == visited.end())
			AppendProcessTree(
				remaining[index], _T(""), _T(""), children, visited, nextTreeOrder);
	}
}

void CPage3::AppendProcessTree(
	DWORD pid,
	const CString& displayPrefix,
	const CString& childPrefix,
	std::map<DWORD, std::vector<DWORD> >& children,
	std::set<DWORD>& visited,
	int& treeOrder)
{
	if (visited.find(pid) != visited.end())
		return;

	std::map<DWORD, _myPROCESSINFO>::iterator process = m_processSortData.find(pid);
	if (process == m_processSortData.end())
		return;

	visited.insert(pid);
	process->second.treeOrder = treeOrder++;
	m_processTreePrefixes[pid] = displayPrefix;

	std::map<DWORD, std::vector<DWORD> >::iterator childList = children.find(pid);
	if (childList == children.end())
		return;

	for (size_t index = 0; index < childList->second.size(); ++index)
	{
		DWORD childPid = childList->second[index];
		if (visited.find(childPid) != visited.end())
			continue;

		BOOL isLastChild = index + 1 == childList->second.size();
		CString childDisplayPrefix = childPrefix
			+ (isLastChild ? _T("└─ ") : _T("├─ "));
		CString nextChildPrefix = childPrefix
			+ (isLastChild ? _T("   ") : _T("│  "));
		AppendProcessTree(
			childPid,
			childDisplayPrefix,
			nextChildPrefix,
			children,
			visited,
			treeOrder);
	}
}

void CPage3::ApplyProcessSort()
{
	SortDisplayedProcesses();
	UpdateProcessNameDisplay();
	// 新进程的背景色会随时间衰减，定时刷新时强制重绘可及时切换颜色阶段。
	if (m_ListCtrl.GetSafeHwnd())
		m_ListCtrl.Invalidate(FALSE);
	PublishProcessAccessibility(true);
}

LRESULT CPage3::OnProcessAccessibilityChanged(WPARAM force, LPARAM)
{
	m_ListCtrl.AcknowledgeAccessibilityUpdate();
	if (!m_applyingProcesses || force) PublishProcessAccessibility(false);
	return 0;
}

void CPage3::PublishProcessAccessibility(bool structureChanged)
{
	auto bridge = m_ListCtrl.AccessibilityBridge();
	if (!bridge || !bridge->Available()) return;
	try {
		auto snapshot = std::make_shared<ProcessListAccessibility::Snapshot>();
		snapshot->name = Localization::Get(L"page3.accessible_process_list").GetString();
		snapshot->visible = m_ListCtrl.IsWindowVisible() != FALSE;
		snapshot->enabled = m_ListCtrl.IsWindowEnabled() != FALSE;
		snapshot->hasFocus = ::GetFocus() == m_ListCtrl.m_hWnd;
		m_ListCtrl.GetClientRect(&snapshot->client);
		CHeaderCtrl* header = m_ListCtrl.GetHeaderCtrl();
		if (header) {
			snapshot->header = header->m_hWnd;
			header->GetWindowRect(&snapshot->headerRect);
			m_ListCtrl.ScreenToClient(&snapshot->headerRect);
			for (int i = 0; i < 4; ++i) {
				header->GetItemRect(i, &snapshot->columns[i]);
				header->ClientToScreen(&snapshot->columns[i]);
				m_ListCtrl.ScreenToClient(&snapshot->columns[i]);
			}
		}
		snapshot->headings[0] = L"PID";
		snapshot->headings[1] = Localization::Get(L"page3.column_process").GetString();
		snapshot->headings[2] = Localization::Get(L"page3.column_started").GetString();
		snapshot->headings[3] = Localization::Get(L"page3.column_path").GetString();
		snapshot->top = m_ListCtrl.GetTopIndex();
		CRect rowRect;
		if (!m_displayedProcesses.empty() && m_ListCtrl.GetItemRect(snapshot->top, &rowRect, LVIR_BOUNDS)) {
			snapshot->rowTop = rowRect.top;
			snapshot->rowHeight = max(1, rowRect.Height());
		}
		SCROLLINFO scroll = { sizeof(scroll), SIF_ALL };
		if (m_ListCtrl.GetScrollInfo(SB_HORZ, &scroll)) {
			snapshot->horizontalPosition = scroll.nPos;
			snapshot->horizontalMaximum = max(0, scroll.nMax - static_cast<int>(scroll.nPage) + 1);
		}
		snapshot->focused = m_ListCtrl.GetNextItem(-1, LVNI_FOCUSED);
		std::set<int> selected;
		for (int row = m_ListCtrl.GetNextItem(-1, LVNI_SELECTED); row >= 0; row = m_ListCtrl.GetNextItem(row, LVNI_SELECTED))
			selected.insert(row);
		snapshot->rows.reserve(m_displayedProcesses.size());
		for (size_t i = 0; i < m_displayedProcesses.size(); ++i) {
			const auto& displayed = m_displayedProcesses[i];
			ProcessListAccessibility::Row row;
			row.pid = displayed.pid; row.created = displayed.startTime;
			row.text[0] = std::to_wstring(row.pid);
			for (int c = 0; c < 3; ++c) row.text[c + 1] = displayed.columns[c].GetString();
			row.selected = selected.count(static_cast<int>(i)) != 0;
			snapshot->rows.push_back(std::move(row));
		}
		bridge->Publish(snapshot, structureChanged);
	} catch (...) {} // Keep the last complete accessibility snapshot on allocation failure.
}

LRESULT CPage3::OnProcessAccessibilityRequest(WPARAM, LPARAM)
{
	auto bridge = m_ListCtrl.AccessibilityBridge();
	if (!bridge || m_applyingProcesses) return 0;
	const auto requests = bridge->TakeRequests();
	if (!m_ListCtrl.IsWindowVisible()) return 0;
	for (const auto& request : requests) {
		using namespace ProcessListAccessibility;
		if (request.action == Sort) {
			if (request.column < 0 || request.column >= 4) continue;
			NM_LISTVIEW notification = {}; notification.iSubItem = request.column;
			LRESULT result = 0; OnLvnColumnClickProcessList(&notification.hdr, &result);
			continue;
		}
		if (request.action == ScrollBy || request.action == ScrollTo) {
			CRect client, rowRect; m_ListCtrl.GetClientRect(&client);
			const int top = m_ListCtrl.GetTopIndex();
			if (!m_ListCtrl.GetItemRect(top, &rowRect, LVIR_BOUNDS)) continue;
			const int height = max(1, rowRect.Height());
			int x = static_cast<int>(request.x), y = static_cast<int>(request.y) * height;
			if (request.action == ScrollTo) {
				SCROLLINFO info = { sizeof(info), SIF_ALL }; m_ListCtrl.GetScrollInfo(SB_HORZ, &info);
				x = request.x < 0 ? 0 : static_cast<int>(request.x * max(0, info.nMax - static_cast<int>(info.nPage) + 1) / 100) - info.nPos;
				const int maximum = max(0, static_cast<int>(m_displayedProcesses.size()) - m_ListCtrl.GetCountPerPage());
				y = request.y < 0 ? 0 : (static_cast<int>(request.y * maximum / 100) - top) * height;
			}
			m_ListCtrl.Scroll(CSize(x, y)); continue;
		}
		int index = -1;
		for (size_t i = 0; request.hasRow && i < m_displayedProcesses.size(); ++i)
			if (m_displayedProcesses[i].pid == request.pid && m_displayedProcesses[i].startTime == request.created) { index = static_cast<int>(i); break; }
		if (request.action == Focus) m_ListCtrl.SetFocus();
		if (index < 0) continue; // A stale automation object must never select a reused PID.
		if (request.action == Select) m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED);
		if (request.action == Select || request.action == AddSelection || request.action == RemoveSelection)
			m_ListCtrl.SetItemState(index, request.action == RemoveSelection ? 0 : LVIS_SELECTED, LVIS_SELECTED);
		if (request.action == Focus) m_ListCtrl.SetItemState(index, LVIS_FOCUSED, LVIS_FOCUSED);
		if (request.action == Focus || request.action == Reveal) m_ListCtrl.EnsureVisible(index, FALSE);
	}
	PublishProcessAccessibility(false);
	return 0;
}

void CPage3::SortDisplayedProcesses()
{
	const auto less = [this](const DisplayedProcess& left, const DisplayedProcess& right) {
		return CompareProcessItems(left.pid, right.pid, reinterpret_cast<LPARAM>(this)) < 0;
	};
	if (!std::is_sorted(m_displayedProcesses.begin(), m_displayedProcesses.end(), less))
	{
		if (m_ListCtrl.SortItems(CompareProcessItems, reinterpret_cast<LPARAM>(this)))
			std::sort(m_displayedProcesses.begin(), m_displayedProcesses.end(), less);
	}
}

void CPage3::UpdateProcessNameDisplay()
{
	if (!m_ListCtrl.GetSafeHwnd())
		return;

	for (int item = 0; item < static_cast<int>(m_displayedProcesses.size()); ++item)
	{
		auto& displayed = m_displayedProcesses[item];
		DWORD pid = displayed.pid;
		std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
		if (process == m_processSortData.end())
			continue;

		CString displayName;
		if (m_sortState == PROCESS_SORT_NONE)
		{
			std::map<DWORD, CString>::const_iterator prefix = m_processTreePrefixes.find(pid);
			if (prefix != m_processTreePrefixes.end())
				displayName = prefix->second;
		}
		displayName += process->second.proname;
		if (displayed.columns[0] != displayName)
		{
			m_ListCtrl.SetItemText(item, 1, displayName);
			displayed.columns[0] = displayName;
		}
	}
}

void CPage3::UpdateSortIndicator()
{
	CHeaderCtrl* header = m_ListCtrl.GetHeaderCtrl();
	if (!header || !header->GetSafeHwnd())
		return;

	for (int column = 0; column < header->GetItemCount(); ++column)
	{
		HDITEM item;
		ZeroMemory(&item, sizeof(item));
		item.mask = HDI_FORMAT;
		if (!header->GetItem(column, &item))
			continue;

		item.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
		if (column == m_sortColumn)
		{
			if (m_sortState == PROCESS_SORT_ASCENDING)
				item.fmt |= HDF_SORTUP;
			else if (m_sortState == PROCESS_SORT_DESCENDING)
				item.fmt |= HDF_SORTDOWN;
		}
		header->SetItem(column, &item);
	}
}

void CPage3::OnContextMenu(CWnd* window, CPoint point)
{
    if (window != &m_ListCtrl) { CModernDialog::OnContextMenu(window, point); return; }
    if (point == CPoint(-1, -1)) {
        const int row = m_ListCtrl.GetNextItem(-1, LVNI_SELECTED);
        CRect rect;
        if (row < 0 || !m_ListCtrl.GetItemRect(row, &rect, LVIR_BOUNDS)) return;
        point = rect.CenterPoint();
        m_ListCtrl.ClientToScreen(&point);
    } else {
        CPoint client(point);
        m_ListCtrl.ScreenToClient(&client);
        int row = m_ListCtrl.HitTest(client);
        if (row < 0) return;
        if (!m_ListCtrl.GetItemState(row, LVIS_SELECTED)) {
            m_ListCtrl.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
            m_ListCtrl.SetItemState(row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        }
    }
    // Capture the visible selection before the menu starts its nested message loop.
    CString paths;
    POSITION pos = m_ListCtrl.GetFirstSelectedItemPosition();
    while (pos) {
        const CString path = m_ListCtrl.GetItemText(m_ListCtrl.GetNextSelectedItem(pos), 3);
        if (path.IsEmpty()) continue;
        if (!paths.IsEmpty()) paths += L"\r\n";
        paths += path;
    }
    CModernPopupMenu menu;
    if (!menu.CreatePopupMenu()) return;
    menu.AppendMenu(MF_STRING | (paths.IsEmpty() ? MF_GRAYED : 0), 1, Localization::Get(L"page3.copy_paths"));
    menu.SetItemIcon(1, CModernPopupMenu::COPY);
    if (menu.TrackPopupMenu(TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, this) == 1) {
        DWORD error = CopyUnicodeText(m_hWnd, paths);
        if (error) g_MainTab->ShowTransientStatus(Localization::Get(error == ERROR_BUSY ? L"share.clipboard_busy" : L"share.clipboard_failed"), CStatusLabel::TONE_WARNING);
    }
}

void CPage3::OnLvnColumnClickProcessList(NMHDR* notifyHeader, LRESULT* result)
{
	if (m_applyingProcesses) { if (result) *result = 0; return; }
	NM_LISTVIEW* listView = reinterpret_cast<NM_LISTVIEW*>(notifyHeader);
	if (!listView || listView->iSubItem < 0 || listView->iSubItem > 3)
	{
		if (result)
			*result = 0;
		return;
	}

	const int clickedColumn = listView->iSubItem;
	if (m_sortColumn != clickedColumn || m_sortState == PROCESS_SORT_NONE)
	{
		m_sortColumn = clickedColumn;
		m_sortState = PROCESS_SORT_ASCENDING;
	}
	else if (m_sortState == PROCESS_SORT_ASCENDING)
	{
		m_sortState = PROCESS_SORT_DESCENDING;
	}
	else
	{
		m_sortColumn = -1;
		m_sortState = PROCESS_SORT_NONE;
	}

	UpdateSortIndicator();
	ApplyProcessSort();
	if (result)
		*result = 0;
}

void CPage3::OnNMCustomdrawProcessList(NMHDR* notifyHeader, LRESULT* result)
{
	if (!result)
		return;

	NMLVCUSTOMDRAW* customDraw = reinterpret_cast<NMLVCUSTOMDRAW*>(notifyHeader);
	if (!customDraw)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	if (customDraw->nmcd.dwDrawStage == CDDS_PREPAINT)
	{
		*result = CDRF_NOTIFYITEMDRAW;
		return;
	}

	if (customDraw->nmcd.dwDrawStage != CDDS_ITEMPREPAINT)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	int item = static_cast<int>(customDraw->nmcd.dwItemSpec);
	if (item < 0
		|| (m_ListCtrl.GetItemState(item, LVIS_SELECTED) & LVIS_SELECTED) != 0)
	{
		// The themed, double-buffered list can report CDIS_SELECTED for rows
		// that are not selected. Query the actual native selection state; using
		// uItemState here suppresses both age shading and hook-result colors.
		// 被选中的行继续使用系统高亮色，避免自定义背景掩盖选择状态。
		*result = CDRF_DODEFAULT;
		return;
	}

	DWORD pid = static_cast<DWORD>(customDraw->nmcd.lItemlParam);
	std::map<DWORD, _myPROCESSINFO>::const_iterator process = m_processSortData.find(pid);
	if (process == m_processSortData.end() || !process->second.hasStartTime)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	HookProcessIdentityInfo identity = { 0 };
	if (m_processRegistry && m_processRegistry->Get(pid, process->second.startTimeValue, &identity))
	{
		switch (identity.hookState)
		{
		case PROCESS_HOOK_STATE_SUCCEEDED:
			customDraw->clrText = RGB(112, 48, 160);
			break;
		case PROCESS_HOOK_STATE_FAILED:
			customDraw->clrText = RGB(200, 0, 0);
			break;
		case PROCESS_HOOK_STATE_PENDING:
			customDraw->clrText = RGB(180, 110, 0);
			break;
		default:
			break;
		}
	}

	// The background age hint is meaningful only in the default process-tree
	// order.  Hook-result text color remains visible in every sort mode.
	if (m_sortState != PROCESS_SORT_NONE)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	FILETIME currentFileTime;
	GetSystemTimeAsFileTime(&currentFileTime);
	ULARGE_INTEGER currentTime;
	currentTime.LowPart = currentFileTime.dwLowDateTime;
	currentTime.HighPart = currentFileTime.dwHighDateTime;
	if (currentTime.QuadPart < process->second.startTimeValue)
	{
		*result = CDRF_DODEFAULT;
		return;
	}

	const ULONGLONG unitsPerSecond = 10000000ULL;
	ULONGLONG age = currentTime.QuadPart - process->second.startTimeValue;
	if (age < 5 * unitsPerSecond)
		customDraw->clrTextBk = RGB(255, 236, 179); // 刚刚出现：浅金黄色
	else if (age < 10 * unitsPerSecond)
		customDraw->clrTextBk = RGB(220, 243, 228); // 新进程：浅绿色
	else if (age < 20 * unitsPerSecond)
		customDraw->clrTextBk = RGB(229, 240, 252); // 近期进程：浅蓝色

	*result = CDRF_DODEFAULT;
}

void CPage3::OnBnClickedInjectdll()
{
	if (m_applyingProcesses) return;
	if(!m_ListCtrl.GetSelectedCount())
	{
		MessageBox(Localization::Get(_T("page3.select_first")),
			Localization::Get(_T("page3.none_selected")), MB_ICONINFORMATION);
		return;
	}

	// 先保存全部选中目标，防止处理期间列表刷新导致行号和选择状态变化。
	std::vector<SelectedProcessTarget> targets;
	int unreadableCount = 0;
	POSITION pos = m_ListCtrl.GetFirstSelectedItemPosition();
	while (pos)
	{
		int item = m_ListCtrl.GetNextSelectedItem(pos);
		LVITEM listItem;
		ZeroMemory(&listItem, sizeof(listItem));
		listItem.mask = LVIF_PARAM;
		listItem.iItem = item;
		listItem.iSubItem = 0;
		if (!m_ListCtrl.GetItem(&listItem))
		{
			++unreadableCount;
			continue;
		}

		SelectedProcessTarget target = {};
		target.pid = static_cast<DWORD>(listItem.lParam);
		target.name = m_ListCtrl.GetItemText(item, 1);
		std::map<DWORD, _myPROCESSINFO>::const_iterator process =
			m_processSortData.find(target.pid);
		if (process != m_processSortData.end()) {
			target.name = process->second.proname;
			target.creationTime = process->second.startTimeValue;
		}
		targets.push_back(target);
	}
	ProxySelection(targets, unreadableCount);
}

void CPage3::ProxySelection(const std::vector<SelectedProcessTarget>& targets, int unreadableCount)
{
	if (targets.empty())
	{
		MessageBox(Localization::Get(_T("page3.read_failed")),
			Localization::Get(_T("page3.target_unavailable")), MB_ICONERROR);
		return;
	}

	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;
	if(!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()))
	{
		MessageBox(Localization::Get(_T("page3.start_proxy_first")),
			Localization::Get(_T("status.proxy_stopped")), MB_ICONERROR);
		return;
	}
	if(!pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		MessageBox(Localization::Get(_T("page3.channel_failed")),
			Localization::Get(_T("page3.proxy_state_error")), MB_ICONERROR);
		return;
	}

	int successCount = 0;
	int failedCount = unreadableCount;
	int skippedCount = 0;
	bool uacCancelled = false;
	std::vector<CString> failedProcesses;
	std::vector<SelectedProcessTarget> deniedTargets;
	const BOOL canElevate = IsVistaOrLater() && !ProxyLaneIsCurrentProcessElevated();
	const auto formatFailedProcess = [](const SelectedProcessTarget& target) -> CString
	{
		CString failedProcess;
		failedProcess.Format(_T("%s (%lu)"),
			target.name.IsEmpty()
				? static_cast<LPCTSTR>(Localization::Get(_T("page3.unknown_process")))
				: static_cast<LPCTSTR>(target.name),
			target.pid);
		return failedProcess;
	};
	DWORD currentPid = GetCurrentProcessId();
	for (size_t index = 0; index < targets.size(); ++index)
	{
		const SelectedProcessTarget& target = targets[index];
		if (target.pid == currentPid)
		{
			++skippedCount;
			continue;
		}

		SetLastError(ERROR_SUCCESS);
		if (target.creationTime && HookProcess(target.pid, szPipeName, target.creationTime))
		{
			++successCount;
		}
		else if (canElevate && target.creationTime && target.pid > 4 &&
			GetLastError() == ERROR_ACCESS_DENIED)
		{
			deniedTargets.push_back(target);
		}
		else
		{
			++failedCount;
			failedProcesses.push_back(formatFailedProcess(target));
		}
	}

	if (!deniedTargets.empty())
	{
		for (size_t offset = 0; offset < deniedTargets.size(); offset += PROXYLANE_ELEVATED_ATTACH_MAX_TARGETS)
		{
			const size_t batchSize = min(
				static_cast<size_t>(PROXYLANE_ELEVATED_ATTACH_MAX_TARGETS),
				deniedTargets.size() - offset);
			std::vector<ProxyLaneElevatedAttachTarget> batch(batchSize);
			for (size_t i = 0; i < batchSize; ++i)
			{
				batch[i].pid = deniedTargets[offset + i].pid;
				batch[i].creationTime = deniedTargets[offset + i].creationTime;
			}

			std::vector<DWORD> elevatedResults;
			bool batchCancelled = false;
			AttachElevatedTargets(GetSafeHwnd(), szPipeName, batch, elevatedResults, batchCancelled);
			if (batchCancelled)
			{
				uacCancelled = true;
				for (size_t remaining = offset; remaining < deniedTargets.size(); ++remaining)
				{
					++failedCount;
					failedProcesses.push_back(formatFailedProcess(deniedTargets[remaining]));
				}
				if (g_GlobalProxy && g_GlobalProxy->GetLogInstance())
				{
					CString log;
					log.Format(_T("Elevated process attach cancelled by UAC (%u process(es)).\r\n"),
						static_cast<unsigned int>(deniedTargets.size() - offset));
					g_GlobalProxy->GetLogInstance()->LogText(log);
				}
				break;
			}

			int batchSucceeded = 0;
			int batchFailed = 0;
			for (size_t i = 0; i < batchSize; ++i)
			{
				if (i < elevatedResults.size() && elevatedResults[i] == ERROR_SUCCESS)
				{
					++successCount;
					++batchSucceeded;
				}
				else
				{
					++failedCount;
					++batchFailed;
					failedProcesses.push_back(formatFailedProcess(deniedTargets[offset + i]));
				}
			}
			if (g_GlobalProxy && g_GlobalProxy->GetLogInstance())
			{
				CString log;
				log.Format(_T("Elevated process attach completed: %d succeeded, %d failed.\r\n"),
					batchSucceeded, batchFailed);
				g_GlobalProxy->GetLogInstance()->LogText(log);
			}
		}
	}

	CString resultText;
	int totalCount = static_cast<int>(targets.size()) + unreadableCount;
	resultText = Localization::Format(
		_T("page3.result_summary"),
		totalCount,
		successCount,
		failedCount,
		skippedCount);

	if (failedCount > 0)
	{
		resultText += Localization::Get(_T("page3.failed_processes"));
		const size_t maxFailureDetails = 10;
		for (size_t index = 0;
			index < failedProcesses.size() && index < maxFailureDetails;
			++index)
		{
			resultText += _T("\r\n");
			resultText += failedProcesses[index];
		}
		if (failedProcesses.size() > maxFailureDetails)
		{
			CString remainingText;
			remainingText = Localization::Format(
				_T("page3.more_processes"),
				static_cast<unsigned int>(failedProcesses.size() - maxFailureDetails));
			resultText += remainingText;
		}
		if (uacCancelled)
			resultText += Localization::Get(_T("page3.uac_cancelled"));
		if (unreadableCount > 0)
			resultText += Localization::Get(_T("page3.unreadable_selection"));
	}
	if (skippedCount > 0)
		resultText += Localization::Get(_T("page3.skipped_self"));

	MessageBox(
		resultText,
		Localization::Get(failedCount > 0 ? _T("page3.partial_failure") : _T("page3.completed")),
		failedCount > 0 ? MB_ICONWARNING : MB_ICONINFORMATION);
}

static bool StoreLaunchTargetAlive(DWORD pid, ULONGLONG creationTime)
{
	HANDLE process = OpenProcess(SYNCHRONIZE | 0x1000 /* QUERY_LIMITED_INFORMATION */, FALSE, pid);
	if (!process) return false;
	FILETIME created, exited, kernel, user;
	const bool matches = GetProcessTimes(process, &created, &exited, &kernel, &user) &&
		(((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime) == creationTime;
	const bool alive = matches && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
	CloseHandle(process);
	return alive;
}

// Store observations are processed on the UI thread after the worker posts
// WM_STORE_LAUNCH_EVENT, so hooking stays serialized with proxy start/stop and
// shares the same PRC lifetime as manual launches.
void CPage3::ProxyStoreLaunchTargets(const std::vector<StoreLaunchTarget>& targets)
{
	IProxyReceptionCentre* prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
	if (!prc) return;
	char pipeName[MAX_PATH] = "\0";
	if (!prc->GetPRCPipeName(pipeName, MAX_PATH)) return;

	ProxySettingsInfo settings = {};
	CPage1* page1 = g_MainTab ? g_MainTab->GetPage1() : NULL;
	const bool childProxyEnabled = page1 && page1->GetProxySettings(&settings) &&
		settings.bHookCreateProcess != FALSE;
	const DWORD currentPid = GetCurrentProcessId();

	for (size_t index = 0; index < targets.size(); ++index)
	{
		const StoreLaunchTarget& target = targets[index];
		if (!target.pid || !target.creationTime || target.pid == currentPid) continue;
		if (!m_storeLaunchAttempted.insert(std::make_pair(target.pid, target.creationTime)).second) continue;

		HookProcessIdentityInfo identity = {};
		if (m_processRegistry && m_processRegistry->Get(target.pid, target.creationTime, &identity))
		{
			if (identity.hookState == PROCESS_HOOK_STATE_SUCCEEDED)
			{
				CString line;
				line.Format(L"[Store] %s (%lu) \u00b7 %s already hooked\r\n",
					target.name.c_str(), target.pid, target.child ? L"child" : L"new process");
				if (g_MainTab) g_MainTab->AddLogText(0, line);
			}
			continue;
		}

		if (target.child)
		{
			if (!childProxyEnabled) continue;
			HookNewProcessInfo child = {};
			child.dwProcessId = target.pid;
			child.processCreateTime = target.creationTime;
			const std::wstring image = !target.path.empty() ? target.path : target.name;
			wcsncpy_s(child.szAppPath, _countof(child.szAppPath), image.c_str(), _TRUNCATE);
			if (!ShouldProxyChildProcess(&child)) continue;
		}

		const BOOL hooked = HookProcess(target.pid, pipeName, target.creationTime);
		const DWORD error = hooked ? ERROR_SUCCESS : GetLastError();
		CString line;
		if (hooked)
		{
			line.Format(L"[Store] %s (%lu) \u00b7 %s hooked\r\n",
				target.name.c_str(), target.pid, target.child ? L"child" : L"new process");
		}
		else if (error == ERROR_NOT_FOUND || !StoreLaunchTargetAlive(target.pid, target.creationTime))
		{
			line.Format(L"[Store] %s (%lu) \u00b7 %s exited before hook\r\n",
				target.name.c_str(), target.pid, target.child ? L"child" : L"new process");
		}
		else
		{
			line.Format(L"[Store] %s (%lu) \u00b7 %s hook failed \u00b7 error=%lu\r\n",
				target.name.c_str(), target.pid, target.child ? L"child" : L"new process", error);
		}
		if (g_MainTab) g_MainTab->AddLogText(0, line);
	}
}

void CPage3::ProcessStoreEvents()
{
	if (m_processingStoreEvents) return;
	KillTimer(TIMER_STORE_LAUNCH);
	m_processingStoreEvents = true;
	struct Reset { bool& flag; ~Reset() { flag = false; } } reset{m_processingStoreEvents};

	const DWORD start = GetTickCount();
	std::vector<StoreLaunchTarget> item;
	StoreLaunchTarget next;
	bool more = false;
	DWORD retryMs = 0;
	size_t completed = 0;
	while (m_storeLaunchLog.TakeNext(next, more, retryMs))
	{
		item.clear();
		item.push_back(std::move(next));
		ProxyStoreLaunchTargets(item);
		if (!more || !GetSafeHwnd()) return;
		if (!StoreLaunchHistory::SliceHasRoom(++completed, GetTickCount() - start))
		{
			// Resume in a later UI message. Input and paint may still be pending.
			PostMessage(WM_STORE_LAUNCH_EVENT);
			return;
		}
	}
	if (retryMs && GetSafeHwnd() && !SetTimer(TIMER_STORE_LAUNCH, retryMs, NULL))
	{
		if (g_MainTab) g_MainTab->AddLogText(0, L"[Store] Could not schedule the pending hook.\r\n");
	}
}

LRESULT CPage3::OnStoreLaunchEvent(WPARAM, LPARAM)
{
	std::vector<std::wstring> lines;
	m_storeLaunchLog.Drain(lines);
	if (g_MainTab)
		for (const auto& line : lines) g_MainTab->AddLogText(0, line.c_str());
	ProcessStoreEvents();
	return 0;
}

static bool QueryChildImageIfAlive(DWORD pid, ULONGLONG expectedCreationTime, std::wstring& path)
{
	path.clear();
	const DWORD access = SYNCHRONIZE |
		(IsVistaOrLater() ? 0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */ : PROCESS_QUERY_INFORMATION);
	HANDLE process = OpenProcess(access, FALSE, pid);
	if (!process)
		return true;
	FILETIME created, exited, kernel, user;
	const bool matches = GetProcessTimes(process, &created, &exited, &kernel, &user) &&
		(((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime) == expectedCreationTime;
	const bool alive = matches && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
	if (alive)
	{
		TCHAR imagePath[MAX_PATH] = { 0 };
		if (GetProcessFullPath(process, imagePath, _countof(imagePath)) && imagePath[0])
			path = imagePath;
	}
	CloseHandle(process);
	return alive;
}

static bool ChildNeedsElevationForAttach(DWORD pid, ULONGLONG expectedCreationTime, bool& stillAlive)
{
	stillAlive = false;
	const DWORD access = SYNCHRONIZE |
		(IsVistaOrLater() ? 0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */ : PROCESS_QUERY_INFORMATION);
	HANDLE process = OpenProcess(access, FALSE, pid);
	if (!process)
	{
		stillAlive = (GetLastError() == ERROR_ACCESS_DENIED);
		return false;
	}
	FILETIME created, exited, kernel, user;
	const bool matches = GetProcessTimes(process, &created, &exited, &kernel, &user) &&
		(((ULONGLONG)created.dwHighDateTime << 32) | created.dwLowDateTime) == expectedCreationTime;
	stillAlive = matches && WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
	if (!stillAlive)
	{
		CloseHandle(process);
		return false;
	}

	HANDLE token = NULL;
	if (!OpenProcessToken(process, TOKEN_QUERY, &token))
	{
		const DWORD err = GetLastError();
		CloseHandle(process);
		return HookedChildWatch::ShouldPromptUacForAccessDenied(false, err, false, false, false, 0);
	}
	CloseHandle(process);

	bool elevated = false;
	bool uiAccess = false;
	bool isAppContainer = false;
	DWORD integrityRid = 0;

	TOKEN_ELEVATION elevationInfo = {};
	DWORD returned = 0;
	if (GetTokenInformation(token, TokenElevation, &elevationInfo, sizeof(elevationInfo), &returned))
		elevated = elevationInfo.TokenIsElevated != 0;

	DWORD uiAccessValue = 0;
	if (GetTokenInformation(token, TokenUIAccess, &uiAccessValue, sizeof(uiAccessValue), &returned))
		uiAccess = uiAccessValue != 0;

	DWORD appContainerValue = 0;
	if (GetTokenInformation(token, static_cast<TOKEN_INFORMATION_CLASS>(29) /* TokenIsAppContainer */,
		&appContainerValue, sizeof(appContainerValue), &returned))
		isAppContainer = appContainerValue != 0;

	BYTE integrityBuffer[256] = {};
	if (GetTokenInformation(token, TokenIntegrityLevel, integrityBuffer, sizeof(integrityBuffer), &returned))
	{
		const TOKEN_MANDATORY_LABEL* label = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(integrityBuffer);
		if (label->Label.Sid)
		{
			const PUCHAR subCount = GetSidSubAuthorityCount(label->Label.Sid);
			if (subCount && *subCount > 0)
				integrityRid = *GetSidSubAuthority(label->Label.Sid, static_cast<DWORD>(*subCount - 1));
		}
	}

	CloseHandle(token);
	return HookedChildWatch::ShouldPromptUacForAccessDenied(
		true, ERROR_SUCCESS, elevated, uiAccess, isAppContainer, integrityRid);
}

void CPage3::ScheduleHookedChildWatch(DWORD intervalMs)
{
	if (!GetSafeHwnd())
		return;
	if (!intervalMs)
	{
		if (m_childWatchIntervalMs)
		{
			KillTimer(TIMER_HOOKED_CHILD_WATCH);
			m_childWatchIntervalMs = 0;
		}
		return;
	}
	if (m_childWatchIntervalMs == intervalMs)
		return;
	if (SetTimer(TIMER_HOOKED_CHILD_WATCH, intervalMs, NULL))
		m_childWatchIntervalMs = intervalMs;
}

void CPage3::OnProxyStateChanged(BOOL running)
{
	m_helperRequests.clear();
	m_hookedChildAttempted.clear();
	m_hookedChildObserved.clear();
	m_elevatedChildDeclined.Reset();
	m_childWatchBurstUntil = 0;
	ScheduleHookedChildWatch(0);

	if (running)
	{
		FILETIME now = {};
		GetSystemTimeAsFileTime(&now);
		const ULONGLONG nowTicks = (static_cast<ULONGLONG>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
		m_hookedChildWatchStartTime = nowTicks > HookedChildWatch::StartupMarginTicks
			? nowTicks - HookedChildWatch::StartupMarginTicks
			: 0;
	}
	else
	{
		m_hookedChildWatchStartTime = 0;
	}
}

LRESULT CPage3::OnHookedChildBurst(WPARAM, LPARAM)
{
	if (!g_MainTab || !g_MainTab->IsProxyRunning())
		return 0;
	DWORD until = GetTickCount() + HookedChildWatch::BurstDurationMs;
	if (!until)
		until = 1;
	m_childWatchBurstUntil = until;
	ScheduleHookedChildWatch(HookedChildWatch::BurstScanIntervalMs);
	return 0;
}

void CPage3::CheckHookedChildren(const ProxyProcessIdentity::Snapshot* existingSnapshot)
{
	if (m_processingHookedChildren || m_terminating)
		return;
	m_processingHookedChildren = true;
	struct Reset { bool& flag; ~Reset() { flag = false; } } reset{ m_processingHookedChildren };

	const DWORD nowTick = GetTickCount();
	if (m_childWatchBurstUntil && !HookedChildWatch::IsBurstActive(nowTick, m_childWatchBurstUntil))
		m_childWatchBurstUntil = 0;

	IProxyReceptionCentre* prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : NULL;
	if (!prc || !m_processRegistry)
	{
		ScheduleHookedChildWatch(0);
		return;
	}

	ProxySettingsInfo settings = {};
	CPage1* page1 = g_MainTab ? g_MainTab->GetPage1() : NULL;
	if (!page1 || !page1->GetProxySettings(&settings) || !settings.bHookCreateProcess)
	{
		ScheduleHookedChildWatch(0);
		return;
	}

	std::vector<HookProcessIdentityInfo> hookedParents;
	DWORD capacity = 64;
	for (int attempt = 0; attempt < 4; ++attempt)
	{
		hookedParents.resize(capacity);
		const DWORD required = m_processRegistry->SnapshotHooked(&hookedParents[0], capacity);
		if (required <= capacity)
		{
			hookedParents.resize(required);
			break;
		}
		capacity = required + 32;
		hookedParents.clear();
	}
	if (hookedParents.empty())
	{
		ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(nowTick, m_childWatchBurstUntil, 0));
		return;
	}

	ProxyProcessIdentity::Snapshot localSnap;
	const ProxyProcessIdentity::Snapshot* snapPtr = existingSnapshot;
	if (!snapPtr || !snapPtr->complete)
	{
		if (!ProxyProcessIdentity::QuerySnapshot(localSnap) || !localSnap.complete)
		{
			ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(nowTick, m_childWatchBurstUntil, 0));
			return;
		}
		snapPtr = &localSnap;
	}
	const ProxyProcessIdentity::Snapshot& snap = *snapPtr;

	StoreLaunchHistory::PruneExited(m_hookedChildAttempted, snap);
	HookedChildWatch::PruneObserved(m_hookedChildObserved, snap);

	DWORD currentSessionId = 0;
	const DWORD currentPid = GetCurrentProcessId();
	if (!ProcessIdToSessionId(currentPid, &currentSessionId))
	{
		ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(nowTick, m_childWatchBurstUntil, 0));
		return;
	}

	const std::vector<HookedChildWatch::Candidate> candidates = HookedChildWatch::FindReparentedChildren(
		snap,
		hookedParents,
		currentSessionId,
		currentPid,
		m_hookedChildWatchStartTime,
		m_hookedChildAttempted);

	std::vector<HookedChildWatch::Candidate> ready;
	DWORD minPendingDelayMs = 0;
	for (size_t i = 0; i < candidates.size(); ++i)
	{
		const HookedChildWatch::Candidate& c = candidates[i];
		const std::pair<DWORD, ULONGLONG> key(c.pid, c.creationTime);
		auto obs = m_hookedChildObserved.find(key);
		if (obs == m_hookedChildObserved.end())
			obs = m_hookedChildObserved.insert(std::make_pair(key, nowTick)).first;
		// Measure stability only from when the process was first seen running
		// (not suspended), so a slow CREATE_SUSPENDED child cannot trigger an
		// immediate attach the moment its main thread resumes.
		const DWORD delayMs = HookedChildWatch::RunningStabilityDelayMs(nowTick - obs->second);
		if (delayMs > 0)
		{
			if (!minPendingDelayMs || delayMs < minPendingDelayMs)
				minPendingDelayMs = delayMs;
			continue;
		}
		ready.push_back(c);
	}

	if (ready.empty())
	{
		ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(nowTick, m_childWatchBurstUntil, minPendingDelayMs));
		return;
	}

	char pipeName[MAX_PATH] = "\0";
	if (!prc->GetPRCPipeName(pipeName, MAX_PATH))
	{
		ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(nowTick, m_childWatchBurstUntil, minPendingDelayMs));
		return;
	}

	std::vector<DeniedChildTarget> deniedTargets;
	const BOOL canElevate = IsVistaOrLater() && !ProxyLaneIsCurrentProcessElevated();

	for (size_t i = 0; i < ready.size(); ++i)
	{
		const HookedChildWatch::Candidate& target = ready[i];
		const std::pair<DWORD, ULONGLONG> key(target.pid, target.creationTime);
		m_hookedChildObserved.erase(key);
		if (!m_hookedChildAttempted.insert(key).second)
			continue;

		// Atomically claim ownership in the shared registry so children already
		// reported/handled by CreateProcessInternalW (injecting, succeeded,
		// filter-excluded, or failed) are never touched concurrently or retried.
		if (!m_processRegistry->TryClaimAutoAttachChild(target.pid, target.creationTime))
			continue;

		std::wstring imagePath;
		if (!QueryChildImageIfAlive(target.pid, target.creationTime, imagePath))
			continue;

		const std::wstring imageOrName = !imagePath.empty() ? imagePath : target.name;
		if (HookedChildWatch::IsIgnoredSystemHelper(imageOrName) ||
			(!imagePath.empty() && LaunchShortcut::IsProxyLaneExecutable(imagePath.c_str())))
			continue;

		HookNewProcessInfo child = {};
		child.dwProcessId = target.pid;
		child.processCreateTime = target.creationTime;
		wcsncpy_s(child.szAppPath, _countof(child.szAppPath), imageOrName.c_str(), _TRUNCATE);
		if (!ShouldProxyChildProcess(&child))
			continue;

		SetLastError(ERROR_SUCCESS);
		const BOOL hooked = HookProcess(target.pid, pipeName, target.creationTime);
		const DWORD error = hooked ? ERROR_SUCCESS : GetLastError();
		if (hooked)
		{
			if (g_MainTab)
			{
				CString line;
				line.Format(L"[Child] %s (%lu) \x00b7 auto-attached (parent=%lu)\r\n",
					target.name.c_str(), target.pid, target.parentPid);
				g_MainTab->AddLogText(0, line);
			}
		}
		else if (canElevate && error == ERROR_ACCESS_DENIED)
		{
			bool targetAlive = false;
			if (!ChildNeedsElevationForAttach(target.pid, target.creationTime, targetAlive))
			{
				if (targetAlive && g_MainTab)
				{
					CString line;
					line.Format(L"[Child] %s (%lu) \x00b7 skipped UAC auto-attach (non-elevated/sandboxed process denied access)\r\n",
						target.name.c_str(), target.pid);
					g_MainTab->AddLogText(0, line);
				}
			}
			else if (m_elevatedChildDeclined.IsDeclined(imagePath, target.name))
			{
				if (g_MainTab)
				{
					CString line;
					line.Format(L"[Child] %s (%lu) \x00b7 skipped UAC auto-attach (declined in this session)\r\n",
						target.name.c_str(), target.pid);
					g_MainTab->AddLogText(0, line);
				}
			}
			else
			{
				// Pre-mark late-attached before submitting so the target's very first
				// TCP connections get SNI sniffing even if they arrive before the async reply.
				if (m_processRegistry)
					m_processRegistry->MarkLateAttached(target.pid, target.creationTime);
				m_helperRequests.emplace_back();
				HelperRequest& request = m_helperRequests.back();
				if (AdminHelper::TryAttachUiAccess(target.pid, target.creationTime, pipeName, request.reply))
				{
					request.target.candidate = target;
					request.target.path = imagePath;
					request.pipeName = pipeName;
					CollectHelperReplies(pipeName, deniedTargets);
					continue;
				}
				m_helperRequests.pop_back();
				if (g_MainTab && DirectGuard::Read().running)
				{
					CString line;
					line.Format(L"[Child] %s (%lu) admin helper unavailable, falling back to UAC.\r\n",
						target.name.c_str(), target.pid);
					g_MainTab->AddLogText(0, line);
				}
				DeniedChildTarget denied;
				denied.candidate = target;
				denied.path = imagePath;
				deniedTargets.push_back(std::move(denied));
			}
		}
		else if (error != ERROR_NOT_FOUND && StoreLaunchTargetAlive(target.pid, target.creationTime))
		{
			if (g_MainTab)
			{
				CString line;
				line.Format(L"[Child] %s (%lu) \x00b7 auto-attach failed \x00b7 error=%lu (parent=%lu)\r\n",
					target.name.c_str(), target.pid, error, target.parentPid);
				g_MainTab->AddLogText(0, line);
			}
		}
	}

	HandleDeniedChildren(pipeName, deniedTargets);

	if (g_MainTab && g_MainTab->IsProxyRunning())
		ScheduleHookedChildWatch(HookedChildWatch::NextIntervalMs(GetTickCount(), m_childWatchBurstUntil, minPendingDelayMs));
	else
		ScheduleHookedChildWatch(0);
}

static VOID CALLBACK NotifyHelperReply(PVOID window, BOOLEAN)
{
	::PostMessageW(static_cast<HWND>(window), WM_HELPER_REPLY, 0, 0);
}

LRESULT CPage3::OnHelperReply(WPARAM, LPARAM)
{
	CheckHelperReplies();
	return 0;
}

void CPage3::CollectHelperReplies(const char* pipeName, std::vector<DeniedChildTarget>& deniedTargets)
{
	for (auto it = m_helperRequests.begin(); it != m_helperRequests.end(); )
	{
		if (it->pipeName != pipeName) { it = m_helperRequests.erase(it); continue; }
		const auto state = it->reply.Poll();
		if (state == AdminHelperIo::AttachReply::Pending)
		{
			it->reply.Watch(NotifyHelperReply, GetSafeHwnd());
			++it;
			continue;
		}

		const auto& target = it->target.candidate;
		const auto& result = it->reply.value;
		CString line;
		if (state == AdminHelperIo::AttachReply::Lost)
		{
			line.Format(L"[Child] %s (%lu) helper disconnected or timed out before confirmation, skipping duplicate request.\r\n",
				target.name.c_str(), target.pid);
		}
		else if (result.win32Error == ERROR_SUCCESS)
		{
			if (m_processRegistry) m_processRegistry->MarkLateAttached(target.pid, target.creationTime);
			line.Format(L"[Child] %s (%lu) auto-attached via admin helper (parent=%lu)\r\n",
				target.name.c_str(), target.pid, target.parentPid);
		}
		else if (result.win32Error != ERROR_NOT_FOUND &&
			!m_elevatedChildDeclined.IsDeclined(it->target.path, target.name) &&
			StoreLaunchTargetAlive(target.pid, target.creationTime))
		{
			line.Format(L"[Child] %s (%lu) admin helper declined attach (error=%lu, detail=%hs), falling back to UAC.\r\n",
				target.name.c_str(), target.pid, result.win32Error, result.detail);
			deniedTargets.push_back(it->target);
		}
		it = m_helperRequests.erase(it);
		if (g_MainTab && !line.IsEmpty()) g_MainTab->AddLogText(0, line);
	}
}

void CPage3::CheckHelperReplies()
{
	if (m_helperRequests.empty() || m_processingHookedChildren || m_terminating) return;
	m_processingHookedChildren = true;
	struct Reset { bool& flag; ~Reset() { flag = false; } } reset{ m_processingHookedChildren };
	char pipeName[MAX_PATH] = {};
	IProxyReceptionCentre* prc = g_GlobalProxy ? g_GlobalProxy->GetPRCInstance() : nullptr;
	if (!prc || !g_MainTab || !g_MainTab->IsProxyRunning() || !prc->GetPRCPipeName(pipeName, MAX_PATH))
	{
		m_helperRequests.clear();
		return;
	}
	std::vector<DeniedChildTarget> deniedTargets;
	CollectHelperReplies(pipeName, deniedTargets);
	HandleDeniedChildren(pipeName, deniedTargets);
}

void CPage3::HandleDeniedChildren(const char* pipeName, const std::vector<DeniedChildTarget>& deniedTargets)
{
	if (!deniedTargets.empty() && g_MainTab && g_MainTab->IsProxyRunning())
	{
		for (size_t offset = 0; offset < deniedTargets.size(); offset += PROXYLANE_ELEVATED_ATTACH_MAX_TARGETS)
		{
			if (!g_MainTab || !g_MainTab->IsProxyRunning())
				break;
			const size_t batchSize = min(
				static_cast<size_t>(PROXYLANE_ELEVATED_ATTACH_MAX_TARGETS),
				deniedTargets.size() - offset);
			std::vector<ProxyLaneElevatedAttachTarget> batch(batchSize);
			for (size_t i = 0; i < batchSize; ++i)
			{
				batch[i].pid = deniedTargets[offset + i].candidate.pid;
				batch[i].creationTime = deniedTargets[offset + i].candidate.creationTime;
			}

			std::vector<DWORD> elevatedResults;
			bool batchCancelled = false;
			AttachElevatedTargets(GetSafeHwnd(), pipeName, batch, elevatedResults, batchCancelled);
			if (batchCancelled)
			{
				for (size_t remaining = offset; remaining < deniedTargets.size(); ++remaining)
					m_elevatedChildDeclined.MarkDeclined(deniedTargets[remaining].path, deniedTargets[remaining].candidate.name);
				if (g_MainTab)
				{
					CString line;
					line.Format(L"[Child] Elevated auto-attach cancelled by UAC (%u process(es)); suppressing further UAC prompts for these images in this session.\r\n",
						static_cast<unsigned int>(deniedTargets.size() - offset));
					g_MainTab->AddLogText(0, line);
				}
				break;
			}

			for (size_t i = 0; i < batchSize; ++i)
			{
				const DeniedChildTarget& item = deniedTargets[offset + i];
				const DWORD result = i < elevatedResults.size() ? elevatedResults[i] : ERROR_GEN_FAILURE;
				if (result == ERROR_SUCCESS)
				{
					if (g_MainTab)
					{
						CString line;
						line.Format(L"[Child] %s (%lu) \x00b7 auto-attached via UAC (parent=%lu)\r\n",
							item.candidate.name.c_str(), item.candidate.pid, item.candidate.parentPid);
						g_MainTab->AddLogText(0, line);
					}
				}
				else
				{
					if (result == ERROR_ACCESS_DENIED)
						m_elevatedChildDeclined.MarkDeclined(item.path, item.candidate.name);
					if (g_MainTab)
					{
						CString line;
						line.Format(L"[Child] %s (%lu) \x00b7 elevated auto-attach failed \x00b7 error=%lu (parent=%lu)\r\n",
							item.candidate.name.c_str(), item.candidate.pid, result, item.candidate.parentPid);
						g_MainTab->AddLogText(0, line);
					}
				}
			}
		}
	}
}

void CPage3::OnTimer(UINT_PTR nIDEvent)
{
	if (nIDEvent == TIMER_STORE_LAUNCH)
	{
		ProcessStoreEvents();
		return;
	}
	if (nIDEvent == TIMER_HOOKED_CHILD_WATCH)
	{
		CheckHookedChildren();
		return;
	}
	if (nIDEvent == TIMER_PROCESS_FILTER)
	{
		if (m_btnWindowFinder.IsTracking() || m_pendingFinderTarget || m_terminating) return;
		KillTimer(TIMER_PROCESS_FILTER);
		if (ReadProcessFilter()) BeginFilteredUpdate(true);
		return;
	}
	if (nIDEvent == TIMER_PROCESS_RESULT) { PollProcessList(); return; }
	if (nIDEvent == TIMER_BROWSER_LAUNCH) { CheckBrowserLaunches(); return; }
	if (nIDEvent == TIMER_LAUNCH_PANEL)
	{
		if (IsWindowVisible() && !m_recentLaunching) RefreshLaunchPanel();
		return;
	}
	// TODO: 在此添加消息处理程序代码和/或调用默认值
	switch(nIDEvent)
	{
	case TIMER_PROCESS_REGISTRY:
		if (m_processRegistry) m_processRegistry->PruneExited();
		{
			ProxySettingsInfo settings = {};
			CPage1* page1 = g_MainTab ? g_MainTab->GetPage1() : NULL;
			const bool childProxyEnabled = page1 && page1->GetProxySettings(&settings) &&
				settings.bHookCreateProcess != FALSE;
			const bool shouldCheckChildren = !m_childWatchIntervalMs &&
				childProxyEnabled &&
				g_MainTab && g_MainTab->IsProxyRunning() &&
				m_processRegistry && m_processRegistry->SnapshotHooked(NULL, 0) > 0;
			if (!m_storeLaunchAttempted.empty() || !m_hookedChildAttempted.empty() ||
				!m_hookedChildObserved.empty() || shouldCheckChildren)
			{
				ProxyProcessIdentity::Snapshot snapshot;
				if (ProxyProcessIdentity::QuerySnapshot(snapshot))
				{
					StoreLaunchHistory::PruneExited(m_storeLaunchAttempted, snapshot);
					StoreLaunchHistory::PruneExited(m_hookedChildAttempted, snapshot);
					HookedChildWatch::PruneObserved(m_hookedChildObserved, snapshot);
					if (shouldCheckChildren)
						CheckHookedChildren(&snapshot);
				}
			}
		}
		break;
	case TIMER_PSLIST:
		{
			// Hidden pages and a hidden top-level window still receive WM_TIMER.
			// Avoid enumerating every process while the list cannot be seen.
			if (IsWindowVisible() && m_processesExpanded && !m_btnWindowFinder.IsTracking() && !m_terminating)
				UpdatePslist(FALSE);
		}
		break;
	case TIMER_LAUNCHED_PROCESS:
		if (!IsWindowVisible() || !m_ListCtrl.IsWindowVisible())
		{
			CancelLaunchSelection();
			break;
		}
		if (!m_terminating && m_launchedProcessId)
		{
			if (GetTickCount() - m_launchSelectionTick >= 2000) CancelLaunchSelection();
			else { UpdatePslist(FALSE); TrySelectLaunchedProcess(); }
		}
		break;
	}

}

void CPage3::OnPageActivated()
{
	RefreshLaunchPanel();
	if (m_processesExpanded && !m_btnWindowFinder.IsTracking())
		UpdatePslist(TRUE);
}

BOOL CPage3::ShouldInjectNewProcess(LPHookNewProcessInfo lphnpi)
{
	return ShouldProxyChildProcess(lphnpi);
}

BOOL CPage3::ShouldProxyChildProcess(LPHookNewProcessInfo lphnpi)
{
	BOOL bShouldInject = TRUE;
	LPCTSTR skippedReason = NULL;
	{
		CSingleLock filterLock(&g_childFilterLock, TRUE);
		if (g_ChildInjectFilter.bEnabled && !g_ChildInjectFilter.patterns.empty())
		{
			BOOL bMatched = FALSE;
			if (lphnpi->szAppPath[0])
			{
				for (size_t i = 0; i < g_ChildInjectFilter.patterns.size(); i++)
				{
					if (PathMatchSpecW(lphnpi->szAppPath, g_ChildInjectFilter.patterns[i]))
					{
						bMatched = TRUE;
						break;
					}
				}
			}

			bShouldInject = (g_ChildInjectFilter.nMode == CHILDFILTER_MODE_INCLUDE)
				? bMatched : !bMatched;
			if (!bShouldInject)
				skippedReason = g_ChildInjectFilter.nMode == CHILDFILTER_MODE_INCLUDE
					? _T("log.process_skipped_not_included") : _T("log.process_skipped_excluded");
		}
	}

	if (!bShouldInject && lphnpi->dwProcessId)
	{
		CPage2* page2 = g_MainTab ? g_MainTab->GetPage2() : NULL;
		if (page2)
			page2->LogProcessEvent(lphnpi->dwProcessId, lphnpi->szAppPath,
				skippedReason);
	}
	return bShouldInject;
}

AppLaunchResult CPage3::InjectNewProcess(LPHookNewProcessInfo lphnpi)
{
	HookNewProcessInfo hnpi = *lphnpi;
	HANDLE hProcess;
	int bRet;
	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;

	if(!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()))
	{
		SetLastError(ERROR_PIPE_NOT_CONNECTED);
		return APP_LAUNCH_INJECTION_FAILED;
	}
	if(!pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		SetLastError(ERROR_PIPE_NOT_CONNECTED);
		return APP_LAUNCH_INJECTION_FAILED;
	}

	hProcess = OpenProcess(PROCESS_ALL_ACCESS, 0, hnpi.dwProcessId);
	if (!hProcess)
		return APP_LAUNCH_INJECTION_FAILED;

	if (!ShouldProxyChildProcess(&hnpi))
	{
		CloseHandle(hProcess);
		SetLastError(ERROR_ACCESS_DISABLED_BY_POLICY);
		return APP_LAUNCH_POLICY_BLOCKED;
	}

	CPage2 *pPage2 = g_MainTab->GetPage2();
	SetLastError(ERROR_SUCCESS);
	bRet = InjectDll(hProcess, hnpi.dwProcessId, hnpi.dwThreadId, szPipeName);
	const DWORD injectionError = bRet > 0 ? ERROR_SUCCESS : GetLastError();
	pPage2->OnChildInjectionResult(&hnpi, bRet > 0);
	if (bRet <= 0)
	{
		CString text;
		text.Format(L"Injection failed: PID %lu, target=\"%s\", Win32=%lu (0x%08lX).\r\n",
			hnpi.dwProcessId, hnpi.szAppPath, injectionError, injectionError);
		g_GlobalProxy->GetLogInstance()->LogText(text);
	}
	CloseHandle(hProcess);
	SetLastError(injectionError);
	return bRet > 0 ? APP_LAUNCH_SUCCESS : APP_LAUNCH_INJECTION_FAILED;
}

void CPage3::LogNewProxyTask(const LPPRCClient lpC)
{

}

void CPage3::LogText(LPCWSTR lpText)
{
}


BOOL IsLnk(LPCTSTR pFileName)
{
	size_t nLen = _tcslen(pFileName);

	if (nLen > 3)
	{
		if (_tcsicmp(_T(".lnk"), &pFileName[nLen-4]) == 0)
		{
			return TRUE;
		}
	}

	return FALSE;
}


int GetAppFolderPath(TCHAR *pAppPath, TCHAR *pDirBuf)
{
	TCHAR szAppPath[MAX_PATH];
	TCHAR *pLastSlash = NULL;

	if (!PathCanonicalize(szAppPath, pAppPath))
		return 0;

	pLastSlash = _tcsrchr(szAppPath, '\\');
	if (!pLastSlash)
		return 0;

	*pLastSlash = '\0';

	return _stprintf(pDirBuf, szAppPath);
}


void CPage3::OnDropAppFile(TCHAR *pFileName)
{
	std::vector<CString> noExtraArguments;
	LaunchAndProxyApp(pFileName, noExtraArguments, FALSE);
}

AppLaunchResult CPage3::LaunchAutomationApplication(const AutomationOptions& options, AutomationProcessIdentity* process)
{
	if (process) ZeroMemory(process, sizeof(*process));
	if (options.packaged)
	{
		CString arguments = options.initialArguments;
		for (size_t i = 0; i < options.targetArguments.size(); ++i)
		{
			if (!arguments.IsEmpty()) arguments += L" ";
			arguments += QuoteCommandLineArgument(options.targetArguments[i]);
		}
		return LaunchPackagedAppById(options.targetPath, arguments, NULL, process);
	}
	AppLaunchResult result = LaunchAndProxyApp(options.targetPath, options.targetArguments, TRUE,
		options.elevated ? APP_LAUNCH_ELEVATION_FORCE_ADMIN : APP_LAUNCH_ELEVATION_AUTO,
		options.initialArguments, options.workingDirectory, process, options.literalArguments, options.showWindow,
		options.waitExit && options.literalArguments && options.showWindow >= 0);
	if (result != APP_LAUNCH_SUCCESS && options.waitExit && options.literalArguments) {
		CString message;
		message.Format(L"[Shell] Failed \x00b7 stage=LaunchAndProxyApp \x00b7 result=%d \x00b7 target=%s \x00b7 cwd=%s \x00b7 no direct fallback",
			static_cast<int>(result), static_cast<LPCWSTR>(ShellLaunchDiagnostics::Field(options.targetPath)),
			static_cast<LPCWSTR>(ShellLaunchDiagnostics::Field(options.workingDirectory)));
		if (g_MainTab) g_MainTab->AddLogText(0, message);
	}
	return result;
}

AppLaunchResult CPage3::LaunchAndProxyApp(
	LPCTSTR fileName,
	const std::vector<CString>& extraArguments,
	BOOL strictInjection,
	AppLaunchElevationMode elevationMode,
	const CString& initialArguments,
	const CString& initialWorkingDirectory, AutomationProcessIdentity* process, BOOL literalArguments, int showWindow, BOOL shellLaunch)
{
	m_launchInjectionError = ERROR_SUCCESS;
	if (!fileName || !fileName[0])
		return APP_LAUNCH_INVALID_TARGET;

	STARTUPINFO si = {0};
	si.cb = sizeof(si);
	if (showWindow >= 0) { si.dwFlags |= STARTF_USESHOWWINDOW; si.wShowWindow = static_cast<WORD>(showWindow); }

	PROCESS_INFORMATION pi = {0};
	int ret;

	HookNewProcessInfo hnpi = {0};
	TCHAR szTargetPath[MAX_PATH+1024];
	CString launchArguments = initialArguments;
	TCHAR szBaseDir[MAX_PATH] = _T("\0");
	PVOID WowRedirOldValue = NULL;

	ZeroMemory(szTargetPath, sizeof(szTargetPath));
	if (initialWorkingDirectory.GetLength() >= _countof(szBaseDir))
		return APP_LAUNCH_INVALID_TARGET;
	_tcscpy(szBaseDir, initialWorkingDirectory);

	myWow64DisableWow64FsRedirection(&WowRedirOldValue);

	if (IsLnk(fileName))
	{
		InstalledApplications::Application shortcut;
		if (!InstalledApplications::ResolveShortcut(fileName, shortcut))
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_INVALID_TARGET;
		}
		launchArguments = shortcut.arguments;
		if (!initialArguments.IsEmpty())
		{
			if (!launchArguments.IsEmpty()) launchArguments += L" ";
			launchArguments += initialArguments;
		}
		if (shortcut.IsPackaged())
		{
			for (size_t i = 0; i < extraArguments.size(); ++i)
			{
				if (!launchArguments.IsEmpty()) launchArguments += _T(" ");
				launchArguments += QuoteCommandLineArgument(extraArguments[i]);
			}
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return LaunchPackagedAppById(shortcut.aumid, launchArguments, NULL, process);
		}
		if (shortcut.path.GetLength() >= _countof(szTargetPath) ||
			shortcut.workingDirectory.GetLength() >= _countof(szBaseDir))
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_INVALID_TARGET;
		}
		_tcscpy(szTargetPath, shortcut.path);
		if (!shortcut.workingDirectory.IsEmpty()) _tcscpy(szBaseDir, shortcut.workingDirectory);
		if (showWindow == SW_SHOWNORMAL) si.wShowWindow = static_cast<WORD>(shortcut.showWindow);
	}else
	{
		_tcsncpy(szTargetPath, fileName, _countof(szTargetPath) - 1);
		if (!szBaseDir[0]) GetAppFolderPath(szTargetPath, szBaseDir);
	}

	// Last line of defense for every launch entry point, including unattended CLI.
	if (LaunchShortcut::IsProxyLaneExecutable(szTargetPath) || IsLnk(szTargetPath))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_INVALID_TARGET;
	}
	DWORD targetAttributes = GetFileAttributes(szTargetPath);
	if (!szTargetPath[0] ||
		targetAttributes == INVALID_FILE_ATTRIBUTES ||
		(targetAttributes & FILE_ATTRIBUTE_DIRECTORY))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_INVALID_TARGET;
	}

	CString manifestDir;
	if (PackagedAppSupport::IsPackagedAppPath(szTargetPath, manifestDir))
	{
		AppLaunchResult pkgResult = LaunchPackagedAppAndProxy(szTargetPath, manifestDir, extraArguments, launchArguments, process);
		if (pkgResult == APP_LAUNCH_SUCCESS)
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return APP_LAUNCH_SUCCESS;
		}
		if (pkgResult == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
		{
			myWow64RevertWow64FsRedirection(WowRedirOldValue);
			return pkgResult;
		}
		// 若包模式激活失败（如未向系统注册/解压目录），自动降级尝试下方常规 CreateProcess
	}

	if (!szBaseDir[0])
		GetAppFolderPath(szTargetPath, szBaseDir);

	for (size_t i = 0; i < extraArguments.size(); ++i)
	{
		if (!launchArguments.IsEmpty()) launchArguments += L" ";
		launchArguments += QuoteCommandLineArgument(extraArguments[i]);
	}
	CString expandedArguments;
	if (literalArguments) expandedArguments = launchArguments;
	else if (!ExpandLaunchEnvironment(launchArguments, expandedArguments))
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	CString commandLine = QuoteCommandLineArgument(szTargetPath);
	if (!expandedArguments.IsEmpty()) commandLine += L" " + expandedArguments;

	const BrowserLaunchWatch::Observation browserObservation = CaptureBrowserCandidates(szTargetPath, shellLaunch);
	if (elevationMode == APP_LAUNCH_ELEVATION_FORCE_ADMIN)
	{
		myWow64RevertWow64FsRedirection(WowRedirOldValue);
		DWORD launchedPid;
		ULONGLONG launchedTime;
		const DWORD started = GetTickCount();
		AppLaunchResult result = LaunchElevatedAndProxy(
			GetSafeHwnd(),
			szTargetPath,
			commandLine,
			szBaseDir[0] == 0 ? NULL : szBaseDir, launchedPid, launchedTime);
		if (result == APP_LAUNCH_SUCCESS)
		{
			SetAutomationProcessIdentity(process, launchedPid, launchedTime);
			WatchBrowserLaunch(browserObservation, launchedPid, launchedTime, started);
			RefreshLaunchedProcess(launchedPid, NULL, launchedTime);
		}
		return result;
	}

	LPTSTR mutableCommandLine = commandLine.GetBuffer();
	ret = CreateProcess(
		szTargetPath,
		mutableCommandLine,
		0,
		0,
		0,
		CREATE_SUSPENDED,
		0,
		szBaseDir[0] == 0 ? NULL : szBaseDir,
		&si,
		&pi);
	const DWORD createProcessError = ret ? ERROR_SUCCESS : GetLastError();
	commandLine.ReleaseBuffer();

	myWow64RevertWow64FsRedirection(WowRedirOldValue);

	if (!ret)
	{
		if (createProcessError == ERROR_ELEVATION_REQUIRED)
		{
			DWORD launchedPid;
			ULONGLONG launchedTime;
			const DWORD started = GetTickCount();
			AppLaunchResult result = LaunchElevatedAndProxy(
				GetSafeHwnd(),
				szTargetPath,
				commandLine,
				szBaseDir[0] == 0 ? NULL : szBaseDir, launchedPid, launchedTime);
			if (result == APP_LAUNCH_SUCCESS)
			{
				SetAutomationProcessIdentity(process, launchedPid, launchedTime);
				WatchBrowserLaunch(browserObservation, launchedPid, launchedTime, started);
				RefreshLaunchedProcess(launchedPid, NULL, launchedTime);
			}
			return result;
		}
#ifndef APPMODEL_ERROR_NO_PACKAGE
#define APPMODEL_ERROR_NO_PACKAGE 15700L
#endif
		if (createProcessError == APPMODEL_ERROR_NO_PACKAGE)
		{
			CString fallbackManifestDir;
			if (PackagedAppSupport::FindManifestDir(szTargetPath, fallbackManifestDir))
			{
				AppLaunchResult pkgResult = LaunchPackagedAppAndProxy(
					szTargetPath,
					fallbackManifestDir,
					extraArguments,
					launchArguments, process);
				if (pkgResult == APP_LAUNCH_SUCCESS)
				{
					return APP_LAUNCH_SUCCESS;
				}
				if (pkgResult == APP_LAUNCH_PACKAGED_INJECTION_FAILED)
					return pkgResult;
			}
		}
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	hnpi.dwProcessId = pi.dwProcessId;
	hnpi.dwThreadId = pi.dwThreadId;

#ifdef UNICODE
	wcsncpy(hnpi.szCommandLine, commandLine, MAX_PATH - 1);
#else
#error unicode required
#endif
	if (!ResolveChildAppPath(pi.hProcess, hnpi.szAppPath, MAX_PATH) ||
		!hnpi.szAppPath[0])
	{
		// XP 下挂起进程的模块信息可能尚未就绪；回退显示用户传入的文件名。
#ifdef UNICODE
		wcsncpy(hnpi.szAppPath, fileName, MAX_PATH - 1);
		hnpi.szAppPath[MAX_PATH - 1] = L'\0';
#else
#error unicode required
#endif
	}

    hnpi.processCreateTime = ProcessActions::CreationTime(pi.hProcess);
    SetAutomationProcessIdentity(process, pi.dwProcessId, hnpi.processCreateTime);
    RecordProcessCreation(g_GlobalProxy ? g_GlobalProxy->GetTlsControl() : NULL,
        MakeProcessCreationNotice(hnpi), "launcher");
	const AppLaunchResult injectionResult = InjectNewProcess(&hnpi);
	const BOOL injectionSucceeded = injectionResult == APP_LAUNCH_SUCCESS;
	if (!injectionSucceeded && strictInjection)
	{
		m_launchInjectionError = injectionResult == APP_LAUNCH_POLICY_BLOCKED ? ERROR_SUCCESS : GetLastError();
		TerminateProcess(pi.hProcess, injectionResult == APP_LAUNCH_POLICY_BLOCKED ?
			AUTOMATION_EXIT_POLICY_BLOCKED : AUTOMATION_EXIT_INJECTION_FAILED);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		return injectionResult;
	}

	const DWORD resumedAt = GetTickCount();
	if (ResumeThread(pi.hThread) == (DWORD)-1)
	{
		TerminateProcess(pi.hProcess, AUTOMATION_EXIT_CREATE_PROCESS_FAILED);
		CloseHandle(pi.hProcess);
		CloseHandle(pi.hThread);
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	if (injectionSucceeded)
		WatchBrowserLaunch(browserObservation, pi.dwProcessId, hnpi.processCreateTime, resumedAt);
	RefreshLaunchedProcess(pi.dwProcessId, pi.hProcess);
	CloseHandle(pi.hProcess);
	CloseHandle(pi.hThread);
	return APP_LAUNCH_SUCCESS;
}

AppLaunchResult CPage3::LaunchPackagedAppAndProxy(
	LPCTSTR fileName,
	const CString& manifestDir,
	const std::vector<CString>& extraArguments,
	const CString& initialArguments, AutomationProcessIdentity* process)
{
	CString aumid, packageFullName;
	if (!PackagedAppSupport::ResolvePackagedAppAumid(fileName, manifestDir, aumid, packageFullName))
		return APP_LAUNCH_INVALID_TARGET;
	CString arguments = initialArguments;
	for (size_t i = 0; i < extraArguments.size(); ++i)
	{
		if (!arguments.IsEmpty()) arguments += _T(" ");
		arguments += QuoteCommandLineArgument(extraArguments[i]);
	}
	return LaunchPackagedAppById(aumid, arguments, NULL, process);
}

AppLaunchResult CPage3::LaunchPackagedAppById(LPCTSTR aumid, const CString& arguments, AppLauncherResult* outcome, AutomationProcessIdentity* process)
{
	if (outcome) { ZeroMemory(outcome,sizeof(*outcome)); outcome->error=ERROR_GEN_FAILURE; }
	if (!aumid || !aumid[0]) return APP_LAUNCH_INVALID_TARGET;
	CString expandedArguments;
	if (!ExpandLaunchEnvironment(arguments, expandedArguments))
	{
		if (outcome) outcome->error = GetLastError();
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	TCHAR szModulePath[MAX_PATH] = { 0 };
	if (GetModuleFileName(NULL, szModulePath, _countof(szModulePath)))
	{
		szModulePath[_countof(szModulePath) - 1] = _T('\0');
		TCHAR szAppDir[MAX_PATH] = { 0 };
		GetAppFolderPath(szModulePath, szAppDir);
		PackagedAppSupport::EnsureAppContainerAccess(szAppDir);
	}

	char szPipeName[MAX_PATH] = "\0";
	IProxyReceptionCentre *pPRC = NULL;
	if (!g_GlobalProxy || !(pPRC = g_GlobalProxy->GetPRCInstance()) || !pPRC->GetPRCPipeName(szPipeName, MAX_PATH))
	{
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}

	// 激活前解析函数；局部变量允许界面与 PRC 工作线程并发调用。
	typedef LONG (NTAPI *pfnNtSuspendProcess)(HANDLE ProcessHandle);
	typedef LONG (NTAPI *pfnNtResumeProcess)(HANDLE ProcessHandle);
	pfnNtSuspendProcess s_pfnNtSuspendProcess = NULL;
	pfnNtResumeProcess s_pfnNtResumeProcess = NULL;
	HMODULE hNtdll = GetModuleHandle(_T("ntdll.dll"));
	if (hNtdll)
	{
		s_pfnNtSuspendProcess = reinterpret_cast<pfnNtSuspendProcess>(
			GetProcAddress(hNtdll, "NtSuspendProcess"));
		s_pfnNtResumeProcess = reinterpret_cast<pfnNtResumeProcess>(
			GetProcAddress(hNtdll, "NtResumeProcess"));
	}

	DWORD processId = 0;
	HRESULT hr = PackagedAppSupport::ActivatePackagedApp(
		aumid,
		expandedArguments.IsEmpty() ? NULL : static_cast<LPCTSTR>(expandedArguments),
		&processId);

	if (FAILED(hr) || processId == 0)
	{
		if(outcome) outcome->error=FAILED(hr)?static_cast<DWORD>(hr):ERROR_GEN_FAILURE;
		return APP_LAUNCH_CREATE_PROCESS_FAILED;
	}
	if(outcome) { outcome->error=0; outcome->processId=processId; outcome->hookError=ERROR_GEN_FAILURE; }

	HANDLE hTargetProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, processId);
	if (!hTargetProc)
	{
		if (outcome) outcome->hookError=GetLastError();
		if (!outcome) RefreshLaunchedProcess(processId);
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}
	const ULONGLONG creationTime = ProcessActions::CreationTime(hTargetProc);
	SetAutomationProcessIdentity(process, processId, creationTime);
    if(outcome) {
        HookProcessIdentityInfo identity={};
        if(g_GlobalProxy->GetProcessRegistry()->Get(processId,creationTime,&identity) &&
            identity.hookState==PROCESS_HOOK_STATE_SUCCEEDED) {
            outcome->hookError=0; CloseHandle(hTargetProc); return APP_LAUNCH_SUCCESS;
        }
    }

    // Activation can return an existing process; do not invent a creation event.
    HookNewProcessInfo activated = {};
    activated.dwProcessId = processId;
    activated.processCreateTime = creationTime;
    ResolveChildAppPath(hTargetProc, activated.szAppPath, _countof(activated.szAppPath));
    activated.szAppPath[_countof(activated.szAppPath)-1] = L'\0';
    RecordProcessCreation(g_GlobalProxy->GetTlsControl(), MakeProcessCreationNotice(activated), "launcher_activation");
	// Authorization must finish before freezing the app. It used to query a
	// busy synchronous server pipe, stranding the app while the GUI waited.
	if (!pPRC->AuthorizeProcessPipeAccess(hTargetProc))
	{
		const DWORD error = GetLastError();
		CloseHandle(hTargetProc);
		if (outcome) outcome->hookError=error;
		CString text;
		text.Format(_T("Packaged app pipe authorization failed: PID %lu, error %lu.\r\n"), processId, error);
		g_GlobalProxy->GetLogInstance()->LogText(text);
		if (!outcome) RefreshLaunchedProcess(processId, NULL, creationTime);
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}
    if(outcome && !ShouldProxyChildProcess(&activated)) {
        outcome->hookError=ERROR_ACCESS_DISABLED_BY_POLICY;
        CloseHandle(hTargetProc); return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
    }
	CScopedProcessSuspension suspension(hTargetProc, s_pfnNtSuspendProcess, s_pfnNtResumeProcess);

	// This is post-activation attachment: minimize delay, but do not claim that
	// the application could not execute or send traffic before this point.
	BOOL injected = FALSE;
	const int maxAttempts = 15;
	for (int attempt = 0; attempt < maxAttempts; ++attempt)
	{
		if (HookProcess(processId, szPipeName))
		{
			injected = TRUE;
			break;
		}

		Sleep(attempt < 3 ? 5 : 15);
	}

	if (!suspension.Resume())
	{
		CString text;
		text.Format(_T("Failed to resume packaged app: PID %lu, NTSTATUS 0x%08lX.\r\n"),
			processId, static_cast<ULONG>(suspension.ResumeStatus()));
		g_GlobalProxy->GetLogInstance()->LogText(text);
		injected = FALSE;
	}

    if(outcome && injected) {
        // Wait only after resuming original threads: they may hold the loader lock.
        injected=FALSE; DWORD started=GetTickCount(); outcome->hookError=WAIT_TIMEOUT;
        while(GetTickCount()-started<10000) {
            HookProcessIdentityInfo identity={};
            if(g_GlobalProxy->GetProcessRegistry()->Get(processId,creationTime,&identity)) {
                if(identity.hookState==PROCESS_HOOK_STATE_SUCCEEDED) { injected=TRUE; outcome->hookError=0; break; }
                if(identity.hookState==PROCESS_HOOK_STATE_FAILED) { outcome->hookError=identity.hookError; break; }
            }
            if(WaitForSingleObject(hTargetProc,25)==WAIT_OBJECT_0) { outcome->hookError=ERROR_PROCESS_ABORTED; break; }
        }
    }
	if (!outcome) RefreshLaunchedProcess(processId, NULL, creationTime);
	if (!injected)
	{
		return APP_LAUNCH_PACKAGED_INJECTION_FAILED;
	}

	// The PRC Shell activation path has its own caller. Observe only direct PL launches.
	if (!outcome && !m_storeLaunchLog.Observe(aumid, processId, creationTime) && g_MainTab) {
		CString message;
		message.Format(L"[Store] PID %lu \x00b7 observation unavailable\r\n", processId);
		g_MainTab->AddLogText(0, message);
	}
	return APP_LAUNCH_SUCCESS;
}


BOOL CPage3::GetAppLauncherHostInfo(AppLauncherHostInfo* info)
{
    if(!info || !g_MainTab) return FALSE;
    ZeroMemory(info,sizeof(*info));
    DWORD length=GetModuleFileNameW(NULL,info->executable,MAX_PATH);
    if(!length || length>=MAX_PATH) { ZeroMemory(info,sizeof(*info)); return FALSE; }
    info->version=2; info->processId=GetCurrentProcessId();
    const CString profile = g_MainTab->GetRunningProfileName();
    if (profile.IsEmpty() || profile.GetLength() >= _countof(info->profile)) return FALSE;
    wcscpy_s(info->profile, profile);
    info->creationTime=AppLauncherProtocol::ProcessTime(GetCurrentProcess());
    return info->creationTime!=0;
}

static CString ResolveShellLogProcessName(DWORD pid, ULONGLONG creationTime, LPCWSTR fallback)
{
    HookProcessIdentityInfo identity = {};
    if (!g_GlobalProxy || !g_GlobalProxy->GetProcessRegistry()->Get(pid, creationTime, &identity) || !identity.szAppPath[0])
        return CString(fallback);
    CString path(identity.szAppPath);
    return path.Mid(path.ReverseFind(L'\\') + 1);
}

BOOL CPage3::LaunchAppFromShell(const AppLauncherRequest& request, AppLauncherResult& result)
{
    LaunchPackagedAppById(request.aumid,CString(),&result);
    CString message;
    message.Format(L"AppsFolder activation: %s, requester PID %lu, target PID %lu, launch error 0x%08lX, Hook error %lu.\r\n",
        request.aumid,request.parentPid,result.processId,result.error,result.hookError);
    ATLTRACE(L"%s", static_cast<LPCWSTR>(message));
    if (!result.error && !result.hookError && g_GlobalProxy)
    {
        CString source = ResolveShellLogProcessName(request.parentPid, request.parentCreationTime,
            Localization::Get(_T("log.unknown_process")));
        CString target = ResolveShellLogProcessName(result.processId, 0, request.aumid);
        message = Localization::Format(_T("log.app_launch_success"),
            static_cast<LPCTSTR>(source), request.parentPid,
            static_cast<LPCTSTR>(target), result.processId);
    }
    if(g_GlobalProxy) g_GlobalProxy->GetLogInstance()->LogText(message);
    return TRUE;
}

void CPage3::OnShellHelperChild(const HookNewProcessInfo& child)
{
    if (!BrowserLaunchWatch::Supported(child.szAppPath)) return;
    CSingleLock lock(&m_shellChildLock, TRUE);
    if (m_shellChildStopped) return;
    m_shellChildren.push_back(child);
    if (!::PostMessage(GetSafeHwnd(), WM_SHELL_HELPER_CHILD, 0, 0)) m_shellChildren.pop_back();
}

LRESULT CPage3::OnShellHelperChildMessage(WPARAM, LPARAM)
{
    std::vector<HookNewProcessInfo> children;
    { CSingleLock lock(&m_shellChildLock, TRUE); children.swap(m_shellChildren); }
    for (const auto& child : children) {
        auto observation = CaptureBrowserCandidates(child.szAppPath, TRUE);
        // The target was created suspended in another process. The UI may run
        // after its release; retain only browser instances that predate it.
        auto& candidates = observation.candidates;
        candidates.erase(std::remove_if(candidates.begin(), candidates.end(),
            [&](const BrowserLaunchWatch::Identity& id) { return id.time >= child.processCreateTime; }), candidates.end());
        WatchBrowserLaunch(observation, child.dwProcessId, child.processCreateTime, GetTickCount());
    }
    return 0;
}

BOOL CPage3::ResolveShellLaunchDecision(const ShellLaunchQueryRequest& request, ShellLaunchQueryResponse& response)
{
    ZeroMemory(&response, sizeof(response));
    const ShellUrlLaunch::TargetResolution resolved =
        ShellUrlLaunch::ResolveShellTarget(request.file, request.verb, request.parameters);

    // The host owns this diagnostic. Only the numeric decision goes back over PRC.
    const auto block = [&](HRESULT error, LPCWSTR reason) -> BOOL {
        response.decision = SHELL_LAUNCH_DECISION_BLOCK;
        response.errorCode = HRESULT_FACILITY(error) == FACILITY_WIN32 ? HRESULT_CODE(error) : ERROR_INVALID_PARAMETER;
        const CString caller = ResolveShellLogProcessName(request.callerPid, 0, L"Unknown process");
        const CString message = ShellLaunchDiagnostics::Blocked(caller, request.callerPid,
            L"Host.ResolveTarget", error, request.file, request.directory, reason);
        OutputDebugStringW(message);
        if (g_GlobalProxy) g_GlobalProxy->GetLogInstance()->LogText(message + L"\r\n");
        return TRUE;
    };

    if (resolved.disposition == ShellUrlLaunch::TARGET_DIRECT ||
        resolved.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE)
    {
        if (resolved.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
            LaunchShortcut::IsProxyLaneExecutable(resolved.executable))
            return block(HRESULT_FROM_WIN32(ERROR_INVALID_NAME), L"association points to ProxyLane");
        // Only shortcuts and AppsFolder targets lack an executable at this stage.
        if (!resolved.executable.IsEmpty() && g_GlobalProxy)
        {
            HookNewProcessInfo child = {};
            wcsncpy_s(child.szAppPath, resolved.executable, _TRUNCATE);
            if (!g_GlobalProxy->GetLogInstance()->ShouldInjectNewProcess(&child))
            {
                response.decision = SHELL_LAUNCH_DECISION_PASSTHROUGH;
                return TRUE;
            }
        }
        response.decision = SHELL_LAUNCH_DECISION_USE_HELPER;
        return TRUE;
    }

    if (resolved.disposition == ShellUrlLaunch::TARGET_PASSTHROUGH)
    {
        response.decision = SHELL_LAUNCH_DECISION_PASSTHROUGH;
        if (resolved.reason == L"UIAccess executable")
        {
            HWND pageWnd = GetSafeHwnd();
            if (pageWnd)
                ::PostMessage(pageWnd, WM_HOOKED_CHILD_BURST, 0, 0);
        }
        if (g_GlobalProxy)
        {
            const CString caller = ResolveShellLogProcessName(request.callerPid, 0, L"Unknown process");
            CString message;
            if (request.verb[0] && _wcsicmp(request.verb, L"open"))
            {
                message.Format(L"[Shell] %s (%lu) \x00b7 Passthrough \x00b7 %s \x00b7 verb=%s \x00b7 %s\r\n",
                    static_cast<LPCWSTR>(caller), request.callerPid,
                    request.file, request.verb, static_cast<LPCWSTR>(resolved.reason));
            }
            else
            {
                message.Format(L"[Shell] %s (%lu) \x00b7 Passthrough \x00b7 %s \x00b7 %s\r\n",
                    static_cast<LPCWSTR>(caller), request.callerPid,
                    request.file, static_cast<LPCWSTR>(resolved.reason));
            }
            g_GlobalProxy->GetLogInstance()->LogText(message);
        }
        return TRUE;
    }

    return block(resolved.error, resolved.reason);
}

void CPage3::OnProcessFilterChanged()
{
	if (!m_processesExpanded || !m_onlyHooked.GetSafeHwnd()) return;
	SetTimer(TIMER_PROCESS_FILTER, 150, NULL);
}

bool CPage3::ReadProcessFilter()
{
	if (!m_processSearch.GetSafeHwnd() || !m_onlyHooked.GetSafeHwnd()) return false;
	CString text;
	m_processSearch.GetWindowText(text);
	text.Trim();
	text.MakeLower();
	const bool hooked = m_onlyHooked.GetCheck() == BST_CHECKED;
	if (text == m_filterText && hooked == m_filterHooked) return false;
	m_filterText = text;
	m_filterHooked = hooked;
	return true;
}

void CPage3::BeginFilteredUpdate(bool filterChanged)
{
	if (!m_processesExpanded || !IsWindowVisible()) return;
	std::set<std::pair<DWORD, ULONGLONG>> hooked;
	if (m_filterHooked && m_processRegistry)
	{
		std::vector<HookProcessIdentityInfo> identities(64);
		for (int attempt = 0; attempt < 8; ++attempt)
		{
			DWORD count = m_processRegistry->SnapshotHooked(identities.data(), (DWORD)identities.size());
			if (count > identities.size()) { identities.resize(count + 64); continue; }
			for (DWORD i = 0; i < count; ++i)
				hooked.insert(std::make_pair(identities[i].dwProcessId, identities[i].processCreateTime));
			break;
		}
	}
	m_pendingProcessRows.clear();
	for (const auto& pair : m_processSortData)
	{
		const auto& info = pair.second;
		if (m_filterHooked && !hooked.count(std::make_pair(info.pid, info.startTimeValue))) continue;
		if (!m_filterText.IsEmpty())
		{
			CString text;
			text.Format(L"%lu %s %s", info.pid, info.proname, info.propath);
			text.MakeLower();
			if (text.Find(m_filterText) < 0) continue;
		}
		m_pendingProcessRows.insert(pair);
	}
	m_applyingProcesses = TRUE;
	m_processApplyIndex = static_cast<int>(m_displayedProcesses.size());
	ApplyProcessBatch(filterChanged);
	if (m_applyingProcesses)
		m_pollingProcesses = SetTimer(TIMER_PROCESS_RESULT, 16, NULL) != 0;
}
