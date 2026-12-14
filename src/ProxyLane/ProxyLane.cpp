// ProxyLane.cpp : 定义应用程序的类行为。
//

#include "stdafx.h"
#include "DirectGuard.h"
#include "ConfigStorage.h"
#include "ProxyLane.h"
#include "ProxyLaneDlg.h"
#include "Page3.h"
#include "AutomationOptions.h"
#include "LaunchShortcut.h"
#include "Localization.h"
#include "AppVersion.h"
#include "AppLauncher.h"
#include "ShellUrlLaunch.h"
#include "ShellHelperLifetime.h"

#ifdef _DEBUG
#define new DEBUG_NEW
#endif


// CProxyLaneApp

BEGIN_MESSAGE_MAP(CProxyLaneApp, CWinApp)
	ON_COMMAND(ID_HELP, &CWinApp::OnHelp)
END_MESSAGE_MAP()


// CProxyLaneApp 构造

CProxyLaneApp::CProxyLaneApp()
	: m_automationExitCode(AUTOMATION_EXIT_SUCCESS)
	, m_requiresProfileCommandOwnership(FALSE)
{
	// TODO: 在此处添加构造代码，
	// 将所有重要的初始化放置在 InitInstance 中
}

static BOOL CreateBootstrapEventName(CString& eventName)
{
	GUID guid;
	if (CoCreateGuid(&guid) != S_OK)
		return FALSE;

	WCHAR guidText[64] = { 0 };
	if (!StringFromGUID2(guid, guidText, _countof(guidText)))
		return FALSE;

	eventName.Format(_T("Local\\ProxyLaneAutomation%s"), guidText);
	return TRUE;
}

void CProxyLaneApp::SignalAutomationReady()
{
	ReleaseAutomationLaunchGate();
	if (m_automationOptions.bootstrapEventName.IsEmpty())
		return;

	HANDLE eventHandle = OpenEvent(
		EVENT_MODIFY_STATE,
		FALSE,
		m_automationOptions.bootstrapEventName);
	if (eventHandle)
	{
		SetEvent(eventHandle);
		CloseHandle(eventHandle);
	}
}

BOOL CProxyLaneApp::PrepareAutomationCommandReceiver()
{
	if (!m_automationOptions.enabled)
		return TRUE;
	if (!m_profileCommandBroker.AcquireLaunchGate(m_automationOptions.profileName))
	{
		m_automationExitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED;
		return FALSE;
	}

	int forwardedExitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED;
	AutomationProcessIdentity process = {};
	ProfileCommandForwardResult forwardResult = m_profileCommandBroker.Forward(
		m_automationOptions, forwardedExitCode, process);
	if (forwardResult == PROFILE_COMMAND_HANDLED)
	{
		m_automationExitCode = forwardedExitCode;
		m_profileCommandBroker.ReleaseLaunchGate();
		if (m_automationOptions.waitExit && forwardedExitCode == AUTOMATION_EXIT_SUCCESS)
			SetAutomationTargetExitCode(WaitForAutomationProcess(process));
		return FALSE;
	}
	if (forwardResult == PROFILE_COMMAND_TRANSPORT_FAILED)
	{
		m_automationExitCode = forwardedExitCode;
		m_profileCommandBroker.ReleaseLaunchGate();
		return FALSE;
	}

	m_requiresProfileCommandOwnership = TRUE;
	return TRUE;
}

BOOL CProxyLaneApp::ActivateProfileCommandServer(
	LPCTSTR profileName,
	HWND notifyWindow)
{
	return m_profileCommandBroker.StartServer(profileName, notifyWindow);
}

void CProxyLaneApp::DeactivateProfileCommandServer()
{
	m_profileCommandBroker.StopServer();
}

BOOL CProxyLaneApp::IsProfileCommandServerActive(LPCTSTR profileName) const
{
	return m_profileCommandBroker.IsServerActive(profileName);
}

void CProxyLaneApp::ReleaseAutomationLaunchGate()
{
	m_profileCommandBroker.ReleaseLaunchGate();
}

int CProxyLaneApp::ExitInstance()
{
	m_profileCommandBroker.StopServer();
	m_profileCommandBroker.ReleaseLaunchGate();
	if (m_configImport)
	{
		m_configImport->FinishAfterShutdown();
		m_configImport.reset();
	}
	LaunchShortcut::ReportFailure(m_automationOptions, m_automationExitCode);
	CWinApp::ExitInstance();
	return m_automationExitCode;
}


// 唯一的一个 CProxyLaneApp 对象

CProxyLaneApp theApp;


// CProxyLaneApp 初始化

BOOL CProxyLaneApp::InitInstance()
{
	if (DirectGuard::Dispatch(GetCommandLineW(), m_automationExitCode)) return FALSE;
	// A real process for callers to wait/resume, without UI, configuration writes,
	// profile forwarding, or the normal x86-to-x64 bootstrap.
	DWORD launcherExitCode=0;
	if (RunInternalAppLauncher(GetCommandLineW(),launcherExitCode)) {
		m_automationExitCode=static_cast<int>(launcherExitCode);
		return FALSE;
	}
	// 如果一个运行在 Windows XP 上的应用程序清单指定要
	// 使用 ComCtl32.dll 版本 6 或更高版本来启用可视化方式，
	//则需要 InitCommonControlsEx()。否则，将无法创建窗口。
	INITCOMMONCONTROLSEX InitCtrls;
	InitCtrls.dwSize = sizeof(InitCtrls);
	// 将它设置为包括所有要在应用程序中使用的
	// 公共控件类。
	InitCtrls.dwICC = ICC_WIN95_CLASSES | ICC_LINK_CLASS;
	InitCommonControlsEx(&InitCtrls);

	CWinApp::InitInstance();
	ProcessArchitecture::ProcessInfo selfArchitecture;
	if (!ProcessArchitecture::Query(GetCurrentProcess(), selfArchitecture))
	{
		m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
		return FALSE;
	}
	// The native host initializes storage; a forwarding launcher must not hide
	// first-run setup by creating the INI before that host starts.
	const bool forwardsToNative = selfArchitecture.native != ProcessArchitecture::CurrentModule();
	CString parseError;
	if (!ParseAutomationOptions(
		GetCommandLineW(),
		m_automationOptions,
		parseError))
	{
		CString message = _T("ProxyLane automation command line error: ");
		message += parseError;
		message += _T("\r\n");
		OutputDebugString(message);
		m_automationExitCode = AUTOMATION_EXIT_INVALID_COMMAND_LINE;
		return FALSE;
	}
	const bool shellHelperContext = m_automationOptions.enabled && m_automationOptions.waitExit &&
		m_automationOptions.literalArguments && !m_automationOptions.shellPipe.IsEmpty();
	ShellHelperLifetime shellLifetime;
	if (shellHelperContext && !m_automationOptions.packaged) shellLifetime.CaptureParent();
	// A missing INI at sign-in is an error, even if the registered name matches a factory default.
	const bool storageReady = forwardsToNative || m_automationOptions.logonStart || ConfigStorage::Initialize();
	const DWORD storageError = GetLastError();
	Localization::Initialize();
	if (!storageReady)
	{
		CString error = ConfigStorage::ErrorText(storageError);
		AfxMessageBox(Localization::Format(L"storage.save_failed", (LPCTSTR)error, (LPCTSTR)ConfigStorage::Path()), MB_ICONERROR);
		return FALSE;
	}

	AfxEnableControlContainer();

	// OLE drag-and-drop requires the UI thread to remain in the STA selected by
	// AfxOleInit.  A second MTA initialization only fails with
	// RPC_E_CHANGED_MODE and never changed the apartment in earlier builds.
	if (!AfxOleInit())
		return FALSE;

	if (m_automationOptions.showHelp)
	{
		::MessageBox(
			NULL,
			Localization::Get(_T("automation.command_line_help")),
			Localization::Get(_T("automation.command_line_help_title")),
			MB_OK | MB_ICONINFORMATION | MB_TASKMODAL);
		return FALSE;
	}

	// Resolve Shell shortcuts in the PL helper, using PL's existing resolver.
	// This instance inherits the Shell caller/Explorer environment; the GUI may
	// have a different environment. Expand stored link arguments here exactly once.
	if (m_automationOptions.enabled && m_automationOptions.waitExit && m_automationOptions.literalArguments &&
		m_automationOptions.showWindow >= 0 && !m_automationOptions.packaged &&
		!_wcsicmp(PathFindExtensionW(m_automationOptions.targetPath), L".lnk"))
	{
		InstalledApplications::Application shortcut;
		CString arguments;
		if (InstalledApplications::ResolveShortcut(m_automationOptions.targetPath, shortcut) &&
			ExpandLaunchEnvironment(shortcut.arguments, arguments)) {
			m_automationOptions.targetPath = shortcut.IsPackaged() ? shortcut.aumid : shortcut.path;
			m_automationOptions.packaged = shortcut.IsPackaged();
			if (!arguments.IsEmpty() && !m_automationOptions.initialArguments.IsEmpty()) arguments += L" ";
			arguments += m_automationOptions.initialArguments;
			m_automationOptions.initialArguments = arguments;
			if (!shortcut.workingDirectory.IsEmpty()) m_automationOptions.workingDirectory = shortcut.workingDirectory;
			if (m_automationOptions.showWindow == SW_SHOWNORMAL) m_automationOptions.showWindow = shortcut.showWindow;
		}
	}

	// Resolve non-executable Shell associations (URL schemes, .url files, local documents, scripts)
	// in the helper's caller environment before creating the real executable.
	if (m_automationOptions.enabled && !m_automationOptions.packaged &&
		(ShellUrlLaunch::IsUriTarget(m_automationOptions.targetPath) || shellHelperContext))
	{
		const ShellUrlLaunch::TargetResolution resolution = ShellUrlLaunch::ResolveShellTarget(
			m_automationOptions.targetPath, m_automationOptions.shellVerb, m_automationOptions.initialArguments);
		if (resolution.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE)
		{
			if (LaunchShortcut::IsProxyLaneExecutable(resolution.executable))
			{
				LogShellHelperFailure(m_automationOptions, L"Helper.ResolveTarget", ERROR_INVALID_NAME, L"association points to ProxyLane");
				m_automationExitCode = AUTOMATION_EXIT_TARGET_INVALID;
				return FALSE;
			}
			m_automationOptions.targetPath = resolution.executable;
			m_automationOptions.initialArguments = resolution.arguments;
			m_automationOptions.literalArguments = TRUE;
			m_automationOptions.shellVerb.Empty();
		}
		else if (shellHelperContext && resolution.disposition == ShellUrlLaunch::TARGET_DIRECT)
		{
			m_automationOptions.targetPath = resolution.resolvedTarget;
		}
		else if (resolution.disposition == ShellUrlLaunch::TARGET_BLOCK ||
			resolution.disposition == ShellUrlLaunch::TARGET_PASSTHROUGH)
		{
			const DWORD error = HRESULT_FACILITY(resolution.error) == FACILITY_WIN32
				? HRESULT_CODE(resolution.error) : FAILED(resolution.error) ? static_cast<DWORD>(resolution.error) : ERROR_NOT_SUPPORTED;
			LogShellHelperFailure(m_automationOptions, L"Helper.ResolveTarget", error, resolution.reason);
			m_automationExitCode = AUTOMATION_EXIT_TARGET_INVALID;
			return FALSE;
		}
	}

	// Both ordinary and elevated Shell helpers own creation and injection. The
	// target talks to the existing PRC host; no GUI/profile owner is started here.
	if (shellHelperContext && !m_automationOptions.packaged)
	{
		CString command = QuoteCommandLineArgument(m_automationOptions.targetPath);
		if (!m_automationOptions.initialArguments.IsEmpty()) command += L" " + m_automationOptions.initialArguments;
		STARTUPINFO startup = { sizeof(startup) }; PROCESS_INFORMATION process = {};
		if (m_automationOptions.showWindow >= 0) { startup.dwFlags = STARTF_USESHOWWINDOW; startup.wShowWindow = static_cast<WORD>(m_automationOptions.showWindow); }
		BOOL created = FALSE;
		LPCWSTR createStage = L"CreateProcess";
		if (!m_automationOptions.elevated || IsUserAnAdmin())
			created = CreateProcessW(m_automationOptions.targetPath, command.GetBuffer(), NULL, NULL, FALSE, CREATE_SUSPENDED, NULL,
			m_automationOptions.workingDirectory.IsEmpty() ? NULL : static_cast<LPCWSTR>(m_automationOptions.workingDirectory), &startup, &process);
		else SetLastError(ERROR_ELEVATION_REQUIRED);
		DWORD createError = created ? ERROR_SUCCESS : GetLastError();
		command.ReleaseBuffer();
		// A manifest may demand elevation even when Shell used the open verb.
		// Relaunch this helper through UAC, retaining its PRC and literal arguments.
		if (!created && createError == ERROR_ELEVATION_REQUIRED && !IsUserAnAdmin()) {
			createStage = L"ElevateHelper";
			AutomationOptions elevated = m_automationOptions;
			elevated.elevated = TRUE;
			CString parameters = BuildAutomationCommandLine(elevated, NULL);
			WCHAR executable[32768];
			DWORD length = GetModuleFileNameW(NULL, executable, _countof(executable));
			SHELLEXECUTEINFOW shell = { sizeof(shell) };
			shell.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
			shell.lpVerb = L"runas"; shell.lpFile = executable; shell.lpParameters = parameters;
			shell.lpDirectory = m_automationOptions.workingDirectory.IsEmpty() ? NULL : static_cast<LPCWSTR>(m_automationOptions.workingDirectory);
			shell.nShow = SW_HIDE;
			BOOL elevatedStarted = FALSE;
			if (!length) createError = GetLastError();
			else if (length >= _countof(executable)) createError = ERROR_INSUFFICIENT_BUFFER;
			else {
				elevatedStarted = ShellExecuteExW(&shell);
				createError = elevatedStarted ? (shell.hProcess ? ERROR_SUCCESS : ERROR_INVALID_HANDLE) : GetLastError();
			}
			if (elevatedStarted && shell.hProcess) {
				DWORD code; bool parentFirst;
				const bool waited = shellLifetime.Wait(shell.hProcess, code, parentFirst);
				const DWORD error = waited ? ERROR_SUCCESS : GetLastError();
				CloseHandle(shell.hProcess);
				if (waited) SetAutomationTargetExitCode(code);
				else { LogShellHelperFailure(m_automationOptions, L"WaitForElevatedHelper", error); m_automationExitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED; }
				return FALSE;
			}
		}
		if (!created) {
			LogShellHelperFailure(m_automationOptions, createStage, createError);
			m_automationExitCode = AUTOMATION_EXIT_CREATE_PROCESS_FAILED; return FALSE;
		}
		if (!gp_InjectAndResumeShellChild(&process, m_automationOptions.targetPath, command,
			CStringA(m_automationOptions.shellPipe))) {
			const DWORD error = GetLastError();
			m_automationExitCode = error == ERROR_ACCESS_DISABLED_BY_POLICY ?
				AUTOMATION_EXIT_POLICY_BLOCKED : AUTOMATION_EXIT_INJECTION_FAILED;
			TerminateProcess(process.hProcess, m_automationExitCode);
			CloseHandle(process.hThread);
			CloseHandle(process.hProcess);
			LogShellHelperFailure(m_automationOptions, error == ERROR_ACCESS_DISABLED_BY_POLICY ? L"ChildPolicy" : L"InjectAndResume", error);
			return FALSE;
		}
		CloseHandle(process.hThread);
		DWORD code; bool parentFirst;
		const bool waited = shellLifetime.Wait(process.hProcess, code, parentFirst);
		const DWORD waitError = waited ? ERROR_SUCCESS : GetLastError();
		CloseHandle(process.hProcess);
		if (!waited) {
			LogShellHelperFailure(m_automationOptions, L"WaitForExit", waitError);
			m_automationExitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED;
		} else {
			CString message;
			message.Format(L"[Shell] Helper exit: source=%s, parent=%lu, target=%lu, code=%lu, parent_error=%lu",
				parentFirst ? (shellLifetime.ParentError() ? L"parent-unavailable" : L"parent") : L"target",
				shellLifetime.ParentId(), process.dwProcessId, code, shellLifetime.ParentError());
			LogShellHelperMessage(m_automationOptions.shellPipe, message);
			SetAutomationTargetExitCode(code);
		}
		return FALSE;
	}

	if (forwardsToNative)
	{
		if (m_automationOptions.enabled)
		{
			int forwardedExitCode = AUTOMATION_EXIT_COMMAND_FORWARD_FAILED;
			AutomationProcessIdentity process = {};
			ProfileCommandForwardResult forwardResult =
				m_profileCommandBroker.Forward(m_automationOptions, forwardedExitCode, process);
			if (forwardResult == PROFILE_COMMAND_HANDLED ||
				forwardResult == PROFILE_COMMAND_TRANSPORT_FAILED)
			{
				m_automationExitCode = forwardedExitCode;
				if (forwardResult == PROFILE_COMMAND_HANDLED && m_automationOptions.waitExit &&
					forwardedExitCode == AUTOMATION_EXIT_SUCCESS)
					SetAutomationTargetExitCode(WaitForAutomationProcess(process));
				return FALSE;
			}
		}

		CString nativePath;
		LPTSTR pathBuffer = nativePath.GetBuffer(MAX_PATH);
		const DWORD pathLength = ::GetModuleFileName(m_hInstance, pathBuffer, MAX_PATH);
		pathBuffer[MAX_PATH - 1] = _T('\0');
		nativePath.ReleaseBuffer();
		if (!pathLength || nativePath.GetLength() < 4)
		{
			m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
			return FALSE;
		}

		const int directoryEnd = nativePath.ReverseFind(_T('\\'));
		LPCTSTR nativeFile = ProcessArchitecture::ApplicationFileName(selfArchitecture.native);
		if (directoryEnd < 0 || !nativeFile)
		{
			m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
			return FALSE;
		}
		nativePath = nativePath.Left(directoryEnd + 1) + nativeFile;

		CString forwardedArguments(m_lpCmdLine);
		CString bootstrapEventName;
		HANDLE bootstrapEvent = NULL;
		if (m_automationOptions.enabled)
		{
			if (!CreateBootstrapEventName(bootstrapEventName))
			{
				m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
				return FALSE;
			}

			bootstrapEvent = CreateEvent(
				NULL,
				TRUE,
				FALSE,
				bootstrapEventName);
			if (!bootstrapEvent)
			{
				m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
				return FALSE;
			}
			forwardedArguments = BuildAutomationCommandLine(
				m_automationOptions,
				bootstrapEventName);
		}

		SHELLEXECUTEINFO ShExecInfo = { 0 };
		ShExecInfo.cbSize = sizeof(SHELLEXECUTEINFO);
		ShExecInfo.fMask = SEE_MASK_NOCLOSEPROCESS;
		ShExecInfo.hwnd = NULL;
		ShExecInfo.lpVerb = NULL;
		ShExecInfo.lpFile = nativePath;
		ShExecInfo.lpParameters = forwardedArguments;
		ShExecInfo.lpDirectory = NULL;
		ShExecInfo.nShow = (m_automationOptions.enabled || m_automationOptions.logonStart) ? SW_HIDE : SW_SHOW;
		ShExecInfo.hInstApp = NULL;
		if (ShellExecuteEx(&ShExecInfo))
		{
			// The child reports shortcut failures; do not show the same error twice.
			m_automationOptions.shortcut = FALSE;
			if (m_automationOptions.enabled)
			{
				HANDLE handles[] = { bootstrapEvent, ShExecInfo.hProcess };
				DWORD waitResult = WaitForMultipleObjects(
					_countof(handles),
					handles,
					FALSE,
					INFINITE);
				if (waitResult == WAIT_OBJECT_0 && !m_automationOptions.waitExit)
				{
					m_automationExitCode = AUTOMATION_EXIT_SUCCESS;
				}
				else if (waitResult == WAIT_OBJECT_0 + 1 || waitResult == WAIT_OBJECT_0)
				{
					DWORD childExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
					if (WaitForSingleObject(ShExecInfo.hProcess, INFINITE) == WAIT_OBJECT_0)
						GetExitCodeProcess(ShExecInfo.hProcess, &childExitCode);
					m_automationExitCode = (int)childExitCode;
				}
				else
				{
					m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
				}
			}
			else
			{
				WaitForSingleObject(ShExecInfo.hProcess, INFINITE);
				DWORD childExitCode = 0;
				if (GetExitCodeProcess(ShExecInfo.hProcess, &childExitCode))
					m_automationExitCode = (int)childExitCode;
			}
			CloseHandle(ShExecInfo.hProcess);
			if (bootstrapEvent)
				CloseHandle(bootstrapEvent);
			return FALSE;
		}

		if (bootstrapEvent)
			CloseHandle(bootstrapEvent);
		m_automationExitCode = AUTOMATION_EXIT_ARCH_FORWARD_FAILED;
		return FALSE;
	}

	if (!PrepareAutomationCommandReceiver())
		return FALSE;

	CProxyLaneDlg dlg;
	m_pMainWnd = &dlg;
	INT_PTR nResponse = dlg.DoModal();
	if (nResponse == IDOK)
	{
		// TODO: 在此处放置处理何时用“确定”来关闭
		//  对话框的代码
	}
	else if (nResponse == IDCANCEL)
	{
		// TODO: 在此放置处理何时用“取消”来关闭
		//  对话框的代码
	}

	// 由于对话框已关闭，所以将返回 FALSE 以便退出应用程序，
	//  而不是启动应用程序的消息泵。
	return FALSE;
}
