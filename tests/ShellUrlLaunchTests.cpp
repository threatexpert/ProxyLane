#include "stdafx.h"
#include "ShellUrlLaunch.h"
#include "../src/ProxyLaneHook/ShellUiAccess.h"
#include "../src/ProxyLaneHook/ShellLaunchDiagnostics.h"
#include "AutomationOptions.h"
#include <shlwapi.h>
#include <shobjidl.h>
#include <iostream>
#include <stdexcept>

CWinApp application;
static void Check(bool result, const char* message) { if (!result) throw std::runtime_error(message); }

static void CheckUiAccess(const CString& path)
{
	const CString quoted = L"\"" + path + L"\"";
	for (LPCWSTR verb : { LPCWSTR(NULL), L"open", L"runas" })
	{
		const auto result = ShellUrlLaunch::ResolveShellTarget(verb ? path : quoted, verb, L"\"two words\" %1");
		std::wcout << L"UIAccess (read only): " << path.GetString() << L" disposition=" << result.disposition
			<< L" reason=" << result.reason.GetString() << std::endl;
		Check(result.disposition == ShellUrlLaunch::TARGET_PASSTHROUGH && result.error == S_FALSE &&
			result.reason.Find(L"UIAccess") >= 0 && result.executable.IsEmpty() && result.arguments.IsEmpty(),
			"UIAccess must return the original request to Windows before helper launch");
	}
	Check(ShellUrlLaunch::ResolveShellTarget(path, L"pl-unsupported", L"").disposition == ShellUrlLaunch::TARGET_BLOCK,
		"UIAccess does not override verb validation");
}

static void CheckManifestPolicy(const CString& image, const CString& linkPath)
{
	// Only edit the temporary copy already used for the App Paths test.
	// Neither it nor the shortcut is executed.
	for (bool uiAccess : { false, true })
	{
		CStringA manifest;
		manifest.Format("<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
			"<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges>"
			"<requestedExecutionLevel level=\"%s\" uiAccess=\"%s\"/>"
			"</requestedPrivileges></security></trustInfo></assembly>",
			uiAccess ? "asInvoker" : "requireAdministrator", uiAccess ? "true" : "false");
		HANDLE update = BeginUpdateResourceW(image, TRUE);
		Check(update != NULL, "prepare manifest fixture");
		const BOOL wrote = UpdateResourceW(update, RT_MANIFEST, MAKEINTRESOURCEW(1), 0,
			const_cast<char*>(manifest.GetString()), manifest.GetLength());
		Check(EndUpdateResourceW(update, !wrote) && wrote, "write manifest fixture");
		if (uiAccess)
		{
			CheckUiAccess(image);
			CheckUiAccess(L"pl-test-app-path.exe");
		}
		else
			Check(ShellUrlLaunch::ResolveShellTarget(image, L"runas", L"").disposition == ShellUrlLaunch::TARGET_DIRECT,
				"administrator manifest alone does not trigger passthrough");

		CComPtr<IShellLinkW> link;
		Check(SUCCEEDED(link.CoCreateInstance(CLSID_ShellLink)) && SUCCEEDED(link->SetPath(image)), "shortcut fixture");
		CComQIPtr<IPersistFile> file(link);
		Check(file && SUCCEEDED(file->Save(linkPath, TRUE)), "save shortcut fixture");
		const auto shortcut = ShellUrlLaunch::ResolveShellTarget(linkPath, L"open", L"");
		DeleteFileW(linkPath);
		Check(shortcut.disposition == (uiAccess ? ShellUrlLaunch::TARGET_PASSTHROUGH : ShellUrlLaunch::TARGET_DIRECT),
			"shortcut follows target UIAccess policy");
	}
}

static void CheckAppExecutionAlias(const CString& path)
{
	const DWORD attrs = GetFileAttributesW(path);
	Check(AppPaths::IsAppExecutionAlias(path, attrs), "expected an app execution alias");
	DWORD binary = 0;
	const BOOL isBinary = GetBinaryTypeW(path, &binary);
	const DWORD error = isBinary ? ERROR_SUCCESS : GetLastError();
	const auto result = ShellUrlLaunch::ResolveShellTarget(path, L"open", L"--test");
	std::wcout << L"Alias (read only): " << static_cast<LPCWSTR>(path)
		<< L" GetBinaryType error=" << std::dec << error << L" disposition=" << result.disposition
		<< L" executable=" << static_cast<LPCWSTR>(result.executable) << std::endl;
	Check(result.disposition == ShellUrlLaunch::TARGET_DIRECT && result.error == S_OK &&
		result.resolvedTarget == path && result.executable == path && result.arguments.IsEmpty(),
		"alias follows the direct EXE path and keeps the original argument channel");
	const CString quoted = L"\"" + path + L"\"";
	const auto implicit = ShellUrlLaunch::ResolveShellTarget(quoted, NULL, L"\"two words\" %1");
	Check(implicit.disposition == ShellUrlLaunch::TARGET_DIRECT && implicit.resolvedTarget == path &&
		implicit.executable == path, "quoted alias with default verb");
	if (path.GetLength() > 2 && path[1] == L':')
	{
		const CString extended = L"\\\\?\\" + path;
		Check(AppPaths::IsAppExecutionAlias(extended, GetFileAttributesW(extended)), "extended-length alias path");
	}
	const CString pattern = path.Left(path.ReverseFind(L'\\') + 1) + L"*.exe";
	Check(!AppPaths::IsAppExecutionAlias(pattern, attrs), "wildcard cannot select an alias");
	Check(ShellUrlLaunch::ResolveShellTarget(path, L"runas", L"").disposition == ShellUrlLaunch::TARGET_DIRECT,
		"alias accepts the same verbs as an EXE");
	Check(ShellUrlLaunch::ResolveShellTarget(path, L"properties", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH,
		"alias properties stay with Shell");
	Check(ShellUrlLaunch::ResolveShellTarget(path, L"pl-unsupported", L"").disposition == ShellUrlLaunch::TARGET_BLOCK,
		"alias rejects unsupported EXE verbs");
	std::wstring full;
	Check(AppPaths::ValidateResolvedBinary(quoted.GetString(), REG_SZ, full) &&
		!path.CompareNoCase(full.c_str()), "App Paths accepts a registered execution alias");
}

static void CheckInstalledAlias()
{
	WCHAR root[MAX_PATH] = {};
	const DWORD size = ExpandEnvironmentStringsW(L"%LOCALAPPDATA%\\Microsoft\\WindowsApps\\", root, _countof(root));
	WIN32_FIND_DATAW data = {};
	if (size && size <= _countof(root))
	{
		const HANDLE search = FindFirstFileW(CString(root) + L"*.exe", &data);
		if (search != INVALID_HANDLE_VALUE)
		{
			do
			{
				if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
					data.dwReserved0 == IO_REPARSE_TAG_APPEXECLINK)
				{
					FindClose(search);
					const CString path = CString(root) + data.cFileName;
					if (ShellUiAccess::Requested(path)) CheckUiAccess(path);
					else CheckAppExecutionAlias(path);
					return;
				}
			} while (FindNextFileW(search, &data));
			FindClose(search);
		}
	}
	std::cout << "SKIP: no Windows app execution alias found\n";
}

int wmain(int argc, wchar_t** paths)
{
	if (!AfxWinInit(GetModuleHandle(NULL), NULL, GetCommandLine(), 0)) return 2;
	CoInitialize(NULL);
	try
	{
		if (argc >= 3 && !wcscmp(paths[1], L"--uiaccess"))
		{
			for (int i = 2; i < argc; ++i) CheckUiAccess(paths[i]);
			CoUninitialize();
			return 0;
		}
		if (argc >= 3 && !wcscmp(paths[1], L"--alias"))
		{
			for (int i = 2; i < argc; ++i) CheckAppExecutionAlias(paths[i]);
			CoUninitialize();
			return 0;
		}
		CheckInstalledAlias();
		const CString exe = L"C:\\Program Files\\Browser\\chrome.exe";
		const CString url = L"https://example.invalid/login?a=1&b=%PL_URL_TEST%&c=%22x%22&d=%25#fragment";
		SetEnvironmentVariableW(L"PL_URL_TEST", L"must not appear in URL");
		SetEnvironmentVariableW(L"PL_URL_PROFILE", L"profile with spaces");
		CString arguments;
		Check(ShellUrlLaunch::BuildCommand(url, exe, L"\"" + exe + L"\" --single-argument %1", arguments) == S_OK &&
			arguments == L"--single-argument " + url, "Chromium raw URL tail");
		Check(ShellUrlLaunch::BuildCommand(url, exe, L"\"" + exe + L"\" --single-argument=%1", arguments) == S_OK &&
			arguments == L"--single-argument=" + url, "legacy Chromium raw URL tail");
		Check(ShellUrlLaunch::BuildCommand(url, exe, L"\"" + exe + L"\" --profile \"%PL_URL_PROFILE%\" \"%1\"", arguments) == S_OK,
			"ordinary command template");
		int count = 0;
		LPWSTR* argv = CommandLineToArgvW(L"browser.exe " + arguments, &count);
		Check(argv && count == 4 && !wcscmp(argv[1], L"--profile") && !wcscmp(argv[2], L"profile with spaces") &&
			url == argv[3], "URL remains one literal argument, environment expanded only in template");
		LocalFree(argv);
		Check(ShellUrlLaunch::BuildCommand(L"HTTP://example.invalid/a b", exe, L"\"" + exe + L"\" %L", arguments) == S_OK &&
			arguments == L"\"HTTP://example.invalid/a b\"", "case insensitive scheme and quoted URL argument");
		Check(ShellUrlLaunch::BuildCommand(url, exe, L"\"" + exe + L"\" --url=%1", arguments) == S_OK &&
			arguments == L"--url=" + url, "attached URL placeholder keeps literal URL");
		Check(ShellUrlLaunch::BuildCommand(L"HTTP://example.invalid/a b", exe, L"\"" + exe + L"\" /open=\"%1\"", arguments) == S_OK,
			"attached placeholder with spaces");
		argv = CommandLineToArgvW(L"browser.exe " + arguments, &count);
		Check(argv && count == 2 && !wcscmp(argv[1], L"/open=HTTP://example.invalid/a b"),
			"attached placeholder preserves one literal argument");
		LocalFree(argv);
		Check(ShellUrlLaunch::BuildCommand(url, exe, exe + L" --single-argument %1", arguments) == S_OK &&
			arguments == L"--single-argument " + url, "unquoted template executable path with spaces");
		Check(ShellUrlLaunch::BuildCommand(L"HTTP://example.invalid/a b", exe, exe + L" --url=%1", arguments) == S_OK &&
			arguments == L"\"--url=HTTP://example.invalid/a b\"", "unquoted template path combined with attached placeholder");
		const LPCWSTR invalid[] = {L" --single-argument %1 --other", L" %1 %1", L" --url=%1:%2", L" --url=%1,%1", L" --url=%UNKNOWN_VARIABLE%/%1", L" %10", L" %2", L" --new-window", L" %1 %UNKNOWN_VARIABLE%"};
		for (const auto pattern : invalid)
			Check(FAILED(ShellUrlLaunch::BuildCommand(url, exe, L"\"" + exe + L"\"" + pattern, arguments)) && arguments.IsEmpty(), "unsupported template rejected atomically");
		Check(FAILED(ShellUrlLaunch::BuildCommand(L"https://example.invalid/\" --evil", exe, L"\"" + exe + L"\" %1", arguments)), "raw quote rejected");
		Check(FAILED(ShellUrlLaunch::BuildCommand(L"https://", exe, L"\"" + exe + L"\" %1", arguments)), "empty authority rejected");
		Check(FAILED(ShellUrlLaunch::BuildCommand(url, exe, L"other.exe %1", arguments)), "executable mismatch rejected");
		CString image;
		Check(ShellUrlLaunch::Resolve(L"C:\\test.exe", image, arguments) == S_FALSE, "non-URL is not resolved");
		for (const LPCWSTR protocol : {L"http://example.invalid/", L"https://example.invalid/"})
		{
			const HRESULT hr = ShellUrlLaunch::Resolve(protocol, image, arguments);
			std::wcout << L"Default association (read only): " << protocol << L" hr=0x" << std::hex << hr
				<< L" image=" << static_cast<LPCWSTR>(image) << L" args=" << static_cast<LPCWSTR>(arguments) << L"\n";
		}

		// Extended classification and file/URI/script/fallback resolution tests.
		for (const LPCWSTR strictExt : {L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh", L".hta", L".ps1", L".py", L".pyw", L".lnk", L".url", L".appinstaller"})
			Check(ShellUrlLaunch::IsNonFallbackExtension(strictExt), "script/shortcut/installer extension must be non-fallback");
		for (const LPCWSTR docExt : {L".txt", L".png", L".pdf", L".cpl", L".reg", L".msix", L".other"})
			Check(!ShellUrlLaunch::IsNonFallbackExtension(docExt), "non-script doc/system extension may fall back if unresolvable");
		Check(ShellUrlLaunch::IsBenignShellVerb(L"properties") && ShellUrlLaunch::IsBenignShellVerb(L"explore") &&
			!ShellUrlLaunch::IsBenignShellVerb(L"open") && !ShellUrlLaunch::IsBenignShellVerb(L"0"), "benign Shell verb check");

		WCHAR tempRoot[MAX_PATH] = {};
		Check(GetTempPathW(_countof(tempRoot), tempRoot) > 0, "temp path");
		const CString dir = CString(tempRoot) + L"pl-shell-url-test";
		CreateDirectoryW(dir, NULL);
		const CString batFile = dir + L"\\sample.bat";
		const CString unknownFile = dir + L"\\doc.plunknown999";
		const CString txtFile = dir + L"\\note.txt";
		const CString appInstallerFile = dir + L"\\remote.appinstaller";
		const CString badUrlFile = dir + L"\\broken.url";
		const CString jsUrlFile = dir + L"\\js.url";
		const CString fileUrlFile = dir + L"\\localbat.url";
		auto writeUtf8 = [](const CString& path, const char* data) {
			HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
			Check(f != INVALID_HANDLE_VALUE, "create test file");
			DWORD n = 0; WriteFile(f, data, static_cast<DWORD>(strlen(data)), &n, NULL); CloseHandle(f);
		};
		writeUtf8(batFile, "@echo off\r\n");
		writeUtf8(unknownFile, "opaque");
		writeUtf8(txtFile, "hello");
		writeUtf8(appInstallerFile, "<AppInstaller/>");
		writeUtf8(badUrlFile, "[InternetShortcut]\r\n");
		writeUtf8(jsUrlFile, "[InternetShortcut]\r\nURL=javascript:alert(1)\r\n");
		const CString batUrl = L"file:///" + batFile;
		{
			CString normalized = batUrl; normalized.Replace(L'\\', L'/');
			CStringA utf8 = CStringA("[InternetShortcut]\r\nURL=") + CStringA(normalized) + "\r\n";
			writeUtf8(fileUrlFile, utf8);
		}

		WCHAR selfPath[MAX_PATH] = {};
		Check(GetModuleFileNameW(NULL, selfPath, _countof(selfPath)) > 0, "self exe");
		const auto pe = ShellUrlLaunch::ResolveShellTarget(selfPath, L"open", L"");
		Check(pe.disposition == ShellUrlLaunch::TARGET_DIRECT && pe.executable == selfPath &&
			!AppPaths::IsAppExecutionAlias(selfPath, GetFileAttributesW(selfPath)), "PE binary direct");
		const CString emptyExe = dir + L"\\empty.exe";
		writeUtf8(emptyExe, "");
		const auto emptyResult = ShellUrlLaunch::ResolveShellTarget(emptyExe, L"open", L"");
		DeleteFileW(emptyExe);
		Check(emptyResult.disposition != ShellUrlLaunch::TARGET_DIRECT, "empty exe is not an execution alias");
		const CString link = dir + L"\\ordinary.lnk";
		writeUtf8(link, "");
		const auto linkResult = ShellUrlLaunch::ResolveShellTarget(link, L"open", L"");
		DeleteFileW(link);
		Check(linkResult.disposition == ShellUrlLaunch::TARGET_DIRECT && linkResult.executable.IsEmpty(),
			"shortcut leaves EXE resolution to the helper");
		Check(ShellUrlLaunch::ResolveShellTarget(dir, L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "directory passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(dir, L"opennewwindow", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "directory opennewwindow passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(dir, L"open", L"--arg").disposition == ShellUrlLaunch::TARGET_BLOCK, "directory with args blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"pl-custom-unknown-scheme-999:hello", L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "unknown non-high-risk custom URI passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(L"https://example.invalid/\n", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "control character in target blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(dir + L"\\missing.lnk", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "missing lnk blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(dir + L"\\missing.txt", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "missing txt blocked");
		const auto missingFile = ShellUrlLaunch::ResolveShellTarget(dir + L"\\missing.exe", L"open", L"");
		const auto missingPath = ShellUrlLaunch::ResolveShellTarget(dir + L"\\absent\\missing.exe", L"open", L"");
		Check(missingFile.error == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) &&
			missingFile.reason == L"target file not found", "missing target file");
		Check(missingPath.error == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND) &&
			missingPath.reason == L"target path not found", "missing target path");
		const CString denied = ShellLaunchDiagnostics::Blocked(L"setup.exe", 3504, L"Host.ResolveTarget",
			E_ACCESSDENIED, L"setup.exe", dir, L"access denied reading target attributes");
		Check(denied.Find(L"setup.exe (3504)") >= 0 && denied.Find(L"stage=Host.ResolveTarget") >= 0 &&
			denied.Find(L"error=5 (") >= 0 && denied.Find(L"reason=access denied reading target attributes") >= 0 &&
			denied.Find(L"cwd=" + dir) >= 0 && denied.Find(L"not found") < 0, "access denied diagnostic");
		Check(ShellLaunchDiagnostics::DirectoryStatus(dir) == L"directory" &&
			ShellLaunchDiagnostics::DirectoryStatus(txtFile) == L"not a directory" &&
			ShellLaunchDiagnostics::DirectoryStatus(NULL) == L"inherited", "working directory states");
		const CString removed = dir + L"\\removed";
		Check(CreateDirectoryW(removed, NULL) && RemoveDirectoryW(removed), "remove temporary working directory");
		Check(ShellLaunchDiagnostics::DirectoryStatus(removed).Find(L"attributes unavailable, 2 (") == 0,
			"vanished working directory");
		const CString invalidDir = ShellLaunchDiagnostics::Details(L"CreateProcess", ERROR_DIRECTORY, L"setup.exe\r\n", removed);
		Check(invalidDir.Find(L"error=267 (") >= 0 && invalidDir.Find(L"cwd=" + removed) >= 0 &&
			invalidDir.FindOneOf(L"\r\n") < 0, "single-line invalid directory diagnostic");
		const auto packaged = ShellUrlLaunch::ResolveShellTarget(L"shell:AppsFolder\\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App", L"open", L"");
		Check(packaged.disposition == ShellUrlLaunch::TARGET_DIRECT && packaged.executable.IsEmpty(), "AppsFolder direct without an EXE path");
		Check(ShellUrlLaunch::ResolveShellTarget(L"shell:Downloads", L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "shell namespace passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(L"javascript:alert(1)", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "javascript URI blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"https://", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "empty https authority blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"ms-appinstaller:?source=https://example.invalid/a.appinstaller", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "ms-appinstaller never falls back");
		Check(ShellUrlLaunch::ResolveShellTarget(L"ms-settings:network", L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "system settings DelegateExecute passthrough");

		const auto batRes = ShellUrlLaunch::ResolveShellTarget(batFile, L"open", L"\"arg 1\"");
		Check(batRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			!_wcsicmp(PathFindFileNameW(batRes.executable), L"cmd.exe") &&
			batRes.arguments == L"/d /s /c \"\"" + batFile + L"\" \"arg 1\"\"", "bat resolves via cmd.exe");
		const CString metaBatFile = dir + L"\\a&b.bat";
		writeUtf8(metaBatFile, "@echo off\r\n");
		const auto metaBatRes = ShellUrlLaunch::ResolveShellTarget(metaBatFile, L"open", L"");
		Check(metaBatRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			metaBatRes.arguments == L"/d /s /c \"\"" + metaBatFile + L"\"\"", "bat with & metacharacter stays quoted");
		const auto fileBatRes = ShellUrlLaunch::ResolveShellTarget(batUrl, L"open", L"");
		Check(fileBatRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			!_wcsicmp(PathFindFileNameW(fileBatRes.executable), L"cmd.exe"), "file:/// URI to bat resolves via cmd.exe");
		const auto urlBatRes = ShellUrlLaunch::ResolveShellTarget(fileUrlFile, L"open", L"");
		Check(urlBatRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			!_wcsicmp(PathFindFileNameW(urlBatRes.executable), L"cmd.exe"), ".url pointing to file:///bat resolves");
		Check(ShellUrlLaunch::ResolveShellTarget(badUrlFile, L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "empty .url blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(jsUrlFile, L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "javascript .url blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(appInstallerFile, L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "appinstaller file never falls back");
		Check(ShellUrlLaunch::ResolveShellTarget(unknownFile, L"", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "unknown non-script doc passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(batFile, L"properties", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "benign properties verb passthrough");
		const auto txtRes = ShellUrlLaunch::ResolveShellTarget(txtFile, L"", L"");
		Check(txtRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE || txtRes.disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "existing .txt is never hard-blocked");

		// Callers (e.g. Electron shell.openExternal) can pass outer double quotes around URLs/paths.
		const auto quotedBatRes = ShellUrlLaunch::ResolveShellTarget(L"\"" + batFile + L"\"", L"open", L"");
		Check(quotedBatRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			!_wcsicmp(PathFindFileNameW(quotedBatRes.executable), L"cmd.exe"), "quoted local bat resolves");
		Check(ShellUrlLaunch::ResolveShellTarget(L"\"shell:AppsFolder\\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App\"", L"open", L"").disposition == ShellUrlLaunch::TARGET_DIRECT, "quoted AppsFolder direct");
		Check(ShellUrlLaunch::ResolveShellTarget(L"\"https://example.invalid/\" --evil\"", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "unmatched inner quote still blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"\"\"https://example.invalid/\"\"", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "double-wrapped quotes blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"\"\"\"", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "malformed triple quote blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"\"https://example.invalid/", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "unclosed leading quote blocked");
		const auto unquotedHttps = ShellUrlLaunch::ResolveShellTarget(L"https://example.invalid/", L"open", L"");
		const auto quotedHttps = ShellUrlLaunch::ResolveShellTarget(L"\"https://example.invalid/\"", L"open", L"");
		Check(quotedHttps.disposition == unquotedHttps.disposition && quotedHttps.error == unquotedHttps.error &&
			quotedHttps.executable == unquotedHttps.executable && quotedHttps.arguments == unquotedHttps.arguments,
			"quoted HTTPS URL resolves identically to unquoted HTTPS URL");

		// Bare executable names registered in HKCU/HKLM App Paths resolve even when not in PATH.
		const CString spaceDir = dir + L"\\space dir";
		CreateDirectoryW(spaceDir, NULL);
		const CString appPathTarget = spaceDir + L"\\pl app target.exe";
		Check(CopyFileW(selfPath, appPathTarget, FALSE) != FALSE, "copy self for App Paths test");
		const CString appPathSubkey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\pl-test-app-path.exe";
		struct AppPathCleanup {
			CString subkey, file, subdir;
			~AppPathCleanup() {
				RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
				DeleteFileW(file);
				RemoveDirectoryW(subdir);
			}
		} appPathCleanup{ appPathSubkey, appPathTarget, spaceDir };
		HKEY appKey = NULL;
		Check(RegCreateKeyExW(HKEY_CURRENT_USER, appPathSubkey, 0, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, NULL, &appKey, NULL) == ERROR_SUCCESS,
			"create HKCU App Paths key");
		Check(RegSetValueExW(appKey, NULL, 0, REG_SZ, reinterpret_cast<const BYTE*>(static_cast<LPCWSTR>(appPathTarget)),
			(appPathTarget.GetLength() + 1) * sizeof(WCHAR)) == ERROR_SUCCESS, "set unquoted App Paths value");
		RegCloseKey(appKey);
		const auto bareAppRes = ShellUrlLaunch::ResolveShellTarget(L"pl-test-app-path.exe", L"open", L"--flag");
		Check(bareAppRes.disposition == ShellUrlLaunch::TARGET_DIRECT &&
			bareAppRes.resolvedTarget.CompareNoCase(appPathTarget) == 0, "bare exe resolves via App Paths");
		const auto bareNoExtRes = ShellUrlLaunch::ResolveShellTarget(L"pl-test-app-path", L"open", L"");
		Check(bareNoExtRes.disposition == ShellUrlLaunch::TARGET_DIRECT &&
			bareNoExtRes.resolvedTarget.CompareNoCase(appPathTarget) == 0, "extensionless bare exe resolves via App Paths");
		const CString quotedAppPathTarget = L"\"" + appPathTarget + L"\"";
		Check(RegOpenKeyExW(HKEY_CURRENT_USER, appPathSubkey, 0, KEY_SET_VALUE, &appKey) == ERROR_SUCCESS, "reopen HKCU App Paths key");
		Check(RegSetValueExW(appKey, NULL, 0, REG_SZ, reinterpret_cast<const BYTE*>(static_cast<LPCWSTR>(quotedAppPathTarget)),
			(quotedAppPathTarget.GetLength() + 1) * sizeof(WCHAR)) == ERROR_SUCCESS, "set quoted App Paths value");
		RegCloseKey(appKey);
		const auto quotedRegAppRes = ShellUrlLaunch::ResolveShellTarget(L"pl-test-app-path.exe", L"open", L"");
		Check(quotedRegAppRes.disposition == ShellUrlLaunch::TARGET_DIRECT &&
			quotedRegAppRes.resolvedTarget.CompareNoCase(appPathTarget) == 0, "quoted App Paths registry value resolves");
		CheckManifestPolicy(appPathTarget, link);

		for (const auto& f : {batFile, metaBatFile, unknownFile, txtFile, appInstallerFile, badUrlFile, jsUrlFile, fileUrlFile}) DeleteFileW(f);
		RemoveDirectoryW(dir);
		std::cout << "PASS: URL templates, quoting, file/URI/script resolution, non-fallback guards and literal URL data\n";
	}
	catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << "\n"; CoUninitialize(); return 1; }
	CoUninitialize();
	return 0;
}
