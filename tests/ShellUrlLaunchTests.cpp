#include "stdafx.h"
#include "ShellUrlLaunch.h"
#include "AutomationOptions.h"
#include <shlwapi.h>
#include <iostream>
#include <stdexcept>

CWinApp application;
static void Check(bool result, const char* message) { if (!result) throw std::runtime_error(message); }

int wmain()
{
	if (!AfxWinInit(GetModuleHandle(NULL), NULL, GetCommandLine(), 0)) return 2;
	CoInitialize(NULL);
	try
	{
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
		const LPCWSTR invalid[] = {L" --single-argument %1 --other", L" %1 %1", L" --url=%1", L" %2", L" --new-window", L" %1 %UNKNOWN_VARIABLE%"};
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
		Check(ShellUrlLaunch::ResolveShellTarget(selfPath, L"open", L"").disposition == ShellUrlLaunch::TARGET_DIRECT, "PE binary direct");
		Check(ShellUrlLaunch::ResolveShellTarget(dir, L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "directory passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(dir, L"open", L"--arg").disposition == ShellUrlLaunch::TARGET_BLOCK, "directory with args blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(dir + L"\\missing.lnk", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "missing lnk blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(dir + L"\\missing.txt", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "missing txt blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"shell:AppsFolder\\Microsoft.WindowsNotepad_8wekyb3d8bbwe!App", L"open", L"").disposition == ShellUrlLaunch::TARGET_DIRECT, "AppsFolder direct");
		Check(ShellUrlLaunch::ResolveShellTarget(L"shell:Downloads", L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "shell namespace passthrough");
		Check(ShellUrlLaunch::ResolveShellTarget(L"javascript:alert(1)", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "javascript URI blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"https://", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "empty https authority blocked");
		Check(ShellUrlLaunch::ResolveShellTarget(L"ms-appinstaller:?source=https://example.invalid/a.appinstaller", L"open", L"").disposition == ShellUrlLaunch::TARGET_BLOCK, "ms-appinstaller never falls back");
		Check(ShellUrlLaunch::ResolveShellTarget(L"ms-settings:network", L"open", L"").disposition == ShellUrlLaunch::TARGET_PASSTHROUGH, "system settings DelegateExecute passthrough");

		const auto batRes = ShellUrlLaunch::ResolveShellTarget(batFile, L"open", L"\"arg 1\"");
		Check(batRes.disposition == ShellUrlLaunch::TARGET_RESOLVED_EXE &&
			!_wcsicmp(PathFindFileNameW(batRes.executable), L"cmd.exe") &&
			batRes.arguments == L"/s /c \"" + QuoteCommandLineArgument(batFile) + L" \"arg 1\"\"", "bat resolves via cmd.exe");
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

		for (const auto& f : {batFile, unknownFile, txtFile, appInstallerFile, badUrlFile, jsUrlFile, fileUrlFile}) DeleteFileW(f);
		RemoveDirectoryW(dir);
		std::cout << "PASS: URL templates, quoting, file/URI/script resolution, non-fallback guards and literal URL data\n";
	}
	catch (const std::exception& error) { std::cerr << "FAIL: " << error.what() << "\n"; CoUninitialize(); return 1; }
	CoUninitialize();
	return 0;
}
