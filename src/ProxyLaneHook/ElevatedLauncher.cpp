#include "stdafx.h"
#include "ElevatedLauncher.h"
#include "ElevatedLaunchProtocol.h"
#include "ProxyModule.h"
#include "ProcessArchitecture.h"
#include "RundllHost.h"
#include "PRCPipeClient.h"
#include "token.h"

#include <strsafe.h>
#include <vector>

extern HMODULE g_hDllModule;

namespace
{
	BOOL HasValidPrefix(const std::vector<CHAR>& value, const char* prefix, size_t prefixLength)
	{
		return value.size() > prefixLength &&
			memcmp(&value[0], prefix, prefixLength) == 0;
	}

	BOOL CopyAsciiField(const BYTE* source, DWORD sourceLength, std::vector<CHAR>& destination)
	{
		destination.clear();
		if (!sourceLength)
		{
			destination.push_back('\0');
			return TRUE;
		}
		destination.resize(static_cast<size_t>(sourceLength) + 1, '\0');
		memcpy(&destination[0], source, sourceLength);
		for (DWORD index = 0; index < sourceLength; ++index)
		{
			if (destination[index] == '\0')
				return FALSE;
		}
		return TRUE;
	}

	ULONGLONG QueryTargetCreationTime(HANDLE process)
	{
		FILETIME created = {}, exited = {}, kernel = {}, user = {};
		if (!GetProcessTimes(process, &created, &exited, &kernel, &user))
			return 0;
		return (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
	}

	BOOL BuildCompanionPaths(
		const ProcessArchitecture::ProcessInfo& target,
		WCHAR* hookPath,
		size_t hookPathCount,
		WCHAR* rundllPath,
		size_t rundllPathCount);

	BOOL ProxyLaneInjectRunningProcess(
		HANDLE targetProcess,
		DWORD processId,
		LPCSTR pipeName)
	{
		if (!targetProcess || !pipeName || !pipeName[0])
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}

		ProcessArchitecture::ProcessInfo target;
		if (!ProcessArchitecture::Query(targetProcess, target))
			return FALSE;
		const ProcessArchitecture::InjectionRoute route =
			ProcessArchitecture::Route(ProcessArchitecture::CurrentModule(), target);
		if (route == ProcessArchitecture::Unsupported)
		{
			SetLastError(ERROR_NOT_SUPPORTED);
			return FALSE;
		}
		if (route == ProcessArchitecture::Direct)
			return AttachToI(processId, 0, pipeName) == 0xFF01;

		WCHAR hookPath[MAX_PATH] = { 0 };
		WCHAR rundllPath[MAX_PATH] = { 0 };
		if (!BuildCompanionPaths(
			target,
			hookPath,
			_countof(hookPath),
			rundllPath,
			_countof(rundllPath)))
		{
			return FALSE;
		}

		WCHAR pipeNameWide[PROXYLANE_ELEVATED_PIPE_CCH] = { 0 };
		if (!MultiByteToWideChar(
			CP_ACP,
			0,
			pipeName,
			-1,
			pipeNameWide,
			_countof(pipeNameWide)))
		{
			return FALSE;
		}

		RundllHost::Attributes attributes;
		if (!attributes.Initialize(target))
			return FALSE;

		WCHAR helperCommand[1024] = { 0 };
		if (FAILED(StringCchPrintfW(
			helperCommand,
			_countof(helperCommand),
			L"\"%s\" \"%s\",AttachTo --pid=%lu --tid=0 --pipe=%s",
			rundllPath,
			hookPath,
			processId,
			pipeNameWide)))
		{
			return FALSE;
		}

		PROCESS_INFORMATION processInfo = {};
		if (!RundllHost::Create(target, helperCommand, attributes, processInfo, CreateProcessW))
			return FALSE;

		WaitForSingleObject(processInfo.hProcess, INFINITE);
		DWORD exitCode = 0;
		const BOOL gotExitCode = GetExitCodeProcess(processInfo.hProcess, &exitCode);
		CloseHandle(processInfo.hThread);
		CloseHandle(processInfo.hProcess);
		if (gotExitCode && exitCode == 0xFF01)
			return TRUE;
		if (gotExitCode)
			SetLastError(ERROR_DLL_INIT_FAILED);
		return FALSE;
	}

	void WriteElevatedAttachResults(
		const std::vector<CHAR>& resultPipeName,
		const std::vector<ProxyLaneElevatedAttachResultEntry>& results)
	{
		if (resultPipeName.size() <= 1 || results.empty())
			return;

		WCHAR resultPipeWide[PROXYLANE_ELEVATED_PIPE_CCH] = { 0 };
		if (!MultiByteToWideChar(
			CP_ACP,
			0,
			&resultPipeName[0],
			-1,
			resultPipeWide,
			_countof(resultPipeWide)))
		{
			return;
		}

		// Use the subset of rights granted to Everyone by CreatePipeSD so
		// over-the-shoulder UAC under a different admin account can still reply.
		HANDLE pipe = CreateFileW(
			resultPipeWide,
			FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
			0,
			NULL,
			OPEN_EXISTING,
			SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
			NULL);
		if (pipe == INVALID_HANDLE_VALUE)
			return;

		const BYTE* bytes = reinterpret_cast<const BYTE*>(&results[0]);
		const DWORD totalBytes =
			static_cast<DWORD>(results.size() * sizeof(ProxyLaneElevatedAttachResultEntry));
		DWORD offset = 0;
		while (offset < totalBytes)
		{
			DWORD written = 0;
			if (!WriteFile(pipe, bytes + offset, totalBytes - offset, &written, NULL) || !written)
				break;
			offset += written;
		}
		FlushFileBuffers(pipe);
		CloseHandle(pipe);
	}

	BOOL GetModuleDirectory(WCHAR* directory, size_t directoryCount)
	{
		if (!directory || directoryCount == 0)
			return FALSE;
		if (!GetModuleFileNameW(g_hDllModule, directory, static_cast<DWORD>(directoryCount)))
			return FALSE;
		directory[directoryCount - 1] = L'\0';
		WCHAR* slash = wcsrchr(directory, L'\\');
		if (!slash)
			return FALSE;
		*slash = L'\0';
		return TRUE;
	}

	BOOL BuildCompanionPaths(
		const ProcessArchitecture::ProcessInfo& target,
		WCHAR* hookPath,
		size_t hookPathCount,
		WCHAR* rundllPath,
		size_t rundllPathCount)
	{
		WCHAR moduleDirectory[MAX_PATH] = { 0 };
		WCHAR windowsDirectory[MAX_PATH] = { 0 };
		if (!GetModuleDirectory(moduleDirectory, _countof(moduleDirectory)) ||
			!GetWindowsDirectoryW(windowsDirectory, _countof(windowsDirectory)))
		{
			return FALSE;
		}

		if (FAILED(StringCchPrintfW(
			hookPath,
			hookPathCount,
			L"%s\\%s",
			moduleDirectory,
			ProcessArchitecture::HookFileName(target.process))))
		{
			return FALSE;
		}

		const WCHAR* systemFolder = ProcessArchitecture::SystemRundllDirectory(target);
		if (!systemFolder) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
		if (FAILED(StringCchPrintfW(
			rundllPath,
			rundllPathCount,
			L"%s\\%s\\rundll32.exe",
			windowsDirectory,
			systemFolder)))
		{
			return FALSE;
		}

		const DWORD hookAttributes = GetFileAttributesW(hookPath);
		return hookAttributes != INVALID_FILE_ATTRIBUTES &&
			!(hookAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
			wcschr(hookPath, L',') == NULL;
	}

	BOOL Utf8FieldToWide(
		const BYTE* source,
		DWORD sourceLength,
		size_t maximumCharacterCount,
		std::vector<WCHAR>& destination)
	{
		destination.clear();
		if (!sourceLength)
		{
			destination.push_back(L'\0');
			return TRUE;
		}

		const int requiredLength = MultiByteToWideChar(
			CP_UTF8,
			MB_ERR_INVALID_CHARS,
			reinterpret_cast<LPCSTR>(source),
			static_cast<int>(sourceLength),
			NULL,
			0);
		if (requiredLength <= 0 ||
			static_cast<size_t>(requiredLength) >= maximumCharacterCount)
		{
			return FALSE;
		}

		destination.resize(static_cast<size_t>(requiredLength) + 1, L'\0');
		if (MultiByteToWideChar(
			CP_UTF8,
			MB_ERR_INVALID_CHARS,
			reinterpret_cast<LPCSTR>(source),
			static_cast<int>(sourceLength),
			&destination[0],
			requiredLength) != requiredLength)
		{
			return FALSE;
		}

		for (int index = 0; index < requiredLength; ++index)
		{
			if (destination[index] == L'\0')
				return FALSE;
		}
		return TRUE;
	}

	BOOL ValidateDecodedElevatedRequest(
		const std::vector<WCHAR>& targetPath,
		const std::vector<WCHAR>& commandLine,
		const std::vector<WCHAR>& workingDirectory,
		const std::vector<CHAR>& pipeName)
	{
		if (targetPath.size() <= 1 || commandLine.size() <= 1 || pipeName.size() <= 1)
			return FALSE;

		const size_t targetLength = targetPath.size() - 1;
		const BOOL targetDriveAbsolute =
			targetLength >= 3 && targetPath[1] == L':' &&
			(targetPath[2] == L'\\' || targetPath[2] == L'/');
		const BOOL targetUncAbsolute =
			targetLength >= 2 && targetPath[0] == L'\\' && targetPath[1] == L'\\';
		if (!targetDriveAbsolute && !targetUncAbsolute)
			return FALSE;

		if (workingDirectory.size() > 1)
		{
			const size_t directoryLength = workingDirectory.size() - 1;
			const BOOL directoryDriveAbsolute =
				directoryLength >= 3 && workingDirectory[1] == L':' &&
				(workingDirectory[2] == L'\\' || workingDirectory[2] == L'/');
			const BOOL directoryUncAbsolute =
				directoryLength >= 2 && workingDirectory[0] == L'\\' &&
				workingDirectory[1] == L'\\';
			if (!directoryDriveAbsolute && !directoryUncAbsolute)
				return FALSE;
		}

		static const char pipePrefix[] = "\\\\.\\pipe\\PRCPipeName";
		return pipeName.size() - 1 >= sizeof(pipePrefix) - 1 &&
			memcmp(&pipeName[0], pipePrefix, sizeof(pipePrefix) - 1) == 0;
	}

}

BOOL ProxyLaneInjectSuspendedProcess(
	HANDLE targetProcess,
	HANDLE targetThread,
	DWORD processId,
	DWORD threadId,
	LPCSTR pipeName,
	ProxyLaneCreateProcessWFunction createProcessFunction)
{
	if (!targetProcess || !targetThread || !pipeName || !pipeName[0])
		return FALSE;

	ProcessArchitecture::ProcessInfo target;
	if (!ProcessArchitecture::Query(targetProcess, target)) return FALSE;
	const ProcessArchitecture::InjectionRoute route =
		ProcessArchitecture::Route(ProcessArchitecture::CurrentModule(), target);
	if (route == ProcessArchitecture::Unsupported)
	{ SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
	if (route == ProcessArchitecture::Direct)
		return AttachToHandles(targetProcess, targetThread, pipeName) == 0xFF01;

	WCHAR hookPath[MAX_PATH] = { 0 };
	WCHAR rundllPath[MAX_PATH] = { 0 };
	if (!BuildCompanionPaths(
		target,
		hookPath,
		_countof(hookPath),
		rundllPath,
		_countof(rundllPath)))
	{
		return FALSE;
	}

	WCHAR pipeNameWide[PROXYLANE_ELEVATED_PIPE_CCH] = { 0 };
	if (!MultiByteToWideChar(
		CP_ACP,
		0,
		pipeName,
		-1,
		pipeNameWide,
		_countof(pipeNameWide)))
	{
		return FALSE;
	}

	RundllHost::Attributes inherited;
	if (!inherited.Initialize(target, targetProcess, targetThread))
		return FALSE;
	WCHAR handleArguments[128] = L"";
	if (inherited.handles[0])
		StringCchPrintfW(handleArguments, _countof(handleArguments),
			L" --process-handle=%lu --thread-handle=%lu",
			HandleToULong(inherited.handles[0]), HandleToULong(inherited.handles[1]));

	WCHAR helperCommand[1024] = { 0 };
	if (FAILED(StringCchPrintfW(
		helperCommand,
		_countof(helperCommand),
		L"\"%s\" \"%s\",AttachTo --pid=%lu --tid=%lu --pipe=%s%s",
		rundllPath,
		hookPath,
		processId,
		threadId,
		pipeNameWide, handleArguments)))
	{
		return FALSE;
	}

	PROCESS_INFORMATION processInfo = {};
	if (!RundllHost::Create(target, helperCommand, inherited, processInfo,
		createProcessFunction ? createProcessFunction : CreateProcessW)) return FALSE;

	WaitForSingleObject(processInfo.hProcess, INFINITE);
	DWORD exitCode = 0;
	const BOOL gotExitCode = GetExitCodeProcess(processInfo.hProcess, &exitCode);
	CloseHandle(processInfo.hThread);
	CloseHandle(processInfo.hProcess);
	if (gotExitCode && exitCode == 0xFF01) return TRUE;
	if (gotExitCode) SetLastError(ERROR_DLL_INIT_FAILED);
	return FALSE;
}

void CALLBACK ElevatedLaunch(HWND, HINSTANCE, LPSTR commandLine, int)
{
	const char requestPrefix[] = "--request=";
	while (commandLine && (*commandLine == ' ' || *commandLine == '\t'))
		++commandLine;
	if (!commandLine || strncmp(commandLine, requestPrefix, sizeof(requestPrefix) - 1) != 0)
		ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);

	const char* encodedRequest = commandLine + sizeof(requestPrefix) - 1;
	const size_t encodedLength = strlen(encodedRequest);
	const size_t decodedCapacity = ProxyLaneBase64UrlDecodedLength(encodedLength);
	if (decodedCapacity == static_cast<size_t>(-1) ||
		decodedCapacity < sizeof(ProxyLaneElevatedLaunchWireHeader) ||
		decodedCapacity > PROXYLANE_ELEVATED_MAX_WIRE_BYTES)
	{
		ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);
	}

	std::vector<BYTE> decodedRequest(decodedCapacity);
	size_t decodedLength = 0;
	ProxyLaneElevatedLaunchRequestView request = { 0 };
	if (!ProxyLaneBase64UrlDecode(
		encodedRequest,
		encodedLength,
		&decodedRequest[0],
		decodedRequest.size(),
		&decodedLength) ||
		!ProxyLaneParseElevatedRequest(&decodedRequest[0], decodedLength, &request))
	{
		ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);
	}

	std::vector<WCHAR> targetPath;
	std::vector<WCHAR> targetCommandLine;
	std::vector<WCHAR> workingDirectory;
	std::vector<CHAR> pipeName;
	if (!Utf8FieldToWide(
		request.targetPath,
		request.targetPathBytes,
		PROXYLANE_ELEVATED_TARGET_CCH,
		targetPath) ||
		!Utf8FieldToWide(
			request.commandLine,
			request.commandLineBytes,
			PROXYLANE_ELEVATED_COMMAND_CCH,
			targetCommandLine) ||
		!Utf8FieldToWide(
			request.workingDirectory,
			request.workingDirectoryBytes,
			PROXYLANE_ELEVATED_DIRECTORY_CCH,
			workingDirectory) ||
		!request.pipeNameBytes ||
		request.pipeNameBytes >= PROXYLANE_ELEVATED_PIPE_CCH)
	{
		ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);
	}

	pipeName.resize(static_cast<size_t>(request.pipeNameBytes) + 1, '\0');
	memcpy(&pipeName[0], request.pipeName, request.pipeNameBytes);
	for (DWORD index = 0; index < request.pipeNameBytes; ++index)
	{
		if (pipeName[index] == '\0')
			ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);
	}
	if (!ValidateDecodedElevatedRequest(
		targetPath,
		targetCommandLine,
		workingDirectory,
		pipeName))
	{
		ExitProcess(PROXYLANE_ELEVATED_INVALID_REQUEST);
	}

	if (!ProxyLaneIsCurrentProcessElevated())
		ExitProcess(PROXYLANE_ELEVATED_NOT_ELEVATED);

	const DWORD attributes = GetFileAttributesW(&targetPath[0]);
	if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
		ExitProcess(PROXYLANE_ELEVATED_INVALID_TARGET);

	STARTUPINFOW startupInfo = { 0 };
	startupInfo.cb = sizeof(startupInfo);
	PROCESS_INFORMATION processInfo = { 0 };
	if (!CreateProcessW(
		&targetPath[0],
		&targetCommandLine[0],
		NULL,
		NULL,
		FALSE,
		CREATE_SUSPENDED,
		NULL,
		workingDirectory[0] ? &workingDirectory[0] : NULL,
		&startupInfo,
		&processInfo))
	{
		ExitProcess(PROXYLANE_ELEVATED_CREATE_FAILED);
	}

    // The elevated sender snapshots itself before forwarding the notification.
    // Record-only notification does not apply the child proxy filter again.
    {
        HookNewProcessInfo child = {};
        child.dwProcessId = processInfo.dwProcessId;
        child.dwThreadId = processInfo.dwThreadId;
        FILETIME c = {}, e = {}, k = {}, u = {};
        if (GetProcessTimes(processInfo.hProcess, &c, &e, &k, &u))
            child.processCreateTime = (ULONGLONG(c.dwHighDateTime) << 32) | c.dwLowDateTime;
        wcsncpy_s(child.szAppPath, &targetPath[0], _TRUNCATE);
        CPRCPipeClient pipe;
        if (pipe.Connect(CA2W(&pipeName[0]))) pipe.PRCShouldInjectNewProcess(&child, true);
    }

	if (!ProxyLaneInjectSuspendedProcess(
		processInfo.hProcess,
		processInfo.hThread,
		processInfo.dwProcessId,
		processInfo.dwThreadId,
		&pipeName[0],
		CreateProcessW))
	{
		TerminateProcess(processInfo.hProcess, PROXYLANE_ELEVATED_INJECTION_FAILED);
		CloseHandle(processInfo.hThread);
		CloseHandle(processInfo.hProcess);
		ExitProcess(PROXYLANE_ELEVATED_INJECTION_FAILED);
	}

	if (ResumeThread(processInfo.hThread) == static_cast<DWORD>(-1))
	{
		TerminateProcess(processInfo.hProcess, PROXYLANE_ELEVATED_RESUME_FAILED);
		CloseHandle(processInfo.hThread);
		CloseHandle(processInfo.hProcess);
		ExitProcess(PROXYLANE_ELEVATED_RESUME_FAILED);
	}

	CloseHandle(processInfo.hThread);
	CloseHandle(processInfo.hProcess);
	ExitProcess(PROXYLANE_ELEVATED_SUCCESS);
}

void CALLBACK ElevatedAttach(HWND, HINSTANCE, LPSTR commandLine, int)
{
	const char requestPrefix[] = "--request=";
	while (commandLine && (*commandLine == ' ' || *commandLine == '\t'))
		++commandLine;
	if (!commandLine || strncmp(commandLine, requestPrefix, sizeof(requestPrefix) - 1) != 0)
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);

	const char* encodedRequest = commandLine + sizeof(requestPrefix) - 1;
	const size_t encodedLength = strlen(encodedRequest);
	const size_t decodedCapacity = ProxyLaneBase64UrlDecodedLength(encodedLength);
	if (decodedCapacity == static_cast<size_t>(-1) ||
		decodedCapacity < sizeof(ProxyLaneElevatedAttachWireHeader) ||
		decodedCapacity > PROXYLANE_ELEVATED_ATTACH_MAX_WIRE_BYTES)
	{
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);
	}

	std::vector<BYTE> decodedRequest(decodedCapacity);
	size_t decodedLength = 0;
	ProxyLaneElevatedAttachRequestView request = { 0 };
	if (!ProxyLaneBase64UrlDecode(
		encodedRequest,
		encodedLength,
		&decodedRequest[0],
		decodedRequest.size(),
		&decodedLength) ||
		!ProxyLaneParseElevatedAttachRequest(&decodedRequest[0], decodedLength, &request))
	{
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);
	}

	std::vector<CHAR> pipeName;
	std::vector<CHAR> resultPipeName;
	if (!CopyAsciiField(request.pipeName, request.pipeNameBytes, pipeName) ||
		!CopyAsciiField(request.resultPipeName, request.resultPipeNameBytes, resultPipeName))
	{
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);
	}

	static const char prcPipePrefix[] = "\\\\.\\pipe\\PRCPipeName";
	if (!HasValidPrefix(pipeName, prcPipePrefix, sizeof(prcPipePrefix) - 1))
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);

	static const char resultPipePrefix[] = PROXYLANE_ELEVATED_ATTACH_RESULT_PIPE_PREFIX;
	if (resultPipeName.size() > 1 &&
		!HasValidPrefix(resultPipeName, resultPipePrefix, sizeof(resultPipePrefix) - 1))
	{
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);
	}

	for (DWORD index = 0; index < request.targetCount; ++index)
	{
		ProxyLaneElevatedAttachTarget target;
		memcpy(&target, request.targets + index, sizeof(target));
		if (target.pid <= 4 || !target.creationTime)
			ExitProcess(PROXYLANE_ELEVATED_ATTACH_INVALID_REQUEST);
	}

	if (!ProxyLaneIsCurrentProcessElevated())
		ExitProcess(PROXYLANE_ELEVATED_ATTACH_NOT_ELEVATED);

	GrantPrivilege(SE_DEBUG_NAME, TRUE);

	std::vector<ProxyLaneElevatedAttachResultEntry> results(request.targetCount);
	BOOL allSucceeded = TRUE;
	for (DWORD index = 0; index < request.targetCount; ++index)
	{
		ProxyLaneElevatedAttachTarget target;
		memcpy(&target, request.targets + index, sizeof(target));
		results[index].pid = target.pid;
		results[index].error = ERROR_GEN_FAILURE;

#if defined(_M_ARM64) && !defined(_M_ARM64EC)
		const DWORD desiredAccess = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
			PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | SYNCHRONIZE;
#else
		const DWORD desiredAccess = PROCESS_ALL_ACCESS;
#endif
		HANDLE process = OpenProcess(desiredAccess, FALSE, target.pid);
		if (!process)
		{
			const DWORD error = GetLastError();
			results[index].error = error ? error : ERROR_ACCESS_DENIED;
			allSucceeded = FALSE;
			continue;
		}

		DWORD error = ERROR_SUCCESS;
		if (QueryTargetCreationTime(process) != target.creationTime ||
			WaitForSingleObject(process, 0) != WAIT_TIMEOUT)
		{
			error = ERROR_NOT_FOUND;
		}
		else if (!ProxyLaneInjectRunningProcess(process, target.pid, &pipeName[0]))
		{
			error = GetLastError();
			if (!error)
				error = ERROR_DLL_INIT_FAILED;
		}

		CloseHandle(process);
		results[index].error = error;
		if (error != ERROR_SUCCESS)
			allSucceeded = FALSE;
	}

	WriteElevatedAttachResults(resultPipeName, results);
	ExitProcess(allSucceeded
		? PROXYLANE_ELEVATED_ATTACH_SUCCESS
		: PROXYLANE_ELEVATED_ATTACH_PARTIAL_OR_FAILED);
}

BOOL WINAPI gp_InjectRunningProcess(HANDLE targetProcess, DWORD processId, LPCSTR pipeName)
{
	return ProxyLaneInjectRunningProcess(targetProcess, processId, pipeName);
}
