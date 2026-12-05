#pragma once

#include <vector>

enum AutomationExitCode
{
	AUTOMATION_EXIT_SUCCESS = 0,
	AUTOMATION_EXIT_INVALID_COMMAND_LINE = 2,
	AUTOMATION_EXIT_PROFILE_INVALID = 3,
	AUTOMATION_EXIT_PROXY_START_FAILED = 4,
	AUTOMATION_EXIT_TARGET_INVALID = 5,
	AUTOMATION_EXIT_CREATE_PROCESS_FAILED = 6,
	AUTOMATION_EXIT_INJECTION_FAILED = 7,
	AUTOMATION_EXIT_ARCH_FORWARD_FAILED = 8,
	AUTOMATION_EXIT_COMMAND_FORWARD_FAILED = 9,
	AUTOMATION_EXIT_POLICY_BLOCKED = 10
};

struct AutomationOptions
{
	AutomationOptions()
		: enabled(FALSE)
		, showHelp(FALSE)
		, elevated(FALSE), packaged(FALSE), shortcut(FALSE), waitExit(FALSE)
		, literalArguments(FALSE), showWindow(-1)
	{
	}

	BOOL enabled;
	BOOL showHelp;
	BOOL logonStart = FALSE;
	CString profileName;
	CString targetPath;
	CString applicationName;
	CString initialArguments;
	CString workingDirectory;
	BOOL elevated;
	BOOL packaged;
	BOOL shortcut; // User-created link: report failures visibly, unlike unattended CLI calls.
	BOOL waitExit; // Explicit launcher mode; ordinary --auto remains asynchronous.
	BOOL literalArguments; // Shell has already interpreted the original request.
	int showWindow; // -1 keeps the ordinary CLI's default STARTUPINFO.
	std::vector<CString> targetArguments;
	CString bootstrapEventName;
	CString shellPipe; // Internal Shell helper creates/injects locally using this existing PRC host.
	CString shellVerb;
};

BOOL ReadLogonProfile(int argc, LPWSTR const* argv, CString& profile);
BOOL ParseAutomationOptions(
	LPCWSTR commandLine,
	AutomationOptions& options,
	CString& errorMessage);

CString QuoteCommandLineArgument(const CString& argument);
BOOL ExpandLaunchEnvironment(const CString& source, CString& expanded);
CString BuildAutomationCommandLine(
	const AutomationOptions& options,
	LPCTSTR bootstrapEventName);
