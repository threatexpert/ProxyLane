#pragma once

// Resolve in the helper, before forwarding, using the caller's user/environment.
// S_FALSE means this is not an HTTP(S) URL. Failure never invokes the Shell.
namespace ShellUrlLaunch
{
	enum TargetDisposition
	{
		TARGET_DIRECT = 0,
		TARGET_RESOLVED_EXE = 1,
		TARGET_PASSTHROUGH = 2,
		TARGET_BLOCK = 3
	};

	struct TargetResolution
	{
		TargetDisposition disposition = TARGET_BLOCK;
		HRESULT error = E_FAIL;
		CString executable;
		CString arguments;
		CString resolvedTarget;
		CString reason;
	};

	bool IsWebUrl(const CString& target);
	bool IsUriTarget(const CString& target);
	bool IsNonFallbackExtension(LPCWSTR extension);
	bool IsBenignShellVerb(LPCWSTR verb);
	HRESULT Resolve(const CString& url, CString& executable, CString& arguments);
	HRESULT BuildCommand(const CString& url, const CString& executable,
		const CString& commandTemplate, CString& arguments);
	TargetResolution ResolveShellTarget(const CString& target, LPCWSTR verb, const CString& callerArgs);
}
