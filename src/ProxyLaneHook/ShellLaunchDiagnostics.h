#pragma once

// Shared by the Shell caller, the host resolver and the launch helper.
namespace ShellLaunchDiagnostics
{
	inline CString Field(LPCWSTR value)
	{
		CString text(value ? value : L"");
		text.Replace(L'\r', L' ');
		text.Replace(L'\n', L' ');
		return text;
	}

	inline CString Error(DWORD error)
	{
		CString result;
		if (error & 0x80000000)
			result.Format(L"0x%08lX", error);
		else
			result.Format(L"%lu", error);
		if (!error) return result + L" (no error code supplied)";

		WCHAR text[512] = {};
		const DWORD flags = FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
		if (FormatMessageW(flags, NULL, error, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), text, _countof(text), NULL) ||
			FormatMessageW(flags, NULL, error, 0, text, _countof(text), NULL))
			result += L" (" + Field(text).TrimRight(L" .") + L")";
		return result;
	}

	// A post-failure snapshot only. Readable attributes do not prove launch access.
	inline CString DirectoryStatus(LPCWSTR cwd)
	{
		if (!cwd || !*cwd) return L"inherited";
		const DWORD attrs = GetFileAttributesW(cwd);
		if (attrs != INVALID_FILE_ATTRIBUTES)
			return (attrs & FILE_ATTRIBUTE_DIRECTORY) ? L"directory" : L"not a directory";
		const DWORD error = GetLastError();
		return L"attributes unavailable, " + Error(error);
	}

	inline CString Details(LPCWSTR stage, DWORD error, LPCWSTR target, LPCWSTR cwd, LPCWSTR reason = NULL)
	{
		CString text;
		text.Format(L"stage=%s \x00b7 error=%s", stage, static_cast<LPCWSTR>(Error(error)));
		if (reason && *reason) text += L" \x00b7 reason=" + Field(reason);
		text += L" \x00b7 target=" + Field(target ? target : L"(no file)");
		if (cwd && *cwd) text += L" \x00b7 cwd=" + Field(cwd);
		return text;
	}

	inline CString Blocked(LPCWSTR caller, DWORD pid, LPCWSTR stage, HRESULT hr,
		LPCWSTR target, LPCWSTR cwd, LPCWSTR reason = NULL)
	{
		CString message;
		message.Format(L"[Shell] %s (%lu) \x00b7 Blocked \x00b7 ", caller, pid);
		const DWORD error = HRESULT_FACILITY(hr) == FACILITY_WIN32 ? HRESULT_CODE(hr) : static_cast<DWORD>(hr);
		return message + Details(stage, error, target, cwd, reason) + L" \x00b7 no direct fallback";
	}
}
