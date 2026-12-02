#pragma once
#include <windows.h>
#include <shlwapi.h>
#include <string>
#include <vector>

#pragma comment(lib, "shlwapi.lib")

namespace ShellTarget
{
	inline std::wstring StripOneMatchingQuotePair(const std::wstring& value)
	{
		if (value.size() >= 2 && value.front() == L'"' && value.back() == L'"')
			return value.substr(1, value.size() - 2);
		return value;
	}

	inline bool HasControlOrQuote(const std::wstring& value)
	{
		for (size_t i = 0; i < value.size(); ++i)
		{
			if (value[i] < L' ' || value[i] == L'"')
				return true;
		}
		return false;
	}

	inline bool IsFolderVerb(LPCWSTR verb)
	{
		return !verb || !*verb ||
			!_wcsicmp(verb, L"open") ||
			!_wcsicmp(verb, L"explore") ||
			!_wcsicmp(verb, L"opennew") ||
			!_wcsicmp(verb, L"opennewwindow") ||
			!_wcsicmp(verb, L"opennewtab") ||
			!_wcsicmp(verb, L"opennewprocess");
	}

	inline bool IsFolderClassName(LPCWSTR className)
	{
		return className &&
			(!_wcsicmp(className, L"folder") || !_wcsicmp(className, L"directory"));
	}

	inline bool ExpandEnvironment(LPCWSTR source, std::wstring& expanded)
	{
		expanded.clear();
		if (!source || !*source) return true;
		DWORD required = ExpandEnvironmentStringsW(source, NULL, 0);
		while (required && required <= 32767)
		{
			std::vector<WCHAR> buffer(required, L'\0');
			const DWORD written = ExpandEnvironmentStringsW(source, buffer.data(), required);
			if (!written) return false;
			if (written <= required)
			{
				expanded.assign(buffer.data());
				return true;
			}
			required = written;
		}
		if (required) SetLastError(ERROR_FILENAME_EXCED_RANGE);
		return false;
	}

	inline bool NormalizeLocalCandidate(LPCWSTR file, LPCWSTR directory, std::wstring& candidate)
	{
		candidate.clear();
		if (!file || !*file) return false;
		candidate = StripOneMatchingQuotePair(file);
		if (candidate.empty() || HasControlOrQuote(candidate)) return false;
		if (candidate.find(L"://") != std::wstring::npos) return false;
		if (PathIsRelativeW(candidate.c_str()) && directory && *directory)
		{
			const std::wstring relative = std::wstring(directory) + L"\\" + candidate;
			if (GetFileAttributesW(relative.c_str()) != INVALID_FILE_ATTRIBUTES)
				candidate = relative;
		}
		return true;
	}

	inline bool IsDirectoryPath(LPCWSTR file, LPCWSTR directory)
	{
		std::wstring candidate;
		if (!NormalizeLocalCandidate(file, directory, candidate)) return false;
		const DWORD attrs = GetFileAttributesW(candidate.c_str());
		return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
	}
}
