#pragma once
#include "ShellTarget.h"
#include <vector>

#pragma comment(lib, "advapi32.lib")

namespace AppPaths
{
	const DWORD AppExecLinkTag = 0x8000001B; // IO_REPARSE_TAG_APPEXECLINK, absent from the XP SDK

	// App execution aliases have no PE header. Keep the alias as the launch
	// path so Windows applies its package activation semantics.
	inline bool IsAppExecutionAlias(LPCWSTR path, DWORD attrs)
	{
		if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_REPARSE_POINT) ||
			(attrs & FILE_ATTRIBUTE_DIRECTORY) || _wcsicmp(PathFindExtensionW(path), L".exe"))
			return false;
		// FindFirstFile accepts patterns. Only query an exact path, including
		// extended-length paths whose prefix contains a literal question mark.
		if (wcspbrk(path + (wcsncmp(path, L"\\\\?\\", 4) == 0 ? 4 : 0), L"*?"))
			return false;
		WIN32_FIND_DATAW data = {};
		const HANDLE search = FindFirstFileW(path, &data);
		if (search == INVALID_HANDLE_VALUE) return false;
		FindClose(search);
		return (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && data.dwReserved0 == AppExecLinkTag;
	}

	inline bool IsExecutableFile(LPCWSTR path, DWORD attrs)
	{
		DWORD binaryType = 0;
		return IsAppExecutionAlias(path, attrs) || GetBinaryTypeW(path, &binaryType);
	}

	inline bool IsSafeBareExecutableName(LPCWSTR name)
	{
		if (!name || !*name) return false;
		for (LPCWSTR p = name; *p; ++p)
		{
			if (*p < L' ' || *p == L'"' || *p == L'\\' || *p == L'/' || *p == L':')
				return false;
		}
		LPCWSTR ext = PathFindExtensionW(name);
		return !ext || !*ext || !_wcsicmp(ext, L".exe");
	}

	inline bool ReadRegistryAppPathValue(HKEY root, LPCWSTR subkey, std::wstring& rawValue, DWORD& valueType)
	{
		rawValue.clear();
		valueType = 0;
		HKEY key = NULL;
		if (RegOpenKeyExW(root, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS)
			return false;

		DWORD bytes = 0;
		LONG status = RegQueryValueExW(key, NULL, NULL, &valueType, NULL, &bytes);
		if (status != ERROR_SUCCESS || !bytes || bytes > 65536 || (valueType != REG_SZ && valueType != REG_EXPAND_SZ))
		{
			RegCloseKey(key);
			return false;
		}

		std::vector<WCHAR> buffer(bytes / sizeof(WCHAR) + 2, L'\0');
		DWORD readBytes = static_cast<DWORD>(buffer.size() * sizeof(WCHAR));
		status = RegQueryValueExW(key, NULL, NULL, &valueType, reinterpret_cast<BYTE*>(buffer.data()), &readBytes);
		RegCloseKey(key);
		if (status != ERROR_SUCCESS || (valueType != REG_SZ && valueType != REG_EXPAND_SZ))
			return false;

		const size_t chars = readBytes / sizeof(WCHAR);
		if (chars < buffer.size()) buffer[chars] = L'\0';
		rawValue.assign(buffer.data());
		return !rawValue.empty();
	}

	inline bool ValidateResolvedBinary(const std::wstring& rawValue, DWORD valueType, std::wstring& resolvedPath)
	{
		resolvedPath.clear();
		std::wstring value = rawValue;
		if (valueType == REG_EXPAND_SZ || value.find(L'%') != std::wstring::npos)
		{
			std::wstring expanded;
			if (!ShellTarget::ExpandEnvironment(value.c_str(), expanded)) return false;
			value.swap(expanded);
		}

		value = ShellTarget::StripOneMatchingQuotePair(value);
		if (value.empty() || ShellTarget::HasControlOrQuote(value)) return false;

		WCHAR full[32768] = {};
		const DWORD length = GetFullPathNameW(value.c_str(), _countof(full), full, NULL);
		if (!length || length >= _countof(full)) return false;

		const DWORD attrs = GetFileAttributesW(full);
		if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) return false;

		if (!IsExecutableFile(full, attrs)) return false;

		resolvedPath.assign(full);
		return true;
	}

	// Resolve bare executable names (e.g. "chrome.exe" or "chrome") via per-user/machine App Paths.
	inline bool Resolve(LPCWSTR name, std::wstring& resolvedPath)
	{
		resolvedPath.clear();
		if (!IsSafeBareExecutableName(name)) return false;

		const std::wstring prefix = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\";
		std::vector<std::wstring> subkeys;
		LPCWSTR ext = PathFindExtensionW(name);
		if (!ext || !*ext)
		{
			subkeys.push_back(prefix + name + L".exe");
			subkeys.push_back(prefix + name);
		}
		else
		{
			subkeys.push_back(prefix + name);
		}

		const HKEY roots[] = { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE };
		for (const std::wstring& subkey : subkeys)
		{
			for (HKEY root : roots)
			{
				std::wstring rawValue;
				DWORD valueType = 0;
				if (ReadRegistryAppPathValue(root, subkey.c_str(), rawValue, valueType) &&
					ValidateResolvedBinary(rawValue, valueType, resolvedPath))
				{
					return true;
				}
			}
		}
		return false;
	}
}
