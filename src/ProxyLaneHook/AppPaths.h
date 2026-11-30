#pragma once
#include <windows.h>
#include <shlwapi.h>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

namespace AppPaths
{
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
			DWORD required = ExpandEnvironmentStringsW(value.c_str(), NULL, 0);
			if (!required || required > 32767) return false;
			std::vector<WCHAR> expanded(required, L'\0');
			const DWORD written = ExpandEnvironmentStringsW(value.c_str(), expanded.data(), required);
			if (!written || written > required) return false;
			value.assign(expanded.data());
		}

		if (value.size() >= 2 && value.front() == L'"' && value.back() == L'"')
			value = value.substr(1, value.size() - 2);
		if (value.empty()) return false;
		for (wchar_t ch : value)
		{
			if (ch < L' ' || ch == L'"') return false;
		}

		WCHAR full[32768] = {};
		const DWORD length = GetFullPathNameW(value.c_str(), _countof(full), full, NULL);
		if (!length || length >= _countof(full)) return false;

		const DWORD attrs = GetFileAttributesW(full);
		if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) return false;

		DWORD binaryType = 0;
		if (!GetBinaryTypeW(full, &binaryType)) return false;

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
