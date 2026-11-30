#include "stdafx.h"
#include "ShellUrlLaunch.h"
#include "AutomationOptions.h"
#include <shlwapi.h>
#include <shellapi.h>

#pragma comment(lib, "shlwapi.lib")

namespace ShellUrlLaunch
{
	bool IsWebUrl(const CString& target)
	{
		return target.Left(7).CompareNoCase(L"http://") == 0 ||
			target.Left(8).CompareNoCase(L"https://") == 0;
	}

	static bool ExtractUriScheme(const CString& target, CString& scheme)
	{
		scheme.Empty();
		const int colon = target.Find(L':');
		if (colon < 2) return false;
		const wchar_t first = target[0];
		if (!((first >= L'a' && first <= L'z') || (first >= L'A' && first <= L'Z'))) return false;
		for (int i = 1; i < colon; ++i)
		{
			const wchar_t ch = target[i];
			const bool ok = (ch >= L'a' && ch <= L'z') || (ch >= L'A' && ch <= L'Z') ||
				(ch >= L'0' && ch <= L'9') || ch == L'+' || ch == L'-' || ch == L'.';
			if (!ok) return false;
		}
		scheme = target.Left(colon);
		scheme.MakeLower();
		return true;
	}

	bool IsUriTarget(const CString& target)
	{
		CString scheme;
		return ExtractUriScheme(target, scheme);
	}

	bool IsNonFallbackExtension(LPCWSTR extension)
	{
		if (!extension || !*extension) return false;
		static const LPCWSTR nonFallback[] = {
			L".bat", L".cmd", L".vbs", L".vbe", L".js", L".jse", L".wsf", L".wsh",
			L".hta", L".ps1", L".py", L".pyw", L".lnk", L".url", L".appinstaller"
		};
		for (LPCWSTR ext : nonFallback)
			if (!_wcsicmp(extension, ext)) return true;
		return false;
	}

	bool IsBenignShellVerb(LPCWSTR verb)
	{
		if (!verb || !*verb) return false;
		static const LPCWSTR benign[] = {
			L"properties", L"explore", L"find", L"print", L"printto"
		};
		for (LPCWSTR item : benign)
			if (!_wcsicmp(verb, item)) return true;
		return false;
	}

	static bool IsNonFallbackScheme(const CString& scheme)
	{
		return scheme == L"http" || scheme == L"https" || scheme == L"ms-appinstaller" ||
			scheme == L"javascript" || scheme == L"vbscript" || scheme == L"jscript" ||
			scheme == L"data" || scheme == L"about" || scheme == L"ms-msdt";
	}

	static bool IsDangerousScheme(const CString& scheme)
	{
		return scheme == L"javascript" || scheme == L"vbscript" || scheme == L"jscript" ||
			scheme == L"data" || scheme == L"about" || scheme == L"ms-msdt";
	}

	static bool Placeholder(const CString& value)
	{
		return value == L"%1" || value == L"%l" || value == L"%L";
	}

	static HRESULT BuildCommandFromTemplate(const CString& item, const CString& callerArgs,
		const CString& expectedExecutable, const CString& commandTemplate,
		bool isUrl, bool verifyBinaryExists, CString& resolvedExe, CString& arguments)
	{
		resolvedExe.Empty();
		arguments.Empty();
		if (isUrl)
		{
			const int schemeEnd = item.Find(L':');
			if (schemeEnd < 2) return E_INVALIDARG;
			if (item.Mid(schemeEnd, 3) == L"://")
			{
				const int authority = schemeEnd + 3;
				if (authority >= item.GetLength() || item[authority] == L'/' || item[authority] == L'?' || item[authority] == L'#')
					return E_INVALIDARG;
			}
			// Raw quotes/control characters are not valid URI data. Escaped URI bytes
			// remain opaque, including percent sequences that resemble environment names.
			for (int i = 0; i < item.GetLength(); ++i)
				if (item[i] < L' ' || item[i] == L'"') return E_INVALIDARG;
			if (!callerArgs.IsEmpty()) return E_INVALIDARG;
		}
		else
		{
			if (item.IsEmpty()) return E_INVALIDARG;
			for (int i = 0; i < item.GetLength(); ++i)
				if (item[i] < L' ' || item[i] == L'"') return E_INVALIDARG;
			for (int i = 0; i < callerArgs.GetLength(); ++i)
				if (callerArgs[i] == L'\r' || callerArgs[i] == L'\n') return E_INVALIDARG;
		}

		int count = 0;
		LPWSTR* argv = CommandLineToArgvW(commandTemplate, &count);
		if (!argv) return HRESULT_FROM_WIN32(GetLastError());
		std::vector<CString> tokens;
		for (int i = 0; i < count; ++i) tokens.push_back(argv[i]);
		LocalFree(argv);
		if (tokens.size() < 2) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);

		CString image;
		if (!ExpandLaunchEnvironment(tokens[0], image)) return HRESULT_FROM_WIN32(GetLastError());
		if (verifyBinaryExists && PathIsRelativeW(image))
		{
			WCHAR resolved[MAX_PATH] = {};
			if (!SearchPathW(NULL, image, L".exe", _countof(resolved), resolved, NULL))
				return HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT);
			image = resolved;
		}
		if (!expectedExecutable.IsEmpty() && image.CompareNoCase(expectedExecutable))
			return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		if (verifyBinaryExists)
		{
			DWORD binary = 0;
			if (!GetBinaryTypeW(image, &binary))
				return HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT);
		}

		const CString name(PathFindFileNameW(image));
		if (!name.CompareNoCase(L"explorer.exe") || !name.CompareNoCase(L"rundll32.exe"))
			return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		if (isUrl && (!name.CompareNoCase(L"cmd.exe") || !name.CompareNoCase(L"powershell.exe") ||
			!name.CompareNoCase(L"wscript.exe") || !name.CompareNoCase(L"cscript.exe") || !name.CompareNoCase(L"mshta.exe")))
			return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);

		CString result;
		unsigned substitutions = 0;
		bool consumedWildcard = false;
		for (size_t i = 1; i < tokens.size(); ++i)
		{
			if (!result.IsEmpty()) result += L" ";
			const CString& token = tokens[i];
			if (token == L"--single-argument" || token == L"--single-argument=%1")
			{
				// Chromium consumes the raw remainder, not Windows argv quoting.
				// Do not put quotes around the item or append arguments after it.
				const bool separate = token == L"--single-argument";
				if (substitutions || !callerArgs.IsEmpty() ||
					(separate ? i + 2 != tokens.size() || !Placeholder(tokens[i + 1]) : i + 1 != tokens.size()))
					return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
				result += separate ? L"--single-argument " : L"--single-argument=";
				result += item;
				++substitutions;
				break;
			}
			if (Placeholder(token))
			{
				result += QuoteCommandLineArgument(item);
				++substitutions;
			}
			else if (token == L"%1,%*" && !isUrl)
			{
				if (i + 1 != tokens.size() || consumedWildcard) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
				result += QuoteCommandLineArgument(item);
				if (!callerArgs.IsEmpty()) { result += L","; result += callerArgs; }
				++substitutions;
				consumedWildcard = true;
			}
			else if (token == L"%*" && !isUrl)
			{
				if (i + 1 != tokens.size() || consumedWildcard) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
				if (!callerArgs.IsEmpty()) result += callerArgs;
				else if (!result.IsEmpty() && result[result.GetLength() - 1] == L' ') result.Delete(result.GetLength() - 1);
				consumedWildcard = true;
			}
			else
			{
				CString expanded;
				if (!ExpandLaunchEnvironment(token, expanded)) return HRESULT_FROM_WIN32(GetLastError());
				// Reject unknown/embedded Shell substitutions instead of inventing semantics.
				if (expanded.Find(L'%') >= 0) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
				result += QuoteCommandLineArgument(expanded);
			}
		}
		if (substitutions != 1 || result.IsEmpty()) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		if (!callerArgs.IsEmpty() && !consumedWildcard && isUrl) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		if (image.GetLength() + result.GetLength() + 4 >= 32767)
			return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
		resolvedExe = image;
		arguments = result;
		return S_OK;
	}

	HRESULT BuildCommand(const CString& url, const CString& executable,
		const CString& commandTemplate, CString& arguments)
	{
		arguments.Empty();
		if (!IsWebUrl(url)) return E_INVALIDARG;
		CString resolvedExe;
		return BuildCommandFromTemplate(url, L"", executable, commandTemplate, true, false, resolvedExe, arguments);
	}

	static HRESULT Query(ASSOCF flags, ASSOCSTR kind, LPCWSTR assoc, LPCWSTR verb, CString& value)
	{
		value.Empty();
		DWORD length = 32768;
		std::vector<WCHAR> buffer(length);
		HRESULT hr = AssocQueryStringW(flags, kind, assoc, verb, buffer.data(), &length);
		if (hr == S_OK && buffer[0]) { value = buffer.data(); return S_OK; }
		return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION);
	}

	static HRESULT ResolveAssociation(LPCWSTR assocKey, bool isProtocol, LPCWSTR verb,
		const CString& item, const CString& callerArgs,
		CString& executable, CString& arguments, bool& hasDelegate, bool& isOpenWith)
	{
		executable.Empty();
		arguments.Empty();
		hasDelegate = false;
		isOpenWith = false;
		OSVERSIONINFO version = { sizeof(version) };
		if (!GetVersionEx(&version)) return HRESULT_FROM_WIN32(GetLastError());
		const bool modern = version.dwMajorVersion > 6 || (version.dwMajorVersion == 6 && version.dwMinorVersion >= 2);
		// ASSOCF_IS_PROTOCOL is Windows 8+. XP uses the original association API.
		const ASSOCF flags = static_cast<ASSOCF>(ASSOCF_NOTRUNCATE | (isProtocol && modern ? 0x1000 : 0));
		const LPCWSTR queryVerb = (verb && *verb) ? verb : NULL;

		CString image, command, delegate;
		if (modern)
		{
			const HRESULT delegateResult = Query(flags, static_cast<ASSOCSTR>(18), assocKey, queryVerb, delegate);
			if (delegateResult == S_OK) hasDelegate = true;
			else if (delegateResult != HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) &&
				delegateResult != HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) &&
				delegateResult != HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND))
				return delegateResult;
		}
		const HRESULT exeHr = Query(flags, ASSOCSTR_EXECUTABLE, assocKey, queryVerb, image);
		const HRESULT cmdHr = Query(flags, ASSOCSTR_COMMAND, assocKey, queryVerb, command);
		if (FAILED(cmdHr)) return FAILED(exeHr) ? cmdHr : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);

		CString expectedExe;
		if (SUCCEEDED(exeHr))
		{
			if (image == L"%1" || image == L"%L" || image == L"%l")
			{
				if (isProtocol) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
				const LPCWSTR ext = PathFindExtensionW(item);
				if (!_wcsicmp(ext, L".bat") || !_wcsicmp(ext, L".cmd"))
				{
					CString cmdPath;
					if (!ExpandLaunchEnvironment(L"%ComSpec%", cmdPath) || cmdPath.Find(L'%') >= 0)
					{
						WCHAR sysDir[MAX_PATH] = {};
						if (!GetSystemDirectoryW(sysDir, _countof(sysDir))) return HRESULT_FROM_WIN32(GetLastError());
						cmdPath = CString(sysDir) + L"\\cmd.exe";
					}
					DWORD binary = 0;
					if (!GetBinaryTypeW(cmdPath, &binary)) return HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT);
					for (int i = 0; i < item.GetLength(); ++i)
						if (item[i] < L' ' || item[i] == L'"') return E_INVALIDARG;
					executable = cmdPath;
					CString inner = QuoteCommandLineArgument(item);
					if (!callerArgs.IsEmpty()) inner += L" " + callerArgs;
					arguments = L"/s /c \"" + inner + L"\"";
					return executable.GetLength() + arguments.GetLength() + 4 < 32767 ? S_OK : HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
				}
				return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
			}
			CString expanded;
			if (!ExpandLaunchEnvironment(image, expanded)) return HRESULT_FROM_WIN32(GetLastError());
			if (!_wcsicmp(PathFindFileNameW(expanded), L"OpenWith.exe")) { isOpenWith = true; return HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION); }
			if (!PathIsRelativeW(expanded))
			{
				DWORD binary = 0;
				if (!GetBinaryTypeW(expanded, &binary)) return HRESULT_FROM_WIN32(ERROR_BAD_EXE_FORMAT);
				expectedExe = expanded;
			}
		}

		CString resolvedExe;
		const HRESULT built = BuildCommandFromTemplate(item, callerArgs, expectedExe, command, isProtocol, true, resolvedExe, arguments);
		if (FAILED(built)) return built;
		if (!_wcsicmp(PathFindFileNameW(resolvedExe), L"OpenWith.exe")) { isOpenWith = true; return HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION); }
		if (hasDelegate) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		executable = resolvedExe;
		return S_OK;
	}

	HRESULT Resolve(const CString& url, CString& executable, CString& arguments)
	{
		executable.Empty(); arguments.Empty();
		if (!IsWebUrl(url)) return S_FALSE;
		CString protocol = url.Left(url.Find(L':'));
		protocol.MakeLower();
		bool hasDelegate = false, isOpenWith = false;
		const HRESULT hr = ResolveAssociation(protocol, true, L"open", url, L"", executable, arguments, hasDelegate, isOpenWith);
		if (isOpenWith || hasDelegate) return HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		return hr;
	}

	static TargetResolution MakeBlock(HRESULT error, LPCWSTR reason)
	{
		TargetResolution out;
		out.disposition = TARGET_BLOCK;
		out.error = FAILED(error) ? error : HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED);
		out.reason = reason;
		return out;
	}

	static TargetResolution MakePassthrough(LPCWSTR reason)
	{
		TargetResolution out;
		out.disposition = TARGET_PASSTHROUGH;
		out.error = S_FALSE;
		out.reason = reason;
		return out;
	}

	static TargetResolution ResolveUrlShortcutFile(const CString& urlPath, LPCWSTR verb, const CString& callerArgs, int depth)
	{
		if (depth > 1) return MakeBlock(HRESULT_FROM_WIN32(ERROR_INVALID_DATA), L"recursive .url");
		WCHAR targetUrl[2084] = {};
		const DWORD copied = GetPrivateProfileStringW(L"InternetShortcut", L"URL", L"", targetUrl, _countof(targetUrl), urlPath);
		if (!copied || copied >= _countof(targetUrl) - 1)
			return MakeBlock(HRESULT_FROM_WIN32(ERROR_INVALID_DATA), L"invalid .url target");
		CString trimmed(targetUrl);
		trimmed.Trim();
		if (trimmed.IsEmpty() || !IsUriTarget(trimmed))
			return MakeBlock(HRESULT_FROM_WIN32(ERROR_INVALID_DATA), L"invalid .url target URI");
		TargetResolution inner = ResolveShellTarget(trimmed, verb, callerArgs);
		if (inner.disposition == TARGET_DIRECT)
			return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported .url target");
		if (inner.disposition == TARGET_PASSTHROUGH)
			return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unresolvable .url target");
		return inner;
	}

	TargetResolution ResolveShellTarget(const CString& target, LPCWSTR verb, const CString& callerArgs)
	{
		if (target.IsEmpty()) return MakeBlock(E_INVALIDARG, L"empty target");

		if (target.Left(7).CompareNoCase(L"file://") == 0)
		{
			WCHAR converted[MAX_PATH] = {};
			DWORD length = _countof(converted);
			if (FAILED(PathCreateFromUrlW(target, converted, &length, 0)) || !converted[0])
				return MakeBlock(E_INVALIDARG, L"invalid file URL");
			return ResolveShellTarget(converted, verb, callerArgs);
		}

		CString scheme;
		if (ExtractUriScheme(target, scheme))
		{
			if (scheme == L"shell")
			{
				if (target.Left(17).CompareNoCase(L"shell:AppsFolder\\") == 0)
				{
					if (verb && *verb && _wcsicmp(verb, L"open") && _wcsicmp(verb, L"runas"))
						return IsBenignShellVerb(verb) ? MakePassthrough(L"shell UI verb") : MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported packaged verb");
					TargetResolution direct;
					direct.disposition = TARGET_DIRECT;
					direct.error = S_OK;
					direct.resolvedTarget = target;
					return direct;
				}
				return MakePassthrough(L"shell namespace");
			}
			if (IsDangerousScheme(scheme))
				return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"blocked URI scheme");
			if ((scheme == L"http" || scheme == L"https") && verb && *verb && _wcsicmp(verb, L"open") && _wcsicmp(verb, L"runas"))
				return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported HTTP verb");

			CString executable, arguments;
			bool hasDelegate = false, isOpenWith = false;
			const HRESULT hr = ResolveAssociation(scheme, true, verb, target, callerArgs, executable, arguments, hasDelegate, isOpenWith);
			if (SUCCEEDED(hr))
			{
				TargetResolution resolved;
				resolved.disposition = TARGET_RESOLVED_EXE;
				resolved.error = S_OK;
				resolved.executable = executable;
				resolved.arguments = arguments;
				resolved.resolvedTarget = target;
				return resolved;
			}
			if (IsNonFallbackScheme(scheme))
				return MakeBlock(hr, L"unresolvable network/installer URI");
			if (hasDelegate || isOpenWith || hr == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) || hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED))
				return MakePassthrough(isOpenWith ? L"protocol OpenWith" : (hasDelegate ? L"protocol DelegateExecute" : L"unsupported protocol handler"));
			return MakeBlock(hr, L"invalid URI launch");
		}

		if (IsBenignShellVerb(verb))
			return MakePassthrough(L"shell UI verb");

		const DWORD attrs = GetFileAttributesW(target);
		if (attrs == INVALID_FILE_ATTRIBUTES)
			return MakeBlock(HRESULT_FROM_WIN32(GetLastError()), L"target not found");
		if (attrs & FILE_ATTRIBUTE_DIRECTORY)
		{
			if (callerArgs.IsEmpty() && (!verb || !*verb || !_wcsicmp(verb, L"open") || !_wcsicmp(verb, L"explore")))
				return MakePassthrough(L"directory");
			return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"directory with arguments or unsupported verb");
		}

		const LPCWSTR ext = PathFindExtensionW(target);
		if (!_wcsicmp(ext, L".lnk"))
		{
			if (verb && *verb && _wcsicmp(verb, L"open") && _wcsicmp(verb, L"runas"))
				return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported shortcut verb");
			TargetResolution direct;
			direct.disposition = TARGET_DIRECT;
			direct.error = S_OK;
			direct.resolvedTarget = target;
			return direct;
		}

		DWORD binaryType = 0;
		if (GetBinaryTypeW(target, &binaryType))
		{
			if (verb && *verb && _wcsicmp(verb, L"open") && _wcsicmp(verb, L"runas"))
				return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported executable verb");
			TargetResolution direct;
			direct.disposition = TARGET_DIRECT;
			direct.error = S_OK;
			direct.resolvedTarget = target;
			return direct;
		}

		if (!_wcsicmp(ext, L".url"))
		{
			if (verb && *verb && _wcsicmp(verb, L"open") && _wcsicmp(verb, L"runas"))
				return MakeBlock(HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED), L"unsupported .url verb");
			return ResolveUrlShortcutFile(target, verb, callerArgs, 0);
		}

		const bool strictExt = IsNonFallbackExtension(ext);
		if (!ext || !*ext)
			return MakePassthrough(L"extensionless non-executable file");

		CString executable, arguments;
		bool hasDelegate = false, isOpenWith = false;
		const HRESULT hr = ResolveAssociation(ext, false, verb, target, callerArgs, executable, arguments, hasDelegate, isOpenWith);
		if (SUCCEEDED(hr))
		{
			TargetResolution resolved;
			resolved.disposition = TARGET_RESOLVED_EXE;
			resolved.error = S_OK;
			resolved.executable = executable;
			resolved.arguments = arguments;
			resolved.resolvedTarget = target;
			return resolved;
		}
		if (strictExt)
			return MakeBlock(hr, L"unresolvable script or installer");
		if (hasDelegate || isOpenWith || hr == HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) || hr == HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED))
			return MakePassthrough(isOpenWith ? L"file OpenWith" : (hasDelegate ? L"file DelegateExecute" : L"unsupported file handler"));
		return MakeBlock(hr, L"file association resolution failed");
	}
}
