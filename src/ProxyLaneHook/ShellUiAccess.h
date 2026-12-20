#pragma once
#include "AppPaths.h"
#include <winioctl.h>

namespace ShellUiAccess
{
	// AppExecLink v3 stores package family, app ID and executable as NUL-terminated
	// UTF-16 strings. Use the image only for inspection, never as a launch path.
	inline LPCWSTR AliasImage(const BYTE* data, DWORD bytes)
	{
		if (bytes < 12) return NULL;
		DWORD tag, version;
		WORD length;
		memcpy(&tag, data, sizeof(tag));
		memcpy(&length, data + 4, sizeof(length));
		memcpy(&version, data + 8, sizeof(version));
		if (tag != AppPaths::AppExecLinkTag || version != 3 || length < 4 ||
			length > bytes - 8 || length % sizeof(WCHAR)) return NULL;
		LPCWSTR field = reinterpret_cast<LPCWSTR>(data + 12);
		const LPCWSTR end = field + (length - 4) / sizeof(WCHAR);
		for (int i = 0; i < 3; ++i)
		{
			const LPCWSTR next = wmemchr(field, L'\0', end - field);
			if (!next || next == field) return NULL;
			if (i == 2) break;
			field = next + 1;
		}
		if (PathGetDriveNumberW(field) < 0 || field[2] != L'\\' ||
			_wcsicmp(PathFindExtensionW(field), L".exe")) return NULL;
		const WCHAR drive[] = { field[0], L':', L'\\', 0 };
		return GetDriveTypeW(drive) == DRIVE_FIXED ? field : NULL;
	}

	inline bool Requested(LPCWSTR path)
	{
		if (!path || !*path) return false;
		std::vector<BYTE> link;
		if (AppPaths::IsAppExecutionAlias(path, GetFileAttributesW(path)))
		{
			link.resize(MAXIMUM_REPARSE_DATA_BUFFER_SIZE);
			HANDLE file = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
				NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
			if (file == INVALID_HANDLE_VALUE) return false;
			DWORD bytes = 0;
			const BOOL ok = DeviceIoControl(file, FSCTL_GET_REPARSE_POINT, NULL, 0,
				link.data(), static_cast<DWORD>(link.size()), &bytes, NULL);
			CloseHandle(file);
			if (!ok || bytes > link.size()) return false;
			path = AliasImage(link.data(), bytes);
			if (!path) return false;
		}

		// Ask Windows to interpret the EXE manifest without running the image
		// or activating its context. An unknown run level keeps normal PL policy.
		ACTCTXW source = {};
		source.cbSize = sizeof(source);
		source.dwFlags = ACTCTX_FLAG_RESOURCE_NAME_VALID;
		source.lpSource = path;
		source.lpResourceName = MAKEINTRESOURCEW(1);
		const HANDLE context = CreateActCtxW(&source);
		if (context == INVALID_HANDLE_VALUE) return false;
		ACTIVATION_CONTEXT_RUN_LEVEL_INFORMATION level = {};
		const BOOL read = QueryActCtxW(0, context, NULL, RunlevelInformationInActivationContext,
			&level, sizeof(level), NULL);
		ReleaseActCtx(context);
		return read && level.UiAccess != 0;
	}
}
