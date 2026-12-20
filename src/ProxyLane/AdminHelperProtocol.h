#pragma once

#include <windows.h>
#include <string>
#include <cstring>
#include "../ProxyLaneHook/NpcapControl.h"
#include "../ProxyLaneHook/structinfo.h"

namespace AdminHelperProtocol
{
	const DWORD Magic = 0x504C4148U; // "PLAH"
	const DWORD Version = 1;
	const DWORD MaxUdpPayloadBytes = 65527;
	const size_t MaxPipeNameBytes = 128;
	const size_t MaxDetailBytes = 256;

	enum OpCode : DWORD
	{
		OpAttachUiAccess = 1,
		OpNpcapConfigure = 2,
		OpNpcapDeliver = 3,
		OpPing = 4
	};

#pragma pack(push, 1)
	struct RequestHeader
	{
		DWORD magic;
		DWORD version;
		DWORD op;
		DWORD payloadBytes;
	};

	struct AttachUiAccessRequest
	{
		DWORD targetPid;
		ULONGLONG targetCreationTime;
		char pipeName[MaxPipeNameBytes];
	};

	struct AttachUiAccessReply
	{
		DWORD win32Error;
		char detail[128];
	};

	struct NpcapConfigureRequest
	{
		DWORD action;
	};

	struct NpcapConfigureReply
	{
		DWORD status;
		char detail[MaxDetailBytes];
	};

	struct NpcapDeliverHeader
	{
		_SockAddr source;
		_SockAddr application;
		DWORD dataBytes;
	};

	struct NpcapDeliverReply
	{
		DWORD delivered;
		DWORD status;
		char detail[MaxDetailBytes];

		NpcapDelivery Result() const
		{
			if (!delivered) return NpcapDelivery::Fallback;
			// A short adapter write consumes the packet but reports a failed
			// adapter. It must neither count as success nor use the fallback.
			return status == static_cast<DWORD>(NpcapStatus::Ready)
				? NpcapDelivery::Delivered : NpcapDelivery::Unconfirmed;
		}
	};
#pragma pack(pop)

	// Hardest security boundary for silent (no-UAC) child attach:
	// Only accept processes whose kernel token has TokenUIAccess == 1 (which
	// Windows guarantees requires a valid Authenticode signature + protected
	// install directory + manifest uiAccess="true"), AND are strictly non-admin
	// (TokenElevation == 0, not AppContainer, integrity <= High: classic Win32
	// UIAccess uses Medium+0x10 (0x2010), while Windows 11 MSIX rescap:uiAccess
	// uses High (0x3000) with TokenElevation == 0 / TokenElevationTypeLimited;
	// elevated UIAccess uses TokenElevation == 1 and 0x3010, SYSTEM uses 0x4000),
	// in the same logon session and owned by the same user SID.
	inline bool IsEligibleUiAccessTarget(
		bool sameSession,
		bool sameUserSid,
		bool tokenOpened,
		bool uiAccess,
		bool elevated,
		bool isAppContainer,
		DWORD integrityRid)
	{
		if (!sameSession || !sameUserSid || !tokenOpened)
			return false;
		if (!uiAccess)
			return false;
		if (elevated || isAppContainer)
			return false;
		return integrityRid <= SECURITY_MANDATORY_HIGH_RID;
	}

	inline bool IsValidPrcPipeName(const char* pipeName, size_t maxBytes = MaxPipeNameBytes)
	{
		if (!pipeName || !maxBytes)
			return false;
		size_t len = 0;
		while (len < maxBytes && pipeName[len] != '\0')
			++len;
		if (len == maxBytes)
			return false; // not NUL-terminated within buffer
		static const char kPrefix[] = "\\\\.\\pipe\\PRCPipeName";
		const size_t prefixLen = sizeof(kPrefix) - 1;
		if (len <= prefixLen || std::memcmp(pipeName, kPrefix, prefixLen) != 0)
			return false;
		for (size_t i = prefixLen; i < len; ++i)
		{
			const unsigned char ch = static_cast<unsigned char>(pipeName[i]);
			if (ch <= 0x20 || ch >= 0x7F)
				return false;
		}
		return true;
	}

	inline bool IsAllowedNpcapRelayAction(NpcapAction action)
	{
		return action == NpcapAction::Check ||
			action == NpcapAction::EnableIfAuthorized ||
			action == NpcapAction::Disable;
	}

	inline bool ShouldAutoStartHelper(
		bool userEnabled,
		bool directGuardEnabled,
		bool currentProcessElevated)
	{
		return !currentProcessElevated && (userEnabled || directGuardEnabled);
	}

	// The directory monitor is hosted out of process even when the GUI
	// already has administrator rights. Only explicit actions retry a decline.
	inline bool ShouldStartBackend(bool helperRequested, bool guardEnabled,
		bool running, bool declined, bool explicitRetry)
	{
		return !running && (helperRequested || guardEnabled) && (!declined || explicitRetry);
	}

	inline std::wstring PipeNameFromGroupName(const std::wstring& groupEventName)
	{
		static const wchar_t kGlobalPrefix[] = L"Global\\";
		const size_t prefixLen = (sizeof(kGlobalPrefix) / sizeof(kGlobalPrefix[0])) - 1;
		std::wstring suffix = groupEventName;
		if (suffix.size() > prefixLen && suffix.compare(0, prefixLen, kGlobalPrefix) == 0)
			suffix.erase(0, prefixLen);
		return L"\\\\.\\pipe\\ProxyLane.AdminHelper." + suffix;
	}
}
