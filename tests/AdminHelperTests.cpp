#include <winsock2.h>
#include <windows.h>
#include "../src/ProxyLane/AdminHelperProtocol.h"
#include <iostream>

namespace
{
	int Fail(const char* message)
	{
		std::cerr << "AdminHelperTests failed: " << message << std::endl;
		return 1;
	}
}

int AdminHelperTestsMain()
{
	using namespace AdminHelperProtocol;

	// 1. UIAccess eligibility security boundary (hardest mode: signed non-elevated UIAccess only)
	const DWORD kUiAccessRid = SECURITY_MANDATORY_MEDIUM_RID + 0x10;
	if (!IsEligibleUiAccessTarget(true, true, true, true, false, false, kUiAccessRid))
		return Fail("same-session same-user classic signed asInvoker+UIAccess target must be allowed");
	if (!IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_HIGH_RID))
		return Fail("Windows 11 MSIX non-elevated UIAccess target (elev=0, rid=0x3000) must be allowed");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, SECURITY_MANDATORY_HIGH_RID))
		return Fail("elevated UIAccess admin target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, SECURITY_MANDATORY_HIGH_RID + 0x10))
		return Fail("elevated High+0x10 UIAccess admin target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, true, false, kUiAccessRid))
		return Fail("elevated target must always be rejected even with medium+0x10 RID");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_HIGH_RID + 0x10))
		return Fail("integrity above High (0x3010) must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, false, SECURITY_MANDATORY_SYSTEM_RID))
		return Fail("SYSTEM integrity target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, false, false, false, SECURITY_MANDATORY_MEDIUM_RID))
		return Fail("non-UIAccess medium target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, true, true, false, true, kUiAccessRid))
		return Fail("AppContainer target must be rejected");
	if (IsEligibleUiAccessTarget(false, true, true, true, false, false, kUiAccessRid))
		return Fail("cross-session target must be rejected");
	if (IsEligibleUiAccessTarget(true, false, true, true, false, false, kUiAccessRid))
		return Fail("different-user target must be rejected");
	if (IsEligibleUiAccessTarget(true, true, false, true, false, false, kUiAccessRid))
		return Fail("unopened token must fail closed");

	// 2. PRC pipe name allowlist validation
	if (!IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName{12345678-1234-1234-1234-1234567890AB}"))
		return Fail("valid PRC pipe name rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName"))
		return Fail("bare prefix without instance suffix must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\OtherPipe123"))
		return Fail("non-PRC pipe prefix must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName bad space"))
		return Fail("pipe name with whitespace must be rejected");
	if (IsValidPrcPipeName("\\\\.\\pipe\\PRCPipeName\nnewline"))
		return Fail("pipe name with control char must be rejected");
	{
		char unterminated[32];
		std::memset(unterminated, 'A', sizeof(unterminated));
		std::memcpy(unterminated, "\\\\.\\pipe\\PRCPipeName", 20);
		if (IsValidPrcPipeName(unterminated, sizeof(unterminated)))
			return Fail("unterminated pipe buffer must be rejected");
	}

	// 3. Auto-start linkage with DirectGuard & already-elevated host
	if (!ShouldAutoStartHelper(true, false, false))
		return Fail("user-enabled helper should auto-start when non-elevated");
	if (!ShouldAutoStartHelper(false, true, false))
		return Fail("DirectGuard-enabled should auto-start helper when non-elevated");
	if (ShouldAutoStartHelper(false, false, false))
		return Fail("helper must not auto-start when both preferences are off");
	if (ShouldAutoStartHelper(true, true, true))
		return Fail("already-elevated host must not spawn separate helper");

	// 4. Npcap relay action allowlist (never trigger interactive UAC inside elevated helper)
	if (!IsAllowedNpcapRelayAction(NpcapAction::Check) ||
		!IsAllowedNpcapRelayAction(NpcapAction::EnableIfAuthorized) ||
		!IsAllowedNpcapRelayAction(NpcapAction::Disable))
		return Fail("non-interactive Npcap relay actions should be allowed");
	if (IsAllowedNpcapRelayAction(NpcapAction::AuthorizeAndEnable) ||
		IsAllowedNpcapRelayAction(NpcapAction::AuthorizeAndCheck) ||
		IsAllowedNpcapRelayAction(NpcapAction::Inspect))
		return Fail("interactive/inspect Npcap actions should not be relayed");

	// 5. Group-scoped pipe name derivation
	if (PipeNameFromGroupName(L"Global\\ABC123.AdminHelper") != L"\\\\.\\pipe\\ProxyLane.AdminHelper.ABC123.AdminHelper")
		return Fail("Global\\ prefix was not stripped cleanly");
	if (PipeNameFromGroupName(L"LOCAL_ID.AdminHelper") != L"\\\\.\\pipe\\ProxyLane.AdminHelper.LOCAL_ID.AdminHelper")
		return Fail("unprefixed group name mismatch");

	std::cout << "Admin helper tests passed" << std::endl;
	return 0;
}
