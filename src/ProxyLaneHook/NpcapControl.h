#pragma once
#include <stddef.h>

class _SockAddr;

enum class NpcapAction { Inspect, Check, EnableIfAuthorized, AuthorizeAndEnable, Disable, AuthorizeAndCheck };
enum class NpcapStatus { Unsupported, Missing, Installed, Ready, NeedsAuthorization, Denied, Cancelled, Failed, RelayUnavailable };

// Only Fallback permits delivery through the ordinary UDP socket.
enum class NpcapDelivery { Fallback, Delivered, Unconfirmed };

class INpcapUdpRelay
{
public:
	virtual NpcapStatus Configure(NpcapAction action, char* detail, size_t capacity) = 0;
	virtual NpcapDelivery Deliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length,
		NpcapStatus* outStatus, char* detail, size_t capacity) = 0;
protected:
	virtual ~INpcapUdpRelay() {}
};
