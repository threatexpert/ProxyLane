#pragma once
#include "NpcapControl.h"
#include "structinfo.h"
#include <vector>

// Owned by the host's CGlobalProxy. Injected processes never load Npcap.
class CNpcapUdpReplies
{
public:
    CNpcapUdpReplies();
    ~CNpcapUdpReplies();
    void SetRelay(INpcapUdpRelay* relay);
    BOOL IsUsingRelay() const { return m_usingRelay != 0; }
    NpcapStatus Configure(NpcapAction action, char* detail, size_t capacity);
    NpcapDelivery Deliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length);
    bool DeliverWithStatus(const _SockAddr& source, const _SockAddr& application, const char* data, int length,
        NpcapStatus* outStatus, char* detail, size_t capacity);
private:
    void Close();
    NpcapStatus Open(bool interactive, CStringA& error);
    CRITICAL_SECTION m_lock;
    volatile LONG m_enabled = 0;
    volatile LONG m_usingRelay = 0;
    INpcapUdpRelay* m_relay = nullptr;
    HMODULE m_library = nullptr;
    void* m_adapter = nullptr;
    int (__cdecl *m_inject)(void*, const void*, size_t) = nullptr;
    void (__cdecl *m_close)(void*) = nullptr;
    char* (__cdecl *m_geterr)(void*) = nullptr;
    std::vector<BYTE> m_frame;
    CStringA m_error;
    NpcapStatus m_status = NpcapStatus::Installed;
};
