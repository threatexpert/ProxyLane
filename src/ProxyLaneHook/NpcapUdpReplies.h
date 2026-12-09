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
    NpcapStatus Configure(NpcapAction action, char* detail, size_t capacity);
    bool Deliver(const _SockAddr& source, const _SockAddr& application, const char* data, int length);
private:
    void Close();
    NpcapStatus Open(bool interactive, CStringA& error);
    CRITICAL_SECTION m_lock;
    volatile LONG m_enabled = 0;
    HMODULE m_library = nullptr;
    void* m_adapter = nullptr;
    int (__cdecl *m_inject)(void*, const void*, size_t) = nullptr;
    void (__cdecl *m_close)(void*) = nullptr;
    char* (__cdecl *m_geterr)(void*) = nullptr;
    std::vector<BYTE> m_frame;
    CStringA m_error;
    NpcapStatus m_status = NpcapStatus::Installed;
};
