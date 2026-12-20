#pragma once
#include "GuardPolicy.h"

namespace Guard
{
// Named kernel objects are scoped to the originating user's SID and config directory.
class Group
{
    Text sid, prefix;
public:
    Group(HANDLE owner, const Text &root);
    Text Name(LPCWSTR kind) const { return prefix + kind; }
    const Text &Sid() const { return sid; }
    HANDLE Event(LPCWSTR kind, bool manual, bool backendOnly = false, bool *created = nullptr) const;
    HANDLE Mutex(LPCWSTR kind, bool backendOnly = false) const;
    bool Present(LPCWSTR kind) const;
    bool Signaled(LPCWSTR kind) const;
};

class GroupLock
{
    HANDLE mutex;
public:
    explicit GroupLock(HANDLE mutex);
    ~GroupLock();
    GroupLock(const GroupLock &) = delete;
};

class GroupClient
{
    Group group;
    CHandle gate, changed, show, declined, member, profile, ticket, child;
    bool waiting = false, waitingEdit = false;
    void RequestManager(HANDLE launched = nullptr);
public:
    explicit GroupClient(const Text &root);
    ~GroupClient();
    void SetRunning(bool running);
    bool Ready() const { return group.Signaled(L"Ready"); }
    bool Monitoring() const { return group.Signaled(L"Monitoring"); }
    bool Declined() const { return declined && WaitForSingleObject(declined, 0) == WAIT_OBJECT_0; }
    Text GroupEventName(LPCWSTR kind) const { return group.Name(kind); }
    void Request(bool edit, const std::function<HANDLE()> &launch, bool explicitRetry = false);
    bool Retry(bool &edit);
};

void ServeGroup(const Group &group, const Text &root, OpenPolicy open,
    ExtraServiceFactory extraService = {}, HANDLE owner = nullptr, DWORD ownerPid = 0, ULONGLONG ownerCreationTime = 0);
}
