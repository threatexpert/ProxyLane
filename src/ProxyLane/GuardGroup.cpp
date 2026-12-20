#include "stdafx.h"
#include "GuardGroup.h"
#include <sddl.h>

namespace Guard
{
namespace
{
class Access
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
public:
    SECURITY_ATTRIBUTES attributes = {sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    Access(const Text &sid, bool backendOnly)
    {
        Text acl = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;";
        acl += backendOnly ? L"0x00100000" : L"GA";
        acl += L";;;" + sid + L")";
        if (!backendOnly) acl += L"S:(ML;;NW;;;ME)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
            Win(GetLastError());
        attributes.lpSecurityDescriptor = descriptor;
    }
    ~Access() { LocalFree(descriptor); }
};

Text DirectoryIdentity(const Text &root)
{
    HANDLE h = CreateFileW(root.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) Win(GetLastError());
    CHandle directory(h);
    BY_HANDLE_FILE_INFORMATION info = {};
    if (!GetFileInformationByHandle(directory, &info)) Win(GetLastError());
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) Win(ERROR_DIRECTORY);
    if (!info.nFileIndexHigh && !info.nFileIndexLow) return root;
    return std::to_wstring(info.dwVolumeSerialNumber) + L"." + std::to_wstring(info.nFileIndexHigh) +
           L"." + std::to_wstring(info.nFileIndexLow);
}

bool Probe(const Text &name, bool requireSignal)
{
    CHandle h(OpenEventW(SYNCHRONIZE, FALSE, name.c_str()));
    if (!h)
    {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND) return false;
        Win(e);
    }
    return !requireSignal || WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
}
}

Group::Group(HANDLE owner, const Text &root)
{
    HANDLE raw = nullptr;
    if (!OpenProcessToken(owner, TOKEN_QUERY | TOKEN_DUPLICATE, &raw)) Win(GetLastError());
    CHandle token(raw);
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (!size) Win(GetLastError());
    std::vector<BYTE> data(size);
    if (!GetTokenInformation(token, TokenUser, data.data(), size, &size)) Win(GetLastError());
    LPWSTR name = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(data.data())->User.Sid, &name)) Win(GetLastError());
    struct FreeName { LPWSTR p; ~FreeName() { LocalFree(p); } } freeName{name};
    sid = name;
    if (!ImpersonateLoggedOnUser(token)) Win(GetLastError());
    struct Revert { ~Revert() { if (!RevertToSelf()) TerminateProcess(GetCurrentProcess(), ERROR_ACCESS_DENIED); } } revert;
    prefix = L"Global\\" + IdentityName(sid + L"\n" + DirectoryIdentity(root)) + L".";
}

HANDLE Group::Event(LPCWSTR kind, bool manual, bool backendOnly, bool *created) const
{
    Access access(sid, backendOnly);
    HANDLE event = CreateEventW(&access.attributes, manual, FALSE, Name(kind).c_str());
    DWORD e = GetLastError();
    if (!event) Win(e);
    if (created) *created = e != ERROR_ALREADY_EXISTS;
    return event;
}
HANDLE Group::Mutex(LPCWSTR kind, bool backendOnly) const
{
    Access access(sid, backendOnly);
    HANDLE mutex = CreateMutexW(&access.attributes, FALSE, Name(kind).c_str());
    if (!mutex) Win(GetLastError());
    return mutex;
}
bool Group::Present(LPCWSTR kind) const { return Probe(Name(kind), false); }
bool Group::Signaled(LPCWSTR kind) const { return Probe(Name(kind), true); }

GroupLock::GroupLock(HANDLE h) : mutex(h)
{
    DWORD r = WaitForSingleObject(mutex, INFINITE);
    if (r != WAIT_ABANDONED && r != WAIT_OBJECT_0) Win(GetLastError());
}
GroupLock::~GroupLock() { ReleaseMutex(mutex); }

GroupClient::GroupClient(const Text &root)
    : group(GetCurrentProcess(), root), gate(group.Mutex(L"Membership")), changed(group.Event(L"Changed", false)),
      show(group.Event(L"Show", false)), declined(group.Event(L"Declined", true))
{
    GroupLock lock(gate);
    member.Attach(group.Event(L"Clients", true));
    SetEvent(changed);
}
GroupClient::~GroupClient()
{
    // The last handle disappearing is the membership signal, including on a crash.
    profile.Close();
    member.Close();
    SetEvent(changed);
}
void GroupClient::SetRunning(bool running)
{
    if (running == (profile.m_h != nullptr)) return;
    if (running) profile.Attach(group.Event(L"Profiles", true));
    else profile.Close();
    SetEvent(changed);
}

void GroupClient::RequestManager(HANDLE launched)
{
    // Grant foreground rights from the PL that received the user's click.
    // The backend can belong to another PL and need not have an open dialog yet.
    DWORD pid = 0;
    HWND marker = FindWindowExW(HWND_MESSAGE, nullptr, group.Name(L"Foreground").c_str(), nullptr);
    if (marker) GetWindowThreadProcessId(marker, &pid);
    if (!pid && launched) pid = GetProcessId(launched);
    if (pid) AllowSetForegroundWindow(pid);
    SetEvent(show);
}

void GroupClient::Request(bool edit, const std::function<HANDLE()> &launch, bool explicitRetry)
{
    if (Ready())
    {
        if (edit) RequestManager();
        return;
    }
    if (ticket && child && WaitForSingleObject(child, 0) == WAIT_OBJECT_0) { child.Close(); ticket.Close(); }
    if (ticket)
    {
        if (edit) RequestManager(child);
        return;
    }
    // Elect before runas, so racing non-elevated windows do not each ask for UAC.
    bool first = false;
    CHandle claim(group.Event(L"Starting", true, false, &first));
    if (!first)
    {
        waiting = true;
        waitingEdit |= edit;
        return;
    }
    if (Ready())
    {
        if (edit) RequestManager();
        return;
    }
    waiting = waitingEdit = false;
    // Another window can cancel after the caller reads status but before
    // this window acquires the startup ticket.
    if (!edit && !explicitRetry && Declined()) return;
    ResetEvent(declined);
    ticket.Attach(claim.Detach());
    try
    {
        child.Attach(launch());
        if (child)
        {
            if (edit) RequestManager(child);
            return;
        }
    }
    catch (...)
    {
        SetEvent(declined);
        ResetEvent(show);
        ticket.Close();
        throw;
    }
    SetEvent(declined);
    ResetEvent(show);
    ticket.Close();
}

bool GroupClient::Retry(bool &edit)
{
    const bool ready = Ready();
    if (child && (ready || WaitForSingleObject(child, 0) == WAIT_OBJECT_0))
    {
        child.Close();
        ticket.Close();
    }
    if (ready && waitingEdit) RequestManager();
    if (ready || WaitForSingleObject(declined, 0) == WAIT_OBJECT_0) waiting = waitingEdit = false;
    if (!waiting || group.Present(L"Starting")) return false;
    edit = waitingEdit;
    waiting = waitingEdit = false;
    return true;
}
}
