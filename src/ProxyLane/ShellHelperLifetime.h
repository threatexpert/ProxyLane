#pragma once
#include <windows.h>

// Internal Shell helpers follow their actual Windows parent, not the PRC host
// or the original Shell caller. Keep the handle so PID reuse cannot retarget it.
class ShellHelperLifetime
{
public:
    ShellHelperLifetime() : parent_(NULL), parentId_(0), error_(ERROR_SUCCESS) {}
    ~ShellHelperLifetime() { if (parent_) CloseHandle(parent_); }

    void CaptureParent()
    {
        struct BasicInfo {
            LONG exitStatus;
            PVOID peb;
            ULONG_PTR affinity;
            LONG basePriority;
            ULONG_PTR pid, parent;
        } info = {};
        typedef LONG (WINAPI *Query)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        Query query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
        if (!query || query(GetCurrentProcess(), 0, &info, sizeof(info), NULL) < 0 ||
            !info.parent || info.parent > MAXDWORD || info.parent == GetCurrentProcessId()) {
            error_ = ERROR_INVALID_DATA; return;
        }
        parentId_ = static_cast<DWORD>(info.parent);
        parent_ = OpenProcess(SYNCHRONIZE | 0x1000 /* QUERY_LIMITED_INFORMATION */, FALSE, parentId_);
        if (!parent_) parent_ = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, parentId_); // XP
        if (!parent_) { error_ = GetLastError(); return; }
        FILETIME parentCreated, selfCreated, exited, kernel, user;
        if (!GetProcessTimes(parent_, &parentCreated, &exited, &kernel, &user) ||
            !GetProcessTimes(GetCurrentProcess(), &selfCreated, &exited, &kernel, &user)) {
            error_ = GetLastError();
        } else if (CompareFileTime(&parentCreated, &selfCreated) > 0) {
            error_ = ERROR_INVALID_DATA; // The recorded parent's PID has been reused.
        }
        if (error_) { CloseHandle(parent_); parent_ = NULL; }
    }

    DWORD ParentId() const { return parentId_; }
    DWORD ParentError() const { return error_; }

    // Called only after creation/injection/resume succeeded. A missing parent
    // releases the helper instead of deadlocking a child that waits for us.
    bool Wait(HANDLE child, DWORD& code, bool& parentFirst) const
    {
        code = 0; parentFirst = false;
        HANDLE handles[] = { child, parent_ }; // Prefer the child if both exited.
        DWORD result = parent_ ? WaitForMultipleObjects(2, handles, FALSE, INFINITE) :
            WaitForSingleObject(child, 0);
        if (!parent_ && result == WAIT_TIMEOUT) { parentFirst = true; return true; }
        if (result == WAIT_OBJECT_0) return GetExitCodeProcess(child, &code) != FALSE;
        if (parent_ && result == WAIT_OBJECT_0 + 1) {
            parentFirst = true;
            return GetExitCodeProcess(parent_, &code) != FALSE;
        }
        if (result != WAIT_FAILED) SetLastError(ERROR_INVALID_DATA);
        return false;
    }
private:
    ShellHelperLifetime(const ShellHelperLifetime&);
    ShellHelperLifetime& operator=(const ShellHelperLifetime&);
    HANDLE parent_;
    DWORD parentId_, error_;
};
