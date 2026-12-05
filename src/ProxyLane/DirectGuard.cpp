#include "stdafx.h"
#include "DirectGuard.h"
#include "ConfigStorage.h"
#include "GuardPolicy.h"
#include "GuardGroup.h"
#include "LaunchShortcut.h"
#include "Localization.h"
#include "LogonStartup.h"
#include <atlbase.h>
#include <sddl.h>
#include <shellapi.h>

namespace
{
std::unique_ptr<Guard::GroupClient> client;
bool proxyRunning = false;
void EnsureClient()
{
    if (!client) client.reset(new Guard::GroupClient(Guard::Parent(ConfigStorage::Path().GetString())));
    client->SetRunning(proxyRunning);
}
CString OtherConfigPath()
{
    const CString portable = ConfigStorage::PortablePath();
    return portable.CompareNoCase(ConfigStorage::Path()) == 0 ? ConfigStorage::UserPath() : portable;
}
void Error(HWND owner, const CString &reason)
{
    ::MessageBox(owner, reason, Localization::Get(L"guard.title"), MB_ICONWARNING);
}
} // namespace

bool DirectGuard::Supported()
{
    static const bool supported = [] {
        typedef LONG(WINAPI * GetVersionFn)(OSVERSIONINFOEXW *);
        GetVersionFn version =
            reinterpret_cast<GetVersionFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion"));
        OSVERSIONINFOEXW os = {};
        os.dwOSVersionInfoSize = sizeof(os);
        return version && version(&os) == 0 && os.dwMajorVersion >= 10 &&
               (os.wProductType == VER_NT_WORKSTATION || os.dwBuildNumber >= 14393);
    }();
    return supported;
}
bool DirectGuard::Dispatch(LPCWSTR commandLine, int &exitCode)
{
    int count = 0;
    LPWSTR *args = CommandLineToArgvW(commandLine, &count);
    if (!args)
        return false;
    if (count < 2 || _wcsicmp(args[1], L"--direct-guard"))
    {
        LocalFree(args);
        return false;
    }
    bool valid = count == 7 && args[5][0] && !Guard::Parent(args[5]).empty() && (!wcscmp(args[2], L"edit") || !wcscmp(args[2], L"watch")) && args[3][0] &&
                 wcsspn(args[3], L"0123456789") == wcslen(args[3]) &&
                 (!wcscmp(args[4], L"zh-CN") || !wcscmp(args[4], L"en-US"));
    exitCode = !Supported() ? ERROR_NOT_SUPPORTED : ERROR_INVALID_PARAMETER;
    if (valid && Supported())
        exitCode = Guard::Session(args[2], wcstoul(args[3], nullptr, 10), !wcscmp(args[4], L"zh-CN"), Guard::Parent(args[5]), Guard::Parent(args[6]));
    LocalFree(args);
    return true;
}

bool DirectGuard::Join()
{
    if (!Supported()) return false;
    try
    {
        EnsureClient();
        return true;
    }
    catch (const Guard::Error &) { return false; }
}
void DirectGuard::Leave() { client.reset(); }
void DirectGuard::SetRunning(bool running)
{
    proxyRunning = running;
    try { EnsureClient(); }
    catch (const Guard::Error &) { /* Open reports setup errors through the UI. */ }
}
bool DirectGuard::RetryPending(bool &edit)
{
    try { return client && client->Retry(edit); }
    catch (const Guard::Error &) { return false; }
}
DirectGuard::Status DirectGuard::Read()
{
    Status status;
    if (!Supported())
        return status;
    try
    {
        status.running = client && client->Ready();
        status.monitoring = status.running && client->Monitoring();
        const Guard::Text root = Guard::Parent(ConfigStorage::Path().GetString());
        if (root.empty()) return status;
        const auto stamp = Guard::FileStamp(Guard::Join(root, Guard::configFilename));
        if (!stamp)
        {
            // Read old settings only until the first elevated session imports them.
            const auto other = Guard::Parent(OtherConfigPath().GetString());
            if (!other.empty() && Guard::FileStamp(Guard::Join(other, Guard::configFilename))) return status;
            auto legacy = Guard::LegacyStore();
            if (!legacy) return status;
            const auto config = Guard::LegacyConfig(legacy);
            status.configured = !config.rules.empty();
            status.enabled = config.watch;
            legacy.QueryDWORDValue(L"Active", status.active);
            legacy.QueryDWORDValue(L"Failed", status.failed);
            return status;
        }
        static Guard::Text lastRoot;
        static ULONGLONG lastStamp = 0;
        static bool watching = false, configured = false;
        if (root != lastRoot || stamp != lastStamp)
        {
            const auto config = Guard::Load(root, true);
            watching = config.watch;
            configured = !config.rules.empty();
            lastRoot = root;
            lastStamp = stamp;
        }
        status.configured = configured;
        status.enabled = watching;
        const auto summary = Guard::ReadSummary(root);
        status.active = summary.active;
        status.failed = summary.failed;
        status.checking = summary.checking;
        status.problem = !summary.problem.empty();
    }
    catch (const Guard::Error &) { status.problem = true; }
    return status;
}

void DirectGuard::Open(HWND owner, bool startup)
{
    if (!Supported())
    {
        if (!startup)
            Error(owner, Localization::Get(L"guard.unsupported"));
        return;
    }
    const Status status = Read();
    if (startup && !status.enabled)
        return;
    try
    {
        EnsureClient();
        client->Request(!startup, [&]() -> HANDLE {
            const CString program = LaunchShortcut::ExecutablePath();
            const CString folder = ConfigStorage::Directory(program);
            CString args;
            args.Format(L"--direct-guard watch %lu %s \"%s\" \"%s\"", GetCurrentProcessId(),
                        (LPCTSTR)Localization::CurrentLanguage(), (LPCTSTR)ConfigStorage::Path(), (LPCTSTR)OtherConfigPath());
            SHELLEXECUTEINFO shell = {sizeof(shell)};
            shell.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOCLOSEPROCESS;
            shell.hwnd = owner;
            shell.lpVerb = L"runas";
            shell.lpFile = program;
            shell.lpParameters = args;
            shell.lpDirectory = folder;
            shell.nShow = SW_SHOWNORMAL;
            if (ShellExecuteEx(&shell)) return shell.hProcess;
            const DWORD e = GetLastError();
            if (e != ERROR_CANCELLED) Guard::Win(e);
            return nullptr;
        });
    }
    catch (const Guard::Error &e) { Error(owner, e.message.c_str()); }
}

void DirectGuard::SuggestLogon(HWND owner, const CString &runningProfile)
{
    LogonStartup::Entry existing;
    if (LogonStartup::Read(existing) != ERROR_SUCCESS || existing.present)
        return;
    if (runningProfile.IsEmpty())
    {
        ::MessageBox(owner, Localization::Get(L"guard.logon_hint"), Localization::Get(L"guard.title"),
                     MB_ICONINFORMATION);
    }
    else if (::MessageBox(owner, Localization::Format(L"guard.logon_prompt", (LPCTSTR)runningProfile),
                          Localization::Get(L"guard.title"), MB_YESNO | MB_ICONQUESTION) == IDYES)
    {
        LONG err = LogonStartup::Enable(LaunchShortcut::ExecutablePath(), runningProfile);
        if (err != ERROR_SUCCESS)
            Error(owner, ConfigStorage::ErrorText(err));
    }
}
