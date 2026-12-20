#include "stdafx.h"
#include "GuardPolicy.h"
#include <userenv.h>
#pragma comment(lib, "userenv.lib")

#ifndef WC_ERR_INVALID_CHARS
#define WC_ERR_INVALID_CHARS 0x00000080
#endif

namespace Guard
{
Text StateFolder(const Text &root)
{
    return Join(root, L"ProxyLane.DirectGuard.state");
}
const wchar_t configFilename[] = L"ProxyLane.DirectGuard.xml";
namespace
{
CHandle fileToken;
class FileAccess
{
public:
    FileAccess()
    {
        if (fileToken && !ImpersonateLoggedOnUser(fileToken))
            Win(GetLastError());
    }
    ~FileAccess()
    {
        if (fileToken && !RevertToSelf())
            TerminateProcess(GetCurrentProcess(), ERROR_ACCESS_DENIED);
    }
};
bool Missing(DWORD e) { return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND; }

// Internal state filenames contain a full path digest and can exceed MAX_PATH.
Text FileName(const Text &path)
{
    if (path.compare(0, 4, L"\\\\?\\") == 0) return path;
    if (path.compare(0, 2, L"\\\\") == 0) return L"\\\\?\\UNC\\" + path.substr(2);
    return L"\\\\?\\" + path;
}
Text StateDir(const Text &root)
{
    wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = _countof(computer);
    if (!GetComputerNameW(computer, &size)) Win(GetLastError());
    return Join(StateFolder(root), computer);
}
void EnsureStateDir(const Text &root)
{
    FileAccess user;
    if (!CreateDirectoryW(FileName(StateFolder(root)).c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        Win(GetLastError());
    if (!CreateDirectoryW(FileName(StateDir(root)).c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        Win(GetLastError());
}
Text EntryFile(const Text &root, const Text &path)
{
    return Join(StateDir(root), IdentityName(path) + L".entry");
}
Text Field(const Text &s, size_t &start)
{
    size_t end = s.find(L'\n', start);
    if (end == Text::npos) Win(ERROR_INVALID_DATA);
    Text value = s.substr(start, end - start);
    start = end + 1;
    return value;
}
}
void UseOwnerToken(HANDLE process)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE, &token)) Win(GetLastError());
    fileToken.Attach(token);
}
Text ExpandPathVariables(const Text &pattern)
{
    // Expand once, using the PL user's profile even when UAC uses another account.
    if (pattern.find(L'%') == Text::npos) return pattern;
    Text result;
    for (size_t pos = 0; pos < pattern.size();)
    {
        size_t start = pattern.find(L'%', pos);
        result.append(pattern, pos, start == Text::npos ? Text::npos : start - pos);
        if (start == Text::npos) break;
        size_t end = pattern.find_first_of(L"%\\/", start + 1);
        if (end == Text::npos || pattern[end] != L'%' || end == start + 1)
        {
            result += L'%';
            pos = start + 1;
            continue;
        }
        const Text variable = pattern.substr(start, end - start + 1);
        // Program paths must fit MAX_PATH after expansion.
        wchar_t value[MAX_PATH];
        if (fileToken)
        {
            if (!ExpandEnvironmentStringsForUserW(fileToken, variable.c_str(), value, _countof(value)))
                Win(GetLastError());
        }
        else
        {
            DWORD length = ExpandEnvironmentStringsW(variable.c_str(), value, _countof(value));
            if (!length) Win(GetLastError());
            if (length > _countof(value)) Win(ERROR_FILENAME_EXCED_RANGE);
        }
        if (variable == value || !value[0])
            throw Error{Text(T(L"未定义环境变量 ", L"Undefined environment variable ")) + variable};
        result += value;
        pos = end + 1;
    }
    return result;
}
Text NewId()
{
    GUID id;
    Check(CoCreateGuid(&id));
    wchar_t buffer[40];
    StringFromGUID2(id, buffer, _countof(buffer));
    Text s;
    for (wchar_t c : Text(buffer)) if (iswxdigit(c)) s += c;
    return s;
}
ULONGLONG FileStamp(const Text &path)
{
    FileAccess user;
    WIN32_FILE_ATTRIBUTE_DATA data = {};
    if (!GetFileAttributesExW(FileName(path).c_str(), GetFileExInfoStandard, &data))
    {
        DWORD e = GetLastError();
        if (Missing(e)) return 0;
        Win(e);
    }
    ULARGE_INTEGER ft;
    ft.LowPart = data.ftLastWriteTime.dwLowDateTime;
    ft.HighPart = data.ftLastWriteTime.dwHighDateTime;
    return ft.QuadPart;
}
HANDLE WatchConfigFolder(const Text &root)
{
    FileAccess user;
    HANDLE h = FindFirstChangeNotificationW(FileName(root).c_str(), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE);
    if (h == INVALID_HANDLE_VALUE) Win(GetLastError());
    return h;
}
Text ReadTextFile(const Text &path)
{
    FileAccess user;
    HANDLE h = CreateFileW(FileName(path).c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        DWORD e = GetLastError();
        if (Missing(e)) return {};
        Win(e);
    }
    CHandle file(h);
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file, &size)) Win(GetLastError());
    if (size.QuadPart <= 0 || size.QuadPart > INT_MAX) Win(ERROR_INVALID_DATA);
    std::string bytes(static_cast<size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    if (!ReadFile(file, &bytes[0], (DWORD)bytes.size(), &read, nullptr)) Win(GetLastError());
    if (read != bytes.size()) Win(ERROR_HANDLE_EOF);
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), (int)read, nullptr, 0);
    if (!n) Win(GetLastError());
    Text text(n, L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), (int)read, &text[0], n)) Win(GetLastError());
    if (text.find(L'\0') != Text::npos) Win(ERROR_INVALID_DATA);
    if (text.front() == 0xfeff) text.erase(0, 1);
    if (text.empty()) Win(ERROR_INVALID_DATA);
    return text;
}
void WriteTextFile(const Text &path, const Text &value, bool durable)
{
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), (int)value.size(), nullptr, 0, nullptr, nullptr);
    if (!n) Win(GetLastError());
    std::string bytes(n, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), (int)value.size(), &bytes[0], n, nullptr, nullptr))
        Win(GetLastError());
    FileAccess user;
    Text staged = FileName(Join(Parent(path), NewId() + L".tmp"));
    HANDLE h = CreateFileW(staged.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) Win(GetLastError());
    CHandle file(h);
    DWORD written = 0;
    DWORD e = ERROR_SUCCESS;
    if (!WriteFile(file, bytes.data(), n, &written, nullptr) || (durable && !FlushFileBuffers(file))) e = GetLastError();
    else if (written != (DWORD)n) e = ERROR_WRITE_FAULT;
    file.Close();
    if (!e)
    {
        const Text destination = FileName(path);
        const DWORD moveFlags = MOVEFILE_REPLACE_EXISTING | (durable ? MOVEFILE_WRITE_THROUGH : 0);
        // A transient reader can keep Windows from replacing an existing state file.
        for (unsigned attempt = 0; ; ++attempt)
        {
            if (MoveFileExW(staged.c_str(), destination.c_str(), moveFlags))
            {
                e = ERROR_SUCCESS;
                break;
            }
            e = GetLastError();
            if ((e != ERROR_SHARING_VIOLATION && e != ERROR_ACCESS_DENIED) || attempt == 5) break;
            Sleep(10u << attempt);
        }
    }
    if (e) { DeleteFileW(staged.c_str()); Win(e); }
}
Summary ReadSummary(const Text &root)
{
    Summary s;
    Text raw = ReadTextFile(Join(StateDir(root), L"status"));
    if (raw.empty()) return s;
    size_t i = 0;
    s.revision = _wcstoui64(Field(raw,i).c_str(), nullptr, 10);
    s.active = wcstoul(Field(raw,i).c_str(), nullptr, 10);
    s.failed = wcstoul(Field(raw,i).c_str(), nullptr, 10);
    s.checked = wcstoul(Field(raw,i).c_str(), nullptr, 10);
    s.checking = Field(raw,i) == L"1";
    s.applied = Field(raw,i);
    s.problem = raw.substr(i);
    return s;
}
void WriteSummary(const Text &root, const Summary &s)
{
    EnsureStateDir(root);
    WriteTextFile(Join(StateDir(root), L"status"), std::to_wstring(s.revision) + L"\n" + std::to_wstring(s.active) +
        L"\n" + std::to_wstring(s.failed) + L"\n" + std::to_wstring(s.checked) + L"\n" +
        (s.checking ? L"1\n" : L"0\n") + s.applied + L"\n" + s.problem);
}
Ledger ReadLedger(const Text &root, const std::function<bool()> &cancel)
{
    std::vector<Text> files;
    {
        FileAccess user;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(FileName(Join(StateDir(root), L"*.entry")).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
        {
            DWORD e = GetLastError();
            if (Missing(e)) return {};
            Win(e);
        }
        struct Close { HANDLE h; ~Close() { FindClose(h); } } close{h};
        do { if (cancel && cancel()) return {}; files.push_back(fd.cFileName); } while (FindNextFileW(h, &fd));
        if (GetLastError() != ERROR_NO_MORE_FILES) Win(GetLastError());
    }
    Ledger rows;
    for (const auto &name : files)
    {
        if (cancel && cancel()) return {};
        Text value = ReadTextFile(Join(StateDir(root), name));
        if (value.empty()) continue;
        size_t i = 0;
        Entry e;
        e.path = Field(value,i);
        e.state = Field(value,i);
        e.missing = _wcstoui64(Field(value,i).c_str(), nullptr, 10);
        e.error = value.substr(i);
        if (e.path.empty() || !Equal(name, IdentityName(e.path) + L".entry")) Win(ERROR_INVALID_DATA);
        rows[e.path] = e;
    }
    return rows;
}
void Record(const Text &root, const Entry &e)
{
    EnsureStateDir(root);
    // Firewall rules are the authoritative store; .entry files only cache status
    // and missing grace timestamps, so atomic replace without per-file fsync suffices.
    WriteTextFile(EntryFile(root,e.path), e.path + L"\n" + e.state + L"\n" + std::to_wstring(e.missing) + L"\n" + e.error, false);
}
void Forget(const Text &root, const Text &path)
{
    FileAccess user;
    if (!DeleteFileW(FileName(EntryFile(root,path)).c_str()))
    {
        DWORD e = GetLastError();
        if (!Missing(e)) Win(e);
    }
}
} // namespace Guard
