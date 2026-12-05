#include "stdafx.h"
#include "GuardPolicy.h"
#include "GuardGroup.h"
#include <cwctype>
#include <msxml2.h>
#include <wincrypt.h>

namespace Guard
{
bool chinese = false;
int Compare(const wchar_t *a, int na, const wchar_t *b, int nb)
{
    if (!na || !nb)
        return (na != 0) - (nb != 0);
    // The regular executable still loads on XP. Only guard sessions need this Vista+ API.
    using CompareFn = int(WINAPI *)(LPCWSTR, int, LPCWSTR, int, BOOL);
    static auto compare =
        reinterpret_cast<CompareFn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CompareStringOrdinal"));
    if (!compare)
        throw Error{L"CompareStringOrdinal unavailable"};
    return compare(a, na, b, nb, TRUE) - CSTR_EQUAL;
}
void Check(HRESULT hr)
{
    if (SUCCEEDED(hr))
        return;
    WCHAR msg[512] = {};
    if (!FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, hr, 0, msg, 512, nullptr))
        swprintf_s(msg, L"Windows error 0x%08X", static_cast<unsigned>(hr));
    CString reason(msg);
    reason.TrimRight();
    CString detail;
    detail.Format(L"%s (0x%08X)", reason.GetString(), static_cast<unsigned>(hr));
    throw Error{detail.GetString()};
}
void Win(LONG e)
{
    if (e != ERROR_SUCCESS)
        Check(HRESULT_FROM_WIN32(e));
}
Text OwnImage()
{
    WCHAR p[32768] = {};
    DWORD n = GetModuleFileNameW(nullptr, p, _countof(p));
    if (!n || n >= _countof(p))
        throw Error{L"GetModuleFileName"};
    return Text(p, n);
}
bool Within(const Text &p, const Text &base)
{
    return Equal(p, base) ||
           (p.size() > base.size() && Compare(p.data(), (int)base.size(), base.data(), (int)base.size()) == 0 &&
            (base.back() == L'\\' || p[base.size()] == L'\\'));
}
Text Parent(const Text &p)
{
    if (p.size() <= 3)
        return {};
    auto n = p.rfind(L'\\');
    return n == Text::npos ? Text() : p.substr(0, n == 2 ? 3 : n);
}
Text Join(const Text &p, const Text &n)
{
    return p + (p.back() == L'\\' ? L"" : L"\\") + n;
}
ULONGLONG Now()
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER t;
    t.LowPart = ft.dwLowDateTime;
    t.HighPart = ft.dwHighDateTime;
    return t.QuadPart + 504911232000000000ULL;
} // .NET ticks, also used by pre-release ownership records.
static Text Digest(const Text &value)
{
    int bytes = WideCharToMultiByte(CP_UTF8, 0, value.data(), (int)value.size(), nullptr, 0, nullptr, nullptr);
    std::string utf(bytes, ' ');
    if (!bytes || !WideCharToMultiByte(CP_UTF8, 0, value.data(), (int)value.size(), &utf[0], bytes, nullptr, nullptr))
        Win(GetLastError());
    BYTE hash[32];
    DWORD size = sizeof(hash);
    // CryptoAPI on XP-compatible host binaries, exercised only on supported systems.
    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        Win(GetLastError());
    HCRYPTHASH h = 0;
    BOOL ok = CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h) && CryptHashData(h, (const BYTE *)utf.data(), bytes, 0) &&
              CryptGetHashParam(h, HP_HASHVAL, hash, &size, 0);
    DWORD err = ok ? 0 : GetLastError();
    if (h)
        CryptDestroyHash(h);
    CryptReleaseContext(prov, 0);
    Win(err);
    Text id;
    LPCWSTR hex = L"0123456789ABCDEF";
    for (auto b : hash)
    {
        id += hex[b >> 4];
        id += hex[b & 15];
    }
    return id;
}
Text IdentityName(const Text &path)
{
    int n = LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, path.c_str(), int(path.size()), nullptr, 0);
    if (!n)
        Win(GetLastError());
    Text upper(n, L' ');
    if (!LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, path.c_str(), int(path.size()), &upper[0], n))
        Win(GetLastError());
    return L"ProxyLane.DirectGuard." + Digest(upper);
}

namespace
{
bool FileId(const Text &p, BY_HANDLE_FILE_INFORMATION &id)
{
    HANDLE f = CreateFileW(p.c_str(), 0, FILE_SHARE_DELETE | FILE_SHARE_WRITE | FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           0, nullptr);
    if (f == INVALID_HANDLE_VALUE)
        return false;
    CHandle h(f);
    return GetFileInformationByHandle(h, &id) && (id.nFileIndexLow || id.nFileIndexHigh);
}
std::vector<Text> Parts(const Text &p)
{
    std::vector<Text> parts;
    for (size_t i = 3; i < p.size();)
    {
        auto end = p.find(L'\\', i);
        parts.push_back(p.substr(i, end - i));
        if (end == Text::npos)
            break;
        i = end + 1;
    }
    return parts;
}
bool Match(const Text &p, const Text &t)
{
    size_t a = 0, b = 0, star = Text::npos, retry = 0;
    while (b < t.size())
    {
        if (a < p.size() && (p[a] == L'?' || (p[a] == t[b] || Compare(&p[a], 1, &t[b], 1) == 0)))
        {
            ++a;
            ++b;
        }
        else if (a < p.size() && p[a] == L'*')
        {
            star = a++;
            retry = b;
        }
        else if (star != Text::npos)
        {
            a = star + 1;
            b = ++retry;
        }
        else
            return false;
    }
    while (a < p.size() && p[a] == L'*')
        ++a;
    return a == p.size();
}
bool Wild(const Text &p)
{
    return p.find_first_of(L"*?") != Text::npos;
}
Text Attr(IXMLDOMNode *node, LPCWSTR name, bool optional = false)
{
    CComPtr<IXMLDOMNamedNodeMap> attrs;
    Check(node->get_attributes(&attrs));
    CComPtr<IXMLDOMNode> a;
    Check(attrs->getNamedItem(CComBSTR(name), &a));
    if (!a && optional) return {};
    if (!a)
        throw Error{L"Invalid protection configuration"};
    CComBSTR s;
    Check(a->get_text(&s));
    return s ? Text(s) : Text();
}
Text Escape(const Text &s)
{
    Text result;
    for (auto c : s)
    {
        switch (c)
        {
        case L'&':
            result += L"&amp;";
            break;
        case L'"':
            result += L"&quot;";
            break;
        case L'<':
            result += L"&lt;";
            break;
        case L'\r':
            result += L"&#13;";
            break;
        case L'\n':
            result += L"&#10;";
            break;
        case L'\t':
            result += L"&#9;";
            break;
        default:
            if (c < 32)
                throw Error{L"Invalid control character"};
            result += c;
        }
    }
    return result;
}
} // namespace
bool Self(const Text &p)
{
    static const auto names = []() {
        Text exe = OwnImage(), dir = Parent(exe);
        return Paths{exe, Join(dir, L"ProxyLane.exe"), Join(dir, L"ProxyLane64.exe"), Join(dir, L"ProxyLaneARM64.exe")};
    }();
    if (names.count(p))
        return true;
    static const auto ids = []() {
        std::vector<BY_HANDLE_FILE_INFORMATION> list;
        for (auto &name : names)
        {
            BY_HANDLE_FILE_INFORMATION id;
            if (FileId(name, id))
                list.push_back(id);
        }
        return list;
    }();
    BY_HANDLE_FILE_INFORMATION id;
    if (!FileId(p, id))
        return false;
    for (auto &s : ids)
        if (s.dwVolumeSerialNumber == id.dwVolumeSerialNumber && s.nFileIndexHigh == id.nFileIndexHigh &&
            s.nFileIndexLow == id.nFileIndexLow)
            return true;
    return false;
}
void Rule::Prepare()
{
    Text expanded = ExpandPathVariables(path);
    std::replace(expanded.begin(), expanded.end(), L'/', L'\\');
    // Normalize repeated separators after the drive prefix; UNC paths remain unsupported.
    if (expanded.size() >= 3 && expanded[1] == L':' && expanded[2] == L'\\')
        expanded.erase(std::unique(expanded.begin() + 2, expanded.end(),
            [](wchar_t a, wchar_t b) { return a == L'\\' && b == L'\\'; }), expanded.end());
    if (expanded.size() < 4 || expanded.size() >= MAX_PATH ||
        !((expanded[0] >= L'a' && expanded[0] <= L'z') || (expanded[0] >= L'A' && expanded[0] <= L'Z')) ||
        expanded.substr(1, 2) != L":\\" || expanded.back() == L'\\')
        throw Error{T(L"请输入本地文件的绝对路径或路径模式。", L"Enter an absolute local file path or pattern.")};
    parts = Parts(expanded);
    root = expanded.substr(0, 3);
    bool fixed = true;
    for (size_t i = 0; i < parts.size(); ++i)
    {
        auto &s = parts[i];
        if (s.empty() || s.back() == L'.' || s.back() == L' ' || s.find_first_of(L"<>:\"|") != Text::npos ||
            std::any_of(s.begin(), s.end(), [](wchar_t c) { return c < 32; }))
            throw Error{T(L"路径段无效", L"Invalid path component")};
        if (Wild(s))
            fixed = false;
        if (fixed && i + 1 < parts.size())
            root = Join(root, s);
    }
    expandedPath = std::move(expanded);
    pathError.clear();
}
bool Rule::Directory(const Text &p) const
{
    if (root.empty() || p.size() < 3 || !Equal(root.substr(0, 3), p.substr(0, 3)))
        return false;
    auto actual = Parts(p);
    if (!recursive && actual.size() >= parts.size())
        return false;
    for (size_t i = 0; i < actual.size() && i + 1 < parts.size(); ++i)
        if (!Match(parts[i], actual[i]))
            return false;
    return true;
}
bool Rule::Files(const Text &p) const
{
    return Parts(p).size() + 1 >= parts.size();
}
bool Rule::Matches(const Text &p) const
{
    auto parent = Parent(p);
    return !parent.empty() && Directory(parent) && Files(parent) && Match(parts.back(), p.substr(p.rfind(L'\\') + 1));
}
Text Config::GroupsFor(const Text &path) const
{
    Paths groups;
    for (const auto &rule : rules)
        if (!rule.group.empty() && rule.Matches(path))
            groups.insert(rule.group);
    Text label;
    for (const auto &group : groups)
    {
        if (!label.empty())
            label += L" / ";
        label += group;
    }
    return label;
}
Lock::Lock(const Text &root)
    : mutex(root.empty() ? CreateMutexW(nullptr, FALSE, L"Global\\ProxyLane.DirectGuard.Policy")
                         : Group(GetCurrentProcess(), root).Mutex(L"Policy"))
{
    if (!mutex)
        Win(GetLastError());
    DWORD r = WaitForSingleObject(mutex, INFINITE);
    if (r != WAIT_OBJECT_0 && r != WAIT_ABANDONED)
        Win(r == WAIT_TIMEOUT ? ERROR_BUSY : GetLastError());
}
Lock::~Lock()
{
    ReleaseMutex(mutex);
}
CRegKey LegacyStore()
{
    CRegKey key;
    LONG e = key.Open(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ProxyLane\\DirectGuard", KEY_READ | KEY_WOW64_64KEY);
    if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) Win(e);
    return key;
}
static Text StringValue(HKEY key, LPCWSTR name)
{
    if (!key)
        return {};
    for (;;)
    {
        DWORD size = 0, type = 0;
        LONG e = RegQueryValueExW(key, name, nullptr, &type, nullptr, &size);
        if (e == ERROR_FILE_NOT_FOUND)
            return {};
        Win(e);
        std::vector<WCHAR> v(size / 2 + 1);
        e = RegQueryValueExW(key, name, nullptr, &type, (BYTE *)v.data(), &size);
        if (e == ERROR_MORE_DATA)
            continue;
        Win(e);
        if (type != REG_SZ)
            Win(ERROR_INVALID_DATA);
        return v.data();
    }
}
static Text ConfigVersion(const Text &xml, const std::vector<Rule> &rules)
{
    Text input = xml;
    for (const auto &rule : rules)
        if (rule.path.find(L'%') != Text::npos)
        {
            input += L'\0';
            input += rule.expandedPath;
        }
    return Digest(input);
}
static Config ParseRules(const Text &xml, bool legacy, bool allowUnresolved = false)
{
    Config c;
    CComPtr<IXMLDOMDocument> doc;
    Check(doc.CoCreateInstance(L"Msxml2.DOMDocument.6.0"));
    Check(doc->put_async(VARIANT_FALSE));
    Check(doc->put_resolveExternals(VARIANT_FALSE));
    VARIANT_BOOL ok;
    Check(doc->loadXML(CComBSTR(xml.c_str()), &ok));
    if (!ok)
        Win(ERROR_INVALID_DATA);
    CComPtr<IXMLDOMElement> top;
    Check(doc->get_documentElement(&top));
    CComBSTR name;
    if (!top)
        Win(ERROR_INVALID_DATA);
    Check(top->get_tagName(&name));
    if (name != L"rules")
        Win(ERROR_INVALID_DATA);
    if (!legacy)
    {
        Text watch = Attr(top, L"watch");
        if (watch != L"true" && watch != L"false") Win(ERROR_INVALID_DATA);
        c.watch = watch == L"true";
        c.owner = Attr(top, L"id");
        if (c.owner.size() != 32 || c.owner.find_first_not_of(L"0123456789abcdefABCDEF") != Text::npos)
            Win(ERROR_INVALID_DATA);
        c.migrated = Attr(top, L"legacy") == L"true";
    }
    CComPtr<IXMLDOMNodeList> nodes;
    Check(top->selectNodes(CComBSTR(L"rule"), &nodes));
    for (;;)
    {
        CComPtr<IXMLDOMNode> n;
        Check(nodes->nextNode(&n));
        if (!n)
            break;
        Rule r;
        r.group = Attr(n, L"group");
        r.path = Attr(n, L"path");
        auto b = Attr(n, L"recursive");
        if (b != L"true" && b != L"false")
            Win(ERROR_INVALID_DATA);
        r.recursive = b == L"true";
        try { r.Prepare(); }
        catch (const Error &e)
        {
            if (!allowUnresolved || r.path.find(L'%') == Text::npos) throw;
            r.root.clear();
            r.pathError = e.message;
        }
        c.rules.push_back(r);
    }
    if (!legacy) c.version = ConfigVersion(xml, c.rules);
    return c;
}
Config LegacyConfig(HKEY root)
{
    Config c;
    CRegKey settings;
    if (!root)
        return c;
    auto e = settings.Open(root, L"Settings", KEY_READ);
    if (e == ERROR_FILE_NOT_FOUND)
        return c;
    Win(e);
    Text raw = StringValue(settings, L"Configuration");
    if (raw.empty())
        return c;
    if (raw.size() < 36 || raw[1] != L'\n' || raw[34] != L'\n' || (raw[0] != L'0' && raw[0] != L'1'))
        Win(ERROR_INVALID_DATA);
    c.watch = raw[0] == L'1';
    c.version = raw.substr(2, 32);
    Config parsed = ParseRules(raw.substr(35), true);
    c.rules.swap(parsed.rules);
    c.migrated = true;
    return c;
}
Config Load(const Text &root, bool allowUnresolved)
{
    Text xml = ReadTextFile(Join(root, configFilename));
    return xml.empty() ? Config() : ParseRules(xml, false, allowUnresolved);
}
static void WriteConfig(const Text &root, Config &c)
{
    if (c.owner.empty()) c.owner = NewId();
    Text raw = L"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rules id=\"" + c.owner + L"\" revision=\"" + NewId() +
               L"\" watch=\"" + (c.watch ? L"true" : L"false") + L"\" legacy=\"" +
               (c.migrated ? L"true" : L"false") + L"\">\n";
    for (auto &r : c.rules)
        raw += L"  <rule group=\"" + Escape(r.group) + L"\" path=\"" + Escape(r.path) + L"\" recursive=\"" +
               (r.recursive ? L"true" : L"false") + L"\"/>\n";
    raw += L"</rules>\n";
    WriteTextFile(Join(root, configFilename), raw);
    c.version = ConfigVersion(raw, c.rules);
}
void Commit(const Text &root, Config &c)
{
    Lock lock(root);
    if (Load(root, true).version != c.version)
        throw Error{T(L"配置文件已更改，请重新打开。", L"The configuration file changed. Reopen the manager.")};
    WriteConfig(root, c);
}
static Ledger LegacyLedger(HKEY root)
{
    Ledger rows;
    CRegKey k;
    if (!root)
        return rows;
    auto e = k.Open(root, L"Paths", KEY_READ);
    if (e == ERROR_FILE_NOT_FOUND)
        return rows;
    Win(e);
    for (DWORD i = 0;; ++i)
    {
        WCHAR name[256];
        DWORD len = _countof(name), bytes = 0, type = 0;
        e = RegEnumValueW(k, i, name, &len, nullptr, &type, nullptr, &bytes);
        if (e == ERROR_NO_MORE_ITEMS)
            break;
        Win(e);
        if (type != REG_MULTI_SZ || bytes % 2)
            Win(ERROR_INVALID_DATA);
        std::vector<WCHAR> buf(bytes / 2 + 2);
        e = RegQueryValueExW(k, name, nullptr, &type, (BYTE *)buf.data(), &bytes);
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_MORE_DATA)
        {
            --i;
            continue;
        }
        Win(e);
        const WCHAR *p = buf.data(), *end = p + bytes / 2;
        Text fields[4];
        for (auto &s : fields)
        {
            auto zero = std::find(p, end, L'\0');
            if (zero == end)
                Win(ERROR_INVALID_DATA);
            s.assign(p, zero);
            p = zero + 1;
        }
        Entry row{fields[0], fields[1], fields[2], _wcstoui64(fields[3].c_str(), nullptr, 10)};
        if (row.path.empty() || !Equal(IdentityName(row.path), name))
            Win(ERROR_INVALID_DATA);
        rows[row.path] = row;
    }
    return rows;
}
void InitializeStore(const Text &root, HKEY legacy, const Text &other)
{
    Lock lock(root);
    if (FileStamp(Join(root, configFilename))) { Load(root); return; }
    // The old registry store may be claimed by either portable or user settings.
    // Serialize that one-time decision across both directories.
    std::unique_ptr<Lock> migration(legacy ? new Lock(Text()) : nullptr);
    if (!other.empty() && FileStamp(Join(other, configFilename))) legacy = nullptr;
    Config c = LegacyConfig(legacy);
    if (c.migrated)
    {
        auto rows = LegacyLedger(legacy);
        for (const auto &row : rows) Record(root, row.second);
    }
    // Write the XML last so an interrupted migration can safely be retried.
    WriteConfig(root, c);
}
void Scan(const Rule &r, const Text &stateFolder, const Visitor &v, const Text &start, bool early)
{
    if (!r.pathError.empty()) throw Error{r.pathError};
    Text dir = start.empty() ? r.root : start;
    // The guard writes a ledger entry for every match. Never scan its own ledger.
    if (Within(dir, stateFolder)) return;
    Text ancestor = dir;
    while (GetFileAttributesW(ancestor.c_str()) == INVALID_FILE_ATTRIBUTES)
    {
        auto err = GetLastError();
        if (err != ERROR_PATH_NOT_FOUND && err != ERROR_FILE_NOT_FOUND)
        {
            v.error(ancestor, err);
            return;
        }
        auto parent = Parent(ancestor);
        if (parent.empty())
        {
            v.error(ancestor, err);
            return;
        }
        ancestor = parent;
    }
    v.directory(ancestor);
    auto parent = Parent(ancestor);
    if (!parent.empty())
        v.directory(parent);
    if (!Equal(ancestor, dir))
        return;
    std::vector<Text> todo{dir};
    while (!todo.empty() && !v.cancelled())
    {
        Text d = todo.back();
        todo.pop_back();
        DWORD attr = GetFileAttributesW(d.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES)
            continue;
        if (!(attr & FILE_ATTRIBUTE_DIRECTORY) || (attr & FILE_ATTRIBUTE_REPARSE_POINT))
            continue;
        v.directory(d);
        if (early && r.Files(d) && !Wild(r.parts.back()))
        {
            Text candidate = Join(d, r.parts.back());
            DWORD attributes = GetFileAttributesW(candidate.c_str());
            if (!Within(candidate, stateFolder) && (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY)))
                v.file(candidate);
        }
        WIN32_FIND_DATAW f;
        HANDLE h = FindFirstFileW(Join(d, L"*").c_str(), &f);
        if (h == INVALID_HANDLE_VALUE)
        {
            DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND)
                v.error(d, err);
            continue;
        }
        struct Find
        {
            HANDLE h;
            ~Find()
            {
                FindClose(h);
            }
        } close{h};
        do
        {
            if (v.cancelled())
                return;
            if (!wcscmp(f.cFileName, L".") || !wcscmp(f.cFileName, L".."))
                continue;
            Text p = Join(d, f.cFileName);
            if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            {
                if (!(f.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && !Within(p, stateFolder) && r.Directory(p))
                    todo.push_back(p);
            }
            else if (r.Matches(p))
                v.file(p);
        } while (FindNextFileW(h, &f));
        DWORD err = GetLastError();
        if (err != ERROR_NO_MORE_FILES)
            v.error(d, err);
    }
}
} // namespace Guard
