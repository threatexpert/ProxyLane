#include "stdafx.h"
#include "GuardPolicy.h"
#include "GuardGroup.h"
#include "Localization.h"
#include <cstdio>
#include <netfw.h>
#include <mutex>
#include <thread>
#include <shlwapi.h>
#include <shlobj.h>
CWinApp application;
using namespace Guard;
namespace
{
void Expect(bool yes, const char *what)
{
    if (!yes)
    {
        fprintf(stderr, "FAIL %s\n", what);
        throw Error{L"Native protection test failed"};
    }
    printf("PASS %s\n", what);
}
void Wait(const std::function<bool()> &fn, const char *name)
{
    DWORD start = GetTickCount();
    while (!fn() && GetTickCount() - start < 10000)
        Sleep(20);
    Expect(fn(), name);
}
struct State
{
    std::mutex lock;
    Paths paths;
    Paths verified;
    std::atomic<unsigned> inspections{0};
    Text failAdd, failRemove, health;
    std::function<void(const Text &)> beforeEnsure;
    unsigned delay = 0;
    std::vector<Text> checks;
    std::map<Text, Text, Less> groups;
    Text Group(const Text &path)
    {
        std::lock_guard<std::mutex> l(lock);
        auto it = groups.find(path);
        return it == groups.end() ? Text() : it->second;
    }
    std::vector<Text> changes;
    bool Has(const Text &p)
    {
        std::lock_guard<std::mutex> l(lock);
        return paths.count(p) != 0;
    }
};
struct Fake : Policy
{
    State &s;
    Fake(State &s) : s(s)
    {
    }
    FirewallSnapshot Inspect(const Config *) override
    {
        std::lock_guard<std::mutex> l(s.lock);
        ++s.inspections;
        return {s.paths, s.verified};
    }
    Text Health() override
    {
        return s.health;
    }
    void Ensure(const Text &p, const Text &groups, bool createIfMissing) override
    {
        if (s.beforeEnsure) s.beforeEnsure(p);
        std::lock_guard<std::mutex> l(s.lock);
        s.checks.push_back(p);
        if (s.delay) Sleep(s.delay);
        if (!createIfMissing && !s.paths.count(p)) return;
        s.groups[p] = groups;
        if (p == s.failAdd)
            throw Error{L"test add"};
        if (s.paths.insert(p).second)
            s.changes.push_back(L"+" + p);
    }
    void Remove(const Text &p) override
    {
        std::lock_guard<std::mutex> l(s.lock);
        if (p == s.failRemove)
            throw Error{L"test remove"};
        s.groups.erase(p);
        if (s.paths.erase(p))
            s.changes.push_back(L"-" + p);
    }
    void Verify(const Text &p) override
    {
        if (!s.Has(p))
            throw Error{L"Not found"};
    }
};
Rule Pattern(Text group, Text path, bool sub = false)
{
    Rule r;
    r.group = group;
    r.path = path;
    r.recursive = sub;
    r.Prepare();
    return r;
}
void Make(const Text &p)
{
    if (!CreateDirectoryW(p.c_str(), nullptr))
        Win(GetLastError());
}
void File(const Text &p)
{
    auto h = CreateFileW(p.c_str(), GENERIC_WRITE, 7, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        Win(GetLastError());
    CloseHandle(h);
}
struct Fixture
{
    Text dir;
    Fixture()
    {
        Text tmp = Parent(OwnImage());
        GUID g;
        Check(CoCreateGuid(&g));
        WCHAR id[40];
        StringFromGUID2(g, id, 40);
        dir = Join(tmp, L"PL-native-guard-" + Text(id));
        Make(dir);
    }
    ~Fixture()
    {
        // All children are files and directories created by this fixture.
        Text paths = dir + L'\0';
        SHFILEOPSTRUCTW op = {};
        op.wFunc = FO_DELETE;
        op.pFrom = paths.c_str();
        op.fFlags = FOF_NO_UI;
        SHFileOperationW(&op);
    }
};
void Test(bool live)
{
    Fixture fixture;
    const auto &root = fixture.dir;
    {
        GroupClient first(root), second(root);
        int prompts = 0;
        auto cancel = [&]() -> HANDLE { ++prompts; return nullptr; };
        first.Request(false, cancel);
        Expect(second.Declined(), "cancellation is visible across windows");
        second.Request(false, cancel);
        Expect(prompts == 1, "a stale automatic startup must not repeat UAC");
        second.Request(false, cancel, true);
        Expect(prompts == 2, "explicit authorization retries once");
        first.Request(true, cancel);
        Expect(prompts == 3, "opening the guard editor remains available");
    }
    auto dir = fixture.dir;
    auto held = Join(dir, L"status-probe");
    WriteTextFile(held, L"first");
    HANDLE reader = CreateFileW(held.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (reader == INVALID_HANDLE_VALUE) Win(GetLastError());
    std::thread releaseReader([reader] { Sleep(65); CloseHandle(reader); });
    try { WriteTextFile(held, L"second"); }
    catch (...) { releaseReader.join(); throw; }
    releaseReader.join();
    Expect(ReadTextFile(held) == L"second", "replace a status file after a transient reader releases it");
    auto v1 = Join(dir, L"app-1");
    Make(v1);
    auto app = Join(v1, L"app.exe"), other = Join(v1, L"other.exe");
    File(app);
    File(other);
    if (!SetEnvironmentVariableW(L"PL_GUARD_TEST_ROOT", dir.c_str())) Win(GetLastError());
    auto one = Pattern(L"A", Join(dir, L"app-*\\app.exe")), all = Pattern(L"B", LR"(%pl_guard_test_root%\app-*\\\*.exe)");
    Expect(all.Matches(other) && Equal(all.root, dir), "environment wildcard uses expanded watch root and repeated separators");
    Expect(one.Matches(app) && !one.Matches(other), "version wildcard and exact executable");
    for (const auto &name : {L"worker.bin", L"worker"})
    {
        Text path = Join(v1, name);
        Expect(Pattern({}, path).Matches(path) && Pattern({}, Join(v1, L"*")).Matches(path) && !all.Matches(path),
               "exact and wildcard paths support arbitrary or absent extensions");
    }
    Expect(Pattern({}, LR"(C:\*)").Matches(LR"(C:\x)"), "allow a one-character name in the drive root");
    bool rejected = false;
    try { Pattern({}, v1 + L"\\"); } catch (const Error &) { rejected = true; }
    Expect(rejected, "a trailing separator needs a filename or pattern");
    auto unicode = Pattern(L"国际", Join(dir, L"Éditeur-*\\Äpp.exe"));
    Expect(unicode.Matches(Join(dir, L"éditeur-2\\äpp.EXE")), "Unicode case-insensitive path matching");
    auto deep = all;
    deep.recursive = true;
    auto nested = Join(v1, L"sub\\tool.exe");
    Expect(!all.Matches(nested) && deep.Matches(nested), "optional recursion");
    InitializeStore(root);
    auto cfg = Load(root);
    Expect(!cfg.owner.empty() && !cfg.watch && cfg.rules.empty(), "new XML starts with no rules or monitoring");
    cfg.watch = true;
    cfg.rules = {Pattern(L"A & B", app)};
    Commit(root, cfg);
    InitializeStore(root);
    const auto reopened = Load(root);
    Expect(reopened.owner == cfg.owner && reopened.version == cfg.version && reopened.watch &&
           reopened.rules.size() == 1 && reopened.rules[0].group == L"A & B", "reopening preserves existing XML");
    auto independent = Join(dir, L"independent");
    Make(independent);
    InitializeStore(independent);
    auto fresh = Load(independent);
    Expect(!fresh.watch && fresh.rules.empty() && fresh.owner != cfg.owner, "fresh store starts unprotected and owns separate rules");
    cfg.rules = {one, all, Pattern(L"PL", OwnImage())};
    Commit(root, cfg);
    Expect(Load(root).rules[0].path == one.path && Load(root).rules.size() == cfg.rules.size(),
           "native settings round trip");
    Expect(Load(root).rules[1].path == all.path, "environment expression preserved in saved XML");
    if (!SetEnvironmentVariableW(L"PL_GUARD_TEST_ROOT", independent.c_str())) Win(GetLastError());
    auto changed = Load(root);
    Expect(changed.version != cfg.version && Equal(changed.rules[1].root, independent),
           "environment change updates the effective policy and watch directory");
    if (!SetEnvironmentVariableW(L"PL_GUARD_TEST_ROOT", nullptr)) Win(GetLastError());
    bool undefined = false;
    try { Load(root); }
    catch (const Error &e) { undefined = e.message.find(L"%pl_guard_test_root%") != Text::npos; }
    auto repair = Load(root, true);
    Expect(undefined && !repair.rules[1].pathError.empty() && repair.rules[1].path == all.path,
           "unavailable environment variable is diagnosed and remains editable");
    if (!SetEnvironmentVariableW(L"PL_GUARD_TEST_ROOT", dir.c_str())) Win(GetLastError());
    Config stale = cfg;
    Commit(root, cfg);
    bool conflict = false;
    try
    {
        Commit(root, stale);
    }
    catch (const Error &)
    {
        conflict = true;
    }
    Expect(conflict, "stale editor cannot overwrite newer rules");
    // Probe a disposable copy so the final cleanup can unlink every fixture after it exits.
    auto probe = Join(dir, L"self-probe.exe");
    auto alias = Join(dir, L"alias.exe");
    if (!CopyFileW(OwnImage().c_str(), probe.c_str(), TRUE) || !CreateHardLinkW(alias.c_str(), probe.c_str(), nullptr))
        Win(GetLastError());
    Text args = L"\"" + probe + L"\" --probe-self \"" + alias + L"\"";
    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(probe.c_str(), &args[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi))
        Win(GetLastError());
    CHandle process(pi.hProcess), primary(pi.hThread);
    DWORD code = 1;
    WaitForSingleObject(process, INFINITE);
    GetExitCodeProcess(process, &code);
    Expect(code == 0, "exclude a hard link to the current executable");
    CComPtr<INetFwRule> detached;
    Check(detached.CoCreateInstance(__uuidof(NetFwRule)));
    ConfigureScope(detached);
    Expect(CorrectScope(detached), "native firewall COM accepts outbound all-protocol IPv4/IPv6 scope");
    CComBSTR addresses;
    Check(detached->get_RemoteAddresses(&addresses));
    const Text scopeText(addresses);
    Expect(scopeText.find(L"0.0.0.0-9.255.255.255") != Text::npos &&
               scopeText.find(L"11.0.0.0-126.255.255.255") != Text::npos &&
               scopeText.find(L"172.32.0.0-192.167.255.255") != Text::npos &&
               scopeText.find(L"192.169.0.0-255.255.255.255") != Text::npos &&
               scopeText.find(L"::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") != Text::npos &&
               scopeText.find(L"fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff") != Text::npos &&
               scopeText.find(L"fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff") != Text::npos &&
               scopeText.find(L"::/0") == Text::npos,
           "public-only IPv4/IPv6 scope excludes loopback and private ranges");
    Check(detached->put_RemoteAddresses(CComBSTR(L"0.0.0.0-127.0.0.0,127.0.0.2-255.255.255.255,::/1,8000::/1")));
    Expect(!CorrectScope(detached), "reject legacy 127.0.0.1-only scope so existing rules upgrade");
    {
        struct CountingRule : INetFwRule
        {
            INetFwRule *inner;
            unsigned puts = 0;
            explicit CountingRule(INetFwRule *r) : inner(r) {}
            HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override { return inner->QueryInterface(riid, ppv); }
            ULONG STDMETHODCALLTYPE AddRef() override { return 1; }
            ULONG STDMETHODCALLTYPE Release() override { return 1; }
            HRESULT STDMETHODCALLTYPE GetTypeInfoCount(UINT *pctinfo) override { return inner->GetTypeInfoCount(pctinfo); }
            HRESULT STDMETHODCALLTYPE GetTypeInfo(UINT i, LCID l, ITypeInfo **pp) override { return inner->GetTypeInfo(i, l, pp); }
            HRESULT STDMETHODCALLTYPE GetIDsOfNames(REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) override { return inner->GetIDsOfNames(r, n, c, l, d); }
            HRESULT STDMETHODCALLTYPE Invoke(DISPID d, REFIID r, LCID l, WORD w, DISPPARAMS *p, VARIANT *v, EXCEPINFO *e, UINT *a) override { return inner->Invoke(d, r, l, w, p, v, e, a); }
            HRESULT STDMETHODCALLTYPE get_Name(BSTR *v) override { return inner->get_Name(v); }
            HRESULT STDMETHODCALLTYPE put_Name(BSTR v) override { ++puts; return inner->put_Name(v); }
            HRESULT STDMETHODCALLTYPE get_Description(BSTR *v) override { return inner->get_Description(v); }
            HRESULT STDMETHODCALLTYPE put_Description(BSTR v) override { ++puts; return inner->put_Description(v); }
            HRESULT STDMETHODCALLTYPE get_ApplicationName(BSTR *v) override { return inner->get_ApplicationName(v); }
            HRESULT STDMETHODCALLTYPE put_ApplicationName(BSTR v) override { ++puts; return inner->put_ApplicationName(v); }
            HRESULT STDMETHODCALLTYPE get_ServiceName(BSTR *v) override { return inner->get_ServiceName(v); }
            HRESULT STDMETHODCALLTYPE put_ServiceName(BSTR v) override { ++puts; return inner->put_ServiceName(v); }
            HRESULT STDMETHODCALLTYPE get_Protocol(LONG *v) override { return inner->get_Protocol(v); }
            HRESULT STDMETHODCALLTYPE put_Protocol(LONG v) override { ++puts; return inner->put_Protocol(v); }
            HRESULT STDMETHODCALLTYPE get_LocalPorts(BSTR *v) override { return inner->get_LocalPorts(v); }
            HRESULT STDMETHODCALLTYPE put_LocalPorts(BSTR v) override { ++puts; return inner->put_LocalPorts(v); }
            HRESULT STDMETHODCALLTYPE get_RemotePorts(BSTR *v) override { return inner->get_RemotePorts(v); }
            HRESULT STDMETHODCALLTYPE put_RemotePorts(BSTR v) override { ++puts; return inner->put_RemotePorts(v); }
            HRESULT STDMETHODCALLTYPE get_LocalAddresses(BSTR *v) override { return inner->get_LocalAddresses(v); }
            HRESULT STDMETHODCALLTYPE put_LocalAddresses(BSTR v) override { ++puts; return inner->put_LocalAddresses(v); }
            HRESULT STDMETHODCALLTYPE get_RemoteAddresses(BSTR *v) override { return inner->get_RemoteAddresses(v); }
            HRESULT STDMETHODCALLTYPE put_RemoteAddresses(BSTR v) override { ++puts; return inner->put_RemoteAddresses(v); }
            HRESULT STDMETHODCALLTYPE get_IcmpTypesAndCodes(BSTR *v) override { return inner->get_IcmpTypesAndCodes(v); }
            HRESULT STDMETHODCALLTYPE put_IcmpTypesAndCodes(BSTR v) override { ++puts; return inner->put_IcmpTypesAndCodes(v); }
            HRESULT STDMETHODCALLTYPE get_Direction(NET_FW_RULE_DIRECTION *v) override { return inner->get_Direction(v); }
            HRESULT STDMETHODCALLTYPE put_Direction(NET_FW_RULE_DIRECTION v) override { ++puts; return inner->put_Direction(v); }
            HRESULT STDMETHODCALLTYPE get_Interfaces(VARIANT *v) override { return inner->get_Interfaces(v); }
            HRESULT STDMETHODCALLTYPE put_Interfaces(VARIANT v) override { ++puts; return inner->put_Interfaces(v); }
            HRESULT STDMETHODCALLTYPE get_InterfaceTypes(BSTR *v) override { return inner->get_InterfaceTypes(v); }
            HRESULT STDMETHODCALLTYPE put_InterfaceTypes(BSTR v) override { ++puts; return inner->put_InterfaceTypes(v); }
            HRESULT STDMETHODCALLTYPE get_Enabled(VARIANT_BOOL *v) override { return inner->get_Enabled(v); }
            HRESULT STDMETHODCALLTYPE put_Enabled(VARIANT_BOOL v) override { ++puts; return inner->put_Enabled(v); }
            HRESULT STDMETHODCALLTYPE get_Grouping(BSTR *v) override { return inner->get_Grouping(v); }
            HRESULT STDMETHODCALLTYPE put_Grouping(BSTR v) override { ++puts; return inner->put_Grouping(v); }
            HRESULT STDMETHODCALLTYPE get_Profiles(long *v) override { return inner->get_Profiles(v); }
            HRESULT STDMETHODCALLTYPE put_Profiles(long v) override { ++puts; return inner->put_Profiles(v); }
            HRESULT STDMETHODCALLTYPE get_EdgeTraversal(VARIANT_BOOL *v) override { return inner->get_EdgeTraversal(v); }
            HRESULT STDMETHODCALLTYPE put_EdgeTraversal(VARIANT_BOOL v) override { ++puts; return inner->put_EdgeTraversal(v); }
            HRESULT STDMETHODCALLTYPE get_Action(NET_FW_ACTION *v) override { return inner->get_Action(v); }
            HRESULT STDMETHODCALLTYPE put_Action(NET_FW_ACTION v) override { ++puts; return inner->put_Action(v); }
        };
        CountingRule counting(detached);
        Check(RepairScope(&counting));
        Expect(counting.puts == 1 && CorrectScope(detached),
               "dirty-only RepairScope writes only RemoteAddresses when upgrading legacy scope");
        counting.puts = 0;
        Check(RepairScope(&counting));
        Expect(counting.puts == 0 && CorrectScope(detached),
               "dirty-only RepairScope performs zero writes when scope already matches");
        Check(detached->put_Enabled(VARIANT_FALSE));
        counting.puts = 0;
        Check(RepairScope(&counting));
        Expect(counting.puts == 1 && CorrectScope(detached),
               "dirty-only RepairScope writes only Enabled when re-enabling a rule");
    }
    ConfigureScope(detached);
    Check(detached->put_Protocol(1));
    Expect(!CorrectScope(detached), "reject narrower ICMP-only rule");
    auto systemPolicy = StoreFirewall(cfg);
    systemPolicy->Health();
    bool missing = false;
    try
    {
        systemPolicy->Verify(app);
    }
    catch (const Error &)
    {
        missing = true;
    }
    Expect(missing, "read Windows Firewall without committing a rule");
    if (live)
    {
        auto f = StoreFirewall(cfg);
        try
        {
            f->Ensure(app);
            f->Verify(app);
            CComPtr<INetFwPolicy2> system;
            Check(system.CoCreateInstance(__uuidof(NetFwPolicy2)));
            CComPtr<INetFwRules> rules;
            Check(system->get_Rules(&rules));
            Text ungrouped = IdentityName(cfg.owner + L"\n" + app);
            Text hash = ungrouped.substr(ungrouped.rfind(L'.') + 1);
            Text combined = L"ProxyLane.DirectGuard [A / B] app.exe · " + hash;
            Text changed = L"ProxyLane.DirectGuard [办公｜工具] app.exe · " + hash;
            auto installed = [&](const Text &name) {
                CComPtr<INetFwRule> rule;
                HRESULT hr = rules->Item(CComBSTR(name.c_str()), &rule);
                if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) return false;
                Check(hr);
                return rule && CorrectScope(rule);
            };
            f->Ensure(app, L"A / B");
            Expect(installed(combined) && !installed(ungrouped), "add group to existing block");
            f = StoreFirewall(cfg);
            auto snapshot = f->Inspect(&cfg);
            Expect(snapshot.installed.count(app) && snapshot.verified.count(app), "verify scope during enumeration");
            Config renamed = cfg;
            renamed.rules = {one};
            Expect(!f->Inspect(&renamed).verified.count(app), "group change requires a live update");
            CComPtr<INetFwRule> block;
            Check(rules->Item(CComBSTR(combined.c_str()), &block));
            Check(block->put_Enabled(VARIANT_FALSE));
            snapshot = f->Inspect(&cfg);
            Expect(snapshot.installed.count(app) && !snapshot.verified.count(app), "detect disabled rule on recheck");
            f->Ensure(app, cfg.GroupsFor(app));
            f->Verify(app);
            Expect(f->Inspect(&cfg).verified.count(app) != 0, "repaired block passes the next enumeration");
            Check(rules->Item(CComBSTR(combined.c_str()), &block));
            Check(block->put_RemoteAddresses(CComBSTR(L"0.0.0.0-127.0.0.0,127.0.0.2-255.255.255.255,::/1,8000::/1")));
            snapshot = f->Inspect(&cfg);
            Expect(snapshot.installed.count(app) && !snapshot.verified.count(app), "detect legacy scope on recheck");
            Check(rules->Remove(CComBSTR(combined.c_str())));
            f->Ensure(app, cfg.GroupsFor(app));
            f->FinishInspection();
            StoreFirewall(cfg)->Verify(app);
            Expect(f->Inspect(&cfg).verified.count(app) != 0,
                   "cached repair falls back cleanly if rule was deleted after Inspect");
            f->Ensure(app, L"办公|工具");
            Expect(installed(changed) && !installed(combined), "change group on existing block after restart");
            f->Ensure(app, L"办公|工具");
            f->Ensure(app);
            Expect(installed(ungrouped) && !installed(changed), "clear group and preserve block");
            f->Ensure(app, L"A / B");
            f = StoreFirewall(cfg);
            f->Remove(app);
            Expect(!installed(combined), "remove grouped block after restart");
        }
        catch (...)
        {
            StoreFirewall(cfg)->Remove(app);
            throw;
        }
        f->Remove(app);
        for (const auto *name : {L"worker.bin", L"worker"})
        {
            Text path = Join(v1, name);
            if (!CopyFileW(OwnImage().c_str(), path.c_str(), TRUE)) Win(GetLastError());
            try
            {
                f->Ensure(path);
                StoreFirewall(cfg)->Verify(path);
            }
            catch (...)
            {
                f->Remove(path);
                throw;
            }
            f->Remove(path);
        }
        printf("PASS installed and verified outbound blocks for .bin and extensionless process images\n");
        printf("PASS live firewall add / verify / remove\n");
    }
    CHandle profile(CreateEventW(nullptr, TRUE, TRUE, nullptr));
    CHandle monitoring(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    State state;
    std::atomic<bool> pendingDiskEntrySeen{false};
    state.beforeEnsure = [&](const Text &path) {
        if (Equal(path, app))
        {
            auto rows = ReadLedger(root);
            auto it = rows.find(app);
            if (it != rows.end() && it->second.state == L"pending")
                pendingDiskEntrySeen = true;
        }
    };
    auto row = [&](const Text &p) {
        auto ledger = ReadLedger(root);
        auto it = ledger.find(p);
        return it == ledger.end() ? Entry() : it->second;
    };
    auto edit = [&](std::vector<Rule> rules, bool watch = true) {
        cfg.watch = watch;
        cfg.rules = rules;
        Commit(root, cfg);
    };
    {
        Worker w(root, profile, [&] { return std::unique_ptr<Policy>(new Fake(state)); }, monitoring);
        Wait([&] { return state.Has(app) && state.Has(other) && row(OwnImage()).state == L"self"; },
             "initial apply and self-exclusion");
        Expect(!pendingDiskEntrySeen, "initial apply avoids redundant pending entry write before EnsureRule");
        {
            std::lock_guard<std::mutex> lock(state.lock);
            state.beforeEnsure = nullptr;
        }
        Expect(state.Group(app) == L"A / B" && state.Group(other) == L"B", "aggregate overlapping groups per path");
        Wait([&] { return WaitForSingleObject(monitoring, 0) == WAIT_OBJECT_0 && w.Monitoring(); },
             "signal live protection after initial scan and watcher setup");
        {
            std::lock_guard<std::mutex> lock(state.lock);
            state.verified.insert(app);
            state.checks.clear();
        }
        const unsigned scans = state.inspections;
        w.Refresh();
        Wait([&] { return state.inspections > scans && !w.Applying() && w.Monitoring(); },
             "explicit recheck completes");
        File(Join(v1, L"ignored.txt"));
        DeleteFileW(app.c_str());
        Wait([&] { return row(app).state == L"missing"; }, "live removal checks a previously verified path");
        File(app);
        Wait([&] { return row(app).state == L"active"; }, "same-path arrival bypasses the previous snapshot");
        {
            std::lock_guard<std::mutex> lock(state.lock);
            Expect(state.inspections == scans + 1 && state.checks == std::vector<Text>{other, app, app},
                   "only unverified paths need a lookup and unrelated files do not trigger rechecks");
            state.verified.clear();
        }
        auto renamed = one;
        renamed.group = L"Tools";
        edit({renamed, all, renamed});
        Wait([&] { return state.Group(app) == L"B / Tools"; }, "renamed groups deduplicate on reapply");
        auto v2 = Join(dir, L"app-2");
        Make(v2);
        auto next = Join(v2, L"app.exe");
        Wait([&] { return state.Has(next); }, "directory notification pre-registers a known executable name");
        File(next);
        auto stage = Join(dir, L"staged"), v3 = Join(dir, L"app-3");
        Make(stage);
        File(Join(stage, L"third.exe"));
        if (!MoveFileW(stage.c_str(), v3.c_str()))
            Win(GetLastError());
        Wait([&] { return state.Has(Join(v3, L"third.exe")); }, "renamed directory discovery");
        DeleteFileW(other.c_str());
        Wait([&] { return row(other).state == L"missing" && state.Has(other); }, "uninstall grace period");
        File(other);
        Wait([&] { return row(other).state == L"active"; }, "same-path reinstall");
        auto replacement = Join(dir, L"new.exe");
        File(replacement);
        auto extra = Pattern(L"C", replacement);
        edit({one, extra});
        Wait([&] { return state.Has(replacement) && !state.Has(other) && state.Has(app); },
             "hot edit keeps shared rule and removes obsolete path");
        {
            std::lock_guard<std::mutex> l(state.lock);
            Expect(std::find(state.changes.begin(), state.changes.end(), L"+" + replacement) <
                       std::find(state.changes.begin(), state.changes.end(), L"-" + other),
                   "add before remove");
            state.failRemove = replacement;
        }
        edit({one});
        Wait([&] { return row(replacement).state == L"failed" && state.Has(replacement); },
             "failed removal retained for retry");
        {
            std::lock_guard<std::mutex> l(state.lock);
            state.failRemove.clear();
            state.failAdd = replacement;
        }
        w.Refresh();
        Wait([&] { return !state.Has(replacement); }, "retry failed removal");
        edit({one, extra});
        Wait([&] { return row(replacement).state == L"failed"; }, "failed addition reported");
        {
            std::lock_guard<std::mutex> l(state.lock);
            state.failAdd.clear();
        }
        w.Refresh();
        Wait([&] { return state.Has(replacement); }, "retry failed addition");
        ResetEvent(profile);
        w.Refresh();
        Wait([&] { return !w.Busy(); }, "profile stop releases directory watchers");
        Expect(WaitForSingleObject(monitoring, 0) == WAIT_TIMEOUT && !w.Monitoring(), "stopped watcher clears live protection");
        auto paused = Join(dir, L"app-paused");
        Make(paused);
        auto pausedApp = Join(paused, L"app.exe");
        File(pausedApp);
        Sleep(150);
        Expect(!state.Has(pausedApp) && state.Has(app), "rules persist while monitoring is paused");
        edit({one}, false);
        Wait([&] { return state.Has(pausedApp) && !state.Has(replacement); }, "one-time save while stopped");
        SetEvent(profile);
        edit({one});
        w.Refresh();
        auto v4 = Join(dir, L"app-4");
        Make(v4);
        auto last = Join(v4, L"app.exe");
        File(last);
        Wait([&] { return state.Has(last); }, "resume catches up");
        DeleteFileW(app.c_str());
        Wait([&] { return row(app).state == L"missing"; }, "missing recorded");
        {
            Lock lock(root);
            auto e = row(app);
            e.missing = Now() - 900000000000ULL;
            Record(root, e);
        }
        w.Refresh();
        Wait([&] { return !state.Has(app); }, "expire missing path after 24 hours");
        DeleteFileW(next.c_str());
        w.Refresh(true);
        Wait([&] { return !state.Has(next); }, "explicit cleanup");
        edit({}, false);
        Wait([&] { return !state.Has(last) && ReadLedger(root).empty(); },
             "removing final pattern releases owned rules");
    }
    auto batch = Join(dir, L"batch");
    Make(batch);
    for (unsigned i = 0; i < 50; ++i)
        File(Join(batch, std::to_wstring(i) + L".exe"));
    auto future = Join(batch, L"future");
    fresh.watch = true;
    fresh.rules = {Pattern(L"Future", Join(future, L"*"), true), Pattern(L"Batch", Join(batch, L"*.exe"))};
    Commit(independent, fresh);
    // Retain an actual old-format XML file during quota recovery.
    const Text xmlPath = Join(independent, configFilename);
    Text oldXml = ReadTextFile(xmlPath);
    oldXml.insert(oldXml.find(L"<rules ") + 6, L" limit=\"50\"");
    WriteTextFile(xmlPath, oldXml);
    fresh = Load(independent);
    Paths matches;
    Scan(Pattern({}, Join(root, L"*"), true), StateFolder(root),
         {[] { return false; }, [](const Text &) {}, [&](const Text &p) { matches.insert(p); },
          [](const Text &, DWORD error) { Win(error); }});
    Expect(matches.count(held) && std::none_of(matches.begin(), matches.end(), [&](const Text &p) {
        return Within(p, StateFolder(root));
    }), "recursive all-files scan includes extensionless files and skips the guard's own ledger");
    State bulk;
    bulk.delay = 10;
    auto factory = [&] { return std::unique_ptr<Policy>(new Fake(bulk)); };
    auto paused = [&] { return ReadSummary(independent).applied == L"paused:" + fresh.version; };
    {
        Worker w(independent, profile, factory);
        Wait([&] { return ReadSummary(independent).active == 50 && w.Monitoring(); }, "monitoring armed with 50 existing paths");
        Make(future);
        const auto next = Join(future, L"new.bin");
        File(next);
        Wait([&] { return bulk.Has(next) && ReadSummary(independent).active == 51 && w.Monitoring(); },
             "new directory and 51st path protected without another approval");

        // The first directory has already been scanned when the slow batch starts.
        // Only a directory notification can discover these paths before the batch ends.
        const auto staged = Join(dir, L"staged-update"), version = Join(future, L"App-2");
        const auto update = Join(version, L"app.exe"), added = Join(future, L"helper.exe");
        Make(staged);
        File(Join(staged, L"app.exe"));
        {
            std::lock_guard<std::mutex> lock(bulk.lock);
            bulk.checks.clear();
        }
        w.Refresh();
        Wait([&] { return !w.Monitoring() && w.Checked() >= 2 && w.Checked() < 25; }, "full review entered the slow batch");
        File(added);
        if (!MoveFileW(staged.c_str(), version.c_str())) Win(GetLastError());
        Wait([&] { return w.Monitoring() && ReadSummary(independent).active == 53; },
             "full review resumes after the new file and version directory");
        std::lock_guard<std::mutex> lock(bulk.lock);
        const auto &checks = bulk.checks;
        // future lies inside batch, so the last check must be a batch file outside future.
        Expect(checks.size() == 53 && !Within(checks.back(), future) &&
                   std::count(checks.begin(), checks.end(), added) == 1 &&
                   std::count(checks.begin(), checks.end(), update) == 1,
               "both arrivals precede remaining checks and are protected once");
    }
    unsigned expected = 53;
    for (const Text reason : {L"已达到授权的路径数量。请打开配置，核对并保存后继续。",
                              L"Approved path limit reached. Review the rules and save to continue."})
    {
        auto previous = ReadSummary(independent);
        previous.applied = L"paused:" + fresh.version;
        previous.problem = reason;
        WriteSummary(independent, previous);
        auto path = Join(future, std::to_wstring(++expected));
        File(path);
        Worker w(independent, profile, factory);
        Wait([&] { return bulk.Has(path) && w.Monitoring() && ReadSummary(independent).applied == fresh.version; },
             "old quota pause resumes and catches up without editing the XML");
    }
    for (unsigned i = 0; i < 55; ++i)
        File(Join(future, L"update-" + std::to_wstring(i) + L".exe"));
    {
        Worker w(independent, profile, factory);
        Wait([&] { return w.Checked() > 1; }, "batch began applying");
        w.CancelApply();
        Wait(paused, "user cancellation persists for this configuration revision");
        Expect(!w.Monitoring() && ReadSummary(independent).active < expected + 55, "cancel stops before completing batch");
    }
    {
        Worker w(independent, profile, factory);
        Wait([&] { return !w.Busy(); }, "explicit cancellation stays paused across restart");
        Expect(paused() && !w.Monitoring(), "manual pause preserved during upgrade");
        Commit(independent, fresh);
        Wait([&] { return ReadSummary(independent).active == expected + 55 && w.Monitoring(); },
             "explicit save resumes remaining paths beyond the old quota");
    }
    auto overflow = Join(dir, L"overflow"), watched = Join(overflow, L"watched");
    Make(overflow);
    Make(watched);
    auto stage = Join(watched, L"staging"), ready = Join(watched, L"ready");
    auto nestedStage = Join(stage, L"bin"), nestedReady = Join(ready, L"bin");
    Make(stage);
    Make(nestedStage);
    File(Join(nestedStage, L"helper.exe"));
    auto removed = Join(watched, L"removed.exe"), added = Join(watched, L"added.exe");
    auto trigger = Join(watched, L"trigger.exe");
    auto duringRecovery = Join(watched, L"during-recovery.exe");
    File(removed);
    Config burstConfig;
    burstConfig.watch = true;
    burstConfig.rules = {Pattern(L"Burst", Join(watched, L"*.exe"), true)};
    Commit(overflow, burstConfig);
    State burst;
    CHandle entered(CreateEventW(nullptr, TRUE, FALSE, nullptr)), proceed(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    CHandle recoveryEntered(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    CHandle recoveryProceed(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!entered || !proceed || !recoveryEntered || !recoveryProceed) Win(GetLastError());
    std::atomic<bool> trackRecovery{false}, arrivalPrioritized{false};
    unsigned recoveryChecks = 0;
    burst.beforeEnsure = [&](const Text &path) {
        if (Equal(path, trigger))
        {
            SetEvent(entered);
            if (WaitForSingleObject(proceed, 10000) != WAIT_OBJECT_0) Win(ERROR_TIMEOUT);
        }
        if (!trackRecovery || !Within(path, nestedReady)) return;
        if (++recoveryChecks == 1)
        {
            SetEvent(recoveryEntered);
            if (WaitForSingleObject(recoveryProceed, 10000) != WAIT_OBJECT_0) Win(ERROR_TIMEOUT);
        }
        else if (recoveryChecks == 2)
            arrivalPrioritized = burst.Has(duringRecovery);
    };
    {
        Worker w(overflow, profile, [&] { return std::unique_ptr<Policy>(new Fake(burst)); });
        Wait([&] { return burst.Has(removed) && burst.Has(Join(nestedStage, L"helper.exe")) && w.Monitoring(); },
             "burst test watcher is armed");
        auto plugins = Join(nestedStage, L"plugins");
        auto plugin = Join(plugins, L"primary.exe"), ignored = Join(plugins, L"readme.txt");
        Make(plugins);
        File(plugin);
        File(ignored);
        Wait([&] {
            const auto rows = ReadLedger(overflow);
            const auto entry = rows.find(plugin);
            return entry != rows.end() && entry->second.state == L"active" && burst.Group(plugin) == L"Burst";
        }, "protect an executable created immediately in a new nested directory");
        const auto laterPlugin = Join(plugins, L"secondary.EXE");
        File(laterPlugin);
        Wait([&] { return burst.Has(laterPlugin); }, "detect later executable arrivals in the new nested directory");
        Expect(!burst.Has(ignored) && burst.inspections == 1,
               "nested directory notifications respect the file pattern without a full firewall review");
        Expect(MoveFileW(stage.c_str(), ready.c_str()) != FALSE,
               "recursive monitoring allows renaming a package with nested directories");
        Wait([&] { return burst.Has(Join(nestedReady, L"helper.exe")); }, "renamed package is protected");
        File(trigger);
        Expect(WaitForSingleObject(entered, 10000) == WAIT_OBJECT_0, "block worker during a live rule check");
        const bool applyingDuringNotification = w.Applying();
        // Keep the worker outside its alertable wait while this directory overflows its notification buffer.
        for (unsigned i = 0; i < 550; ++i)
            File(Join(watched, Text(80, L'x') + std::to_wstring(i) + L".tmp"));
        if (!DeleteFileW(removed.c_str())) Win(GetLastError());
        File(added);
        trackRecovery = true;
        SetEvent(proceed);
        Expect(!applyingDuringNotification, "live notifications do not report a full apply in progress");
        Expect(WaitForSingleObject(recoveryEntered, 10000) == WAIT_OBJECT_0, "overflow recovery reached an existing nested executable");
        // The scan already enumerated the watch root before reaching the nested executables.
        File(duringRecovery);
        SetEvent(recoveryProceed);
        Wait([&] {
            auto rows = ReadLedger(overflow);
            auto entry = rows.find(removed);
            return burst.Has(added) && entry != rows.end() && entry->second.state == L"missing" && w.Monitoring();
        }, "overflow recovery discovers arrivals and records removals");
        Expect(arrivalPrioritized, "overflow recovery protects a new executable between existing rule checks");
        Expect(burst.inspections == 1, "overflow recovery does not restart the full firewall review");
        File(Join(watched, L"later.exe"));
        Wait([&] { return burst.Has(Join(watched, L"later.exe")); }, "watcher still handles subsequent arrivals");
    }
    const auto warningRoot = Join(dir, L"warning-store");
    Make(warningRoot);
    Config warningConfig;
    warningConfig.watch = true;
    warningConfig.rules = {Pattern(L"", Join(warningRoot, L"*.exe"), true)};
    Commit(warningRoot, warningConfig);
    State warning;
    warning.health = L"Test firewall warning";
    {
        Worker w(warningRoot, profile, [&] { return std::unique_ptr<Policy>(new Fake(warning)); });
        Wait([&] {
            const auto status = ReadSummary(warningRoot);
            return status.problem == warning.health && !status.checking;
        }, "persistent warning is published after the full review");
        const auto revision = ReadSummary(warningRoot).revision;
        File(Join(warningRoot, L"unrelated.txt"));
        Sleep(200);
        Expect(ReadSummary(warningRoot).revision == revision && !w.Applying() && warning.inspections == 1,
               "unchanged warnings do not republish on unrelated or self-generated notifications");
    }
    const auto changing = Join(dir, L"changing"), vanished = Join(changing, L"backup");
    const auto survivor = Join(changing, L"survivor.exe");
    Make(changing);
    Make(vanished);
    File(survivor);
    DWORD scanError = ERROR_SUCCESS;
    Paths survivors;
    Scan(Pattern({}, Join(changing, L"*.exe"), true), StateFolder(root),
         {[] { return false; }, [&](const Text &path) {
              if (Equal(path, vanished) && !RemoveDirectoryW(path.c_str()))
                  Win(GetLastError());
          }, [&](const Text &path) { survivors.insert(path); },
          [&](const Text &, DWORD error) { scanError = error; }});
    Expect(!scanError && survivors.count(survivor),
           "a directory removed just before enumeration does not interrupt protection");
    UseOwnerToken(GetCurrentProcess());
    wchar_t local[MAX_PATH];
    Check(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, SHGFP_TYPE_CURRENT, local));
    auto tokenRule = Pattern(L"Local", LR"(%LOCALAPPDATA%\OpenAI\\\*.exe)");
    Expect(Equal(tokenRule.root, Join(local, L"OpenAI")) && tokenRule.Matches(Join(tokenRule.root, L"new.exe")),
           "owner-token expansion resolves LOCALAPPDATA and matches a new executable");

}
} // namespace
int wmain(int argc, wchar_t **argv)
{
    if (!AfxWinInit(GetModuleHandleW(nullptr), nullptr, GetCommandLineW(), 0))
        return 2;
    if (argc == 3 && !wcscmp(argv[1], L"--probe-self"))
        return Self(argv[2]) ? 0 : 1;
    HRESULT h = CoInitialize(nullptr);
    if (FAILED(h))
        return 2;
    int result = 0;
    try
    {
        if (argc == 3 && !wcscmp(argv[1], L"--group-name"))
            wprintf(L"%ls\n", Group(GetCurrentProcess(), argv[2]).Name(L"").c_str());
        else if (argc == 3 && !wcscmp(argv[1], L"--shared-fixture"))
        {
            Localization::Initialize(L"en-US");
            INITCOMMONCONTROLSEX cc = {sizeof(cc), ICC_WIN95_CLASSES};
            InitCommonControlsEx(&cc);
            State state;
            Group group(GetCurrentProcess(), argv[2]);
            ServeGroup(group, argv[2], [&] { return std::unique_ptr<Policy>(new Fake(state)); });
        }
        else if (argc == 4 && !wcscmp(argv[1], L"--race-client"))
        {
            const Text root = argv[2], tag = argv[3];
            Group group(GetCurrentProcess(), root);
            GroupClient client(root);
            CHandle start(group.Event(L"TestStart", true)), finish(group.Event((L"TestExit" + tag).c_str(), true));
            File(Join(root, tag + L".joined"));
            if (WaitForSingleObject(start, 20000) != WAIT_OBJECT_0) Win(ERROR_TIMEOUT);
            client.SetRunning(true);
            client.Request(false, [&]() -> HANDLE {
                auto exe = OwnImage();
                Text command = L"\"" + exe + L"\" --shared-fixture \"" + root + L"\"";
                STARTUPINFOW si = {sizeof(si)};
                PROCESS_INFORMATION pi = {};
                if (!CreateProcessW(exe.c_str(), &command[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
                    Win(GetLastError());
                CloseHandle(pi.hThread);
                CHandle process(pi.hProcess);
                WriteTextFile(Join(root, tag + L".backend"), std::to_wstring(pi.dwProcessId));
                return process.Detach();
            });
            File(Join(root, tag + L".requested"));
            if (WaitForSingleObject(finish, 60000) != WAIT_OBJECT_0) Win(ERROR_TIMEOUT);
        }
        else if ((argc == 2 || argc == 3) && !wcscmp(argv[1], L"--ui-fixture"))
        {
            chinese = argc == 3 && !wcscmp(argv[2], L"zh-CN");
            Localization::Initialize(chinese ? L"zh-CN" : L"en-US");
            INITCOMMONCONTROLSEX cc = {sizeof(cc), ICC_WIN95_CLASSES};
            InitCommonControlsEx(&cc);
            Fixture f;
            // Windows supplies ProgramFiles at process startup. Set the example roots inside this fixture.
            if (!SetEnvironmentVariableW(L"ProgramFiles", Join(f.dir, L"Programs").c_str()) ||
                !SetEnvironmentVariableW(L"LOCALAPPDATA", Join(f.dir, L"Local").c_str()) ||
                !SetEnvironmentVariableW(L"USERPROFILE", f.dir.c_str()))
                Win(GetLastError());
            State state;
            state.delay = 40; // Leave the bulk-apply cancel button observable in the real dialog.
            Config config;
            for (const auto *name : {L"alpha.exe", L"beta.exe"})
            {
                auto path = Join(f.dir, name);
                File(path);
                config.rules.push_back(Pattern(L"", path));
                state.failAdd = path;
            }
            Commit(f.dir, config);
            CHandle profile(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
                show(CreateEventW(nullptr, FALSE, FALSE, nullptr));
            Worker worker(f.dir, profile, [&] { return std::unique_ptr<Policy>(new Fake(state)); });
            ShowManager(GetCurrentProcess(), f.dir, worker, show, profile);
        }
        else
            Test(argc == 2 && !wcscmp(argv[1], L"--live-firewall"));
    }
    catch (const Error &e)
    {
        fwprintf(stderr, L"%ls\n", e.message.c_str());
        result = 1;
    }
    CoUninitialize();
    return result;
}
