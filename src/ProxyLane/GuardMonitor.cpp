#include "stdafx.h"
#include "GuardPolicy.h"
#include <thread>
namespace Guard
{
namespace
{
bool Absent(DWORD e)
{
    return e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
}
bool Set(HANDLE h)
{
    return WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
}
struct Change
{
    OVERLAPPED overlap{};
    HANDLE directory = INVALID_HANDLE_VALUE;
    DWORD buffer[2048];
    size_t *outstanding = nullptr;
    Text path;
    std::function<void(Change *, DWORD, DWORD)> notify;
    static void CALLBACK Done(DWORD error, DWORD bytes, LPOVERLAPPED p)
    {
        auto c = reinterpret_cast<Change *>(p->hEvent);
        --*c->outstanding;
        if (c->directory != INVALID_HANDLE_VALUE)
            c->notify(c, error, bytes);
        if (c->directory == INVALID_HANDLE_VALUE)
            delete c;
    }
    bool Arm()
    {
        overlap = {};
        overlap.hEvent = (HANDLE)this;
        return ReadDirectoryChangesW(directory, buffer, sizeof(buffer), FALSE,
                                     FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_FILE_NAME, nullptr, &overlap,
                                     Done) != FALSE;
    }
};
} // namespace
struct Worker::Impl
{
    Text root, stateFolder;
    HANDLE profile, monitorEvent;
    std::atomic<bool> monitoring{false};
    OpenPolicy open;
    CHandle stop, wake;
    HANDLE notified = INVALID_HANDLE_VALUE;
    ULONGLONG configStamp = 0;
    Text applied;
    std::atomic<bool> busy{true}, watching{false}, clean{false}, requested{true};
    Config config;
    Ledger ledger;
    std::unique_ptr<Policy> firewall;
    Text health, problem;
    ULONGLONG published = 0;
    std::atomic<unsigned> checked{0};
    std::atomic<bool> cancelApply{false};
    struct Pause { Text reason; };
    bool dirty = false, rebuild = false;
    Paths pending, removals, desired;
    std::map<Text, Change *, Less> watches;
    size_t outstanding = 0;
    std::thread thread;
    Impl(const Text &root, HANDLE profile, OpenPolicy open, HANDLE monitorEvent)
        : root(root), stateFolder(StateFolder(root)), profile(profile), monitorEvent(monitorEvent), open(open), stop(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
          wake(CreateEventW(nullptr, FALSE, FALSE, nullptr))
    {
        if (!stop || !wake)
            Win(GetLastError());
        thread = std::thread([this] { Run(); });
    }
    ~Impl()
    {
        SetEvent(stop);
        thread.join();
        if (notified != INVALID_HANDLE_VALUE) FindCloseChangeNotification(notified);
    }
    bool Stopping() const
    {
        return Set(stop);
    }
    void Retire(Change *c)
    {
        CancelIo(c->directory);
        CloseHandle(c->directory);
        c->directory = INVALID_HANDLE_VALUE;
    }
    void Trim()
    {
        for (auto it = watches.begin(); it != watches.end();)
        {
            if (!desired.count(it->first))
            {
                Retire(it->second);
                it = watches.erase(it);
            }
            else
                ++it;
        }
    }
    void Watch(const Text &dir)
    {
        if (!watching || !Set(profile) || Stopping())
            return;
        desired.insert(dir);
        if (watches.count(dir))
            return;
        std::unique_ptr<Change> c(new Change);
        c->path = dir;
        c->outstanding = &outstanding;
        c->directory =
            CreateFileW(dir.c_str(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
        if (c->directory == INVALID_HANDLE_VALUE)
            Win(GetLastError());
        c->notify = [this](Change *c, DWORD err, DWORD bytes) {
            if (err || !bytes)
                rebuild = true;
            else
            {
                DWORD offset = 0;
                while (offset < bytes)
                {
                    auto f = reinterpret_cast<const FILE_NOTIFY_INFORMATION *>((BYTE *)c->buffer + offset);
                    const Text path = Join(c->path, Text(f->FileName, f->FileNameLength / sizeof(WCHAR)));
                    const bool removed = f->Action == FILE_ACTION_REMOVED || f->Action == FILE_ACTION_RENAMED_OLD_NAME;
                    (removed ? pending : removals).erase(path);
                    (removed ? removals : pending).insert(path);
                    if (pending.size() + removals.size() > 8192)
                    {
                        pending.clear();
                        removals.clear();
                        rebuild = true;
                        break;
                    }
                    if (!f->NextEntryOffset)
                        break;
                    offset += f->NextEntryOffset;
                }
            }
            if (c->Arm())
                ++outstanding;
            else
            {
                rebuild = true;
                watches.erase(c->path);
                CloseHandle(c->directory); // completion already consumed
                c->directory = INVALID_HANDLE_VALUE;
            }
        };
        if (!c->Arm())
        {
            DWORD e = GetLastError();
            CloseHandle(c->directory);
            Win(e);
        }
        ++outstanding;
        watches[dir] = c.release();
    }
    void SetMonitoring(bool armed)
    {
        monitoring = armed;
        if (monitorEvent)
        {
            if (armed) SetEvent(monitorEvent);
            else ResetEvent(monitorEvent);
        }
    }
    void ClearWatches()
    {
        SetMonitoring(false);
        desired.clear();
        Trim();
        pending.clear();
        removals.clear();
    }
    void Save(const Entry &e)
    {
        auto it = ledger.find(e.path);
        if (it != ledger.end() && it->second.state == e.state && it->second.error == e.error &&
            it->second.missing == e.missing)
            return;
        Record(root, e);
        ledger[e.path] = e;
        dirty = true;
    }
    void Drop(const Entry &e)
    {
        firewall->Remove(e.path);
        Forget(root, e.path);
        ledger.erase(e.path);
        dirty = true;
    }
    void EnsureRule(const Text &path, const Paths *verified, bool createIfMissing)
    {
        if (!verified || !verified->count(path))
            firewall->Ensure(path, config.GroupsFor(path), createIfMissing);
    }
    void Ensure(const Text &path, const Paths *verified = nullptr)
    {
        ++checked;
        Entry e{path, L"pending", {}, 0};
        try
        {
            if (Self(path))
            {
                if (ledger.count(path) && ledger.at(path).state != L"self")
                    firewall->Remove(path);
                e.state = L"self";
            }
            else
            {
                if (!ledger.count(path))
                    Save(e);
                EnsureRule(path, verified, true);
                e.state = health.empty() ? L"active" : L"failed";
                e.error = health;
            }
            Save(e);
        }
        catch (const Error &ex)
        {
            e.state = L"failed";
            e.error = ex.message;
            Save(e);
        }
    }
    void Review(Entry e, bool force, const Paths *verified = nullptr)
    {
        try
        {
            DWORD attr = GetFileAttributesW(e.path.c_str());
            if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY))
            {
                Ensure(e.path, verified);
                return;
            }
            DWORD err = attr == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_FILE_NOT_FOUND;
            if (GetFileAttributesW(e.path.substr(0, 3).c_str()) == INVALID_FILE_ATTRIBUTES)
            {
                e.state = L"offline";
                e.missing = 0;
            }
            else
            {
                if (!Absent(err))
                    Win(err);
                auto now = Now();
                if (force || (e.missing && now >= e.missing + 864000000000ULL))
                {
                    Drop(e);
                    return;
                }
                e.state = L"missing";
                if (!e.missing)
                    e.missing = now;
            }
            EnsureRule(e.path, verified, false);
            e.error.clear();
            Save(e);
        }
        catch (const Error &ex)
        {
            e.state = L"failed";
            e.error = ex.message;
            Save(e);
        }
    }
    void PrioritizeArrivals(Paths &scanned)
    {
        if (!watching || Stopping() || cancelApply || !Set(profile))
            return;
        // Directory completions run on this thread only at alertable waits.
        // Take one batch between checks so a busy directory cannot starve the scan.
        SleepEx(0, TRUE);
        if (!pending.empty())
            Changes(pending, &scanned);
    }
    // Only the full scan can reuse its snapshot. Notifications always check live rules.
    Visitor Visit(Paths &seen, bool requireProfile, const Paths *verified = nullptr)
    {
        return Visitor{[this, requireProfile] { return Stopping() || cancelApply || (requireProfile && !Set(profile)); },
                       [this, &seen, verified](const Text &d) {
                           if (verified) PrioritizeArrivals(seen);
                           try
                           {
                               Watch(d);
                           }
                           catch (const Error &e)
                           {
                               problem = d + L" — " + e.message;
                           }
                       },
                       [this, &seen, verified](const Text &p) {
                           if (verified) PrioritizeArrivals(seen);
                           if (seen.insert(p).second)
                               Ensure(p, verified);
                       },
                       [this](const Text &p, DWORD e) {
                           try
                           {
                               Win(e);
                           }
                           catch (const Error &ex)
                           {
                               problem = p + L" — " + ex.message;
                           }
                       }};
    }
    void Full(bool discover, bool cleanup, const Paths &verified)
    {
        desired.clear();
        Paths seen;
        auto visitor = Visit(seen, !discover && watching, &verified);
        if (discover || watching)
            for (auto &r : config.rules)
            {
                if (visitor.cancelled())
                    return;
                Scan(r, stateFolder, visitor);
            }
        PrioritizeArrivals(seen);
        Trim();
        std::vector<Entry> existing;
        for (auto &it : ledger)
            if (!seen.count(it.first))
                existing.push_back(it.second);
        for (auto e : existing)
        {
            if (visitor.cancelled())
                return;
            PrioritizeArrivals(seen);
            if (seen.count(e.path))
                continue;
            bool matches =
                std::any_of(config.rules.begin(), config.rules.end(), [&](const Rule &r) { return r.Matches(e.path); });
            if (matches)
                Review(e, cleanup, &verified);
            else
                try
                {
                    Drop(e);
                }
                catch (const Error &ex)
                {
                    e.state = L"failed";
                    e.error = ex.message;
                    Save(e);
                }
        }
    }
    void Changes(Paths &queue, Paths *scanned = nullptr)
    {
        Paths seen, changes;
        changes.swap(queue);
        auto visitor = Visit(seen, true);
        for (auto &p : changes)
        {
            if (visitor.cancelled())
                return;
            if (Within(p, stateFolder)) continue;
            DWORD a = GetFileAttributesW(p.c_str());
            if (a == INVALID_FILE_ATTRIBUTES)
            {
                DWORD err = GetLastError();
                if (!Absent(err))
                {
                    visitor.error(p, err);
                    continue;
                }
                std::vector<Entry> gone;
                for (auto &it : ledger)
                    if (Within(it.first, p))
                        gone.push_back(it.second);
                for (auto &e : gone) {
                    if (visitor.cancelled()) return;
                    Review(e, false);
                }
                for (auto it = watches.begin(); it != watches.end();)
                {
                    if (Within(it->first, p))
                    {
                        Retire(it->second);
                        it = watches.erase(it);
                    }
                    else
                        ++it;
                }
                continue;
            }
            if (a & FILE_ATTRIBUTE_DIRECTORY)
            {
                if (a & FILE_ATTRIBUTE_REPARSE_POINT)
                    continue;
                for (auto &r : config.rules)
                {
                    if (Within(r.root, p))
                        Scan(r, stateFolder, visitor, r.root, true);
                    else if (Within(p, r.root) && r.Directory(p))
                        Scan(r, stateFolder, visitor, p, true);
                }
            }
            else if (std::any_of(config.rules.begin(), config.rules.end(),
                                 [&](const Rule &r) { return r.Matches(p); }) &&
                     seen.insert(p).second)
                Ensure(p);
        }
        if (scanned)
            scanned->insert(seen.begin(), seen.end());
    }
    DWORD Failed() const
    {
        return (DWORD)std::count_if(ledger.begin(), ledger.end(), [](const std::pair<const Text, Entry> &it) {
            return it.second.state == L"failed";
        });
    }
    void Publish(bool checking)
    {
        DWORD active = 0;
        for (auto &it : ledger)
            if (it.second.state == L"active")
                ++active;
        Summary s;
        s.active = active;
        s.failed = Failed();
        s.checking = checking;
        s.checked = checked;
        s.problem = problem;
        s.applied = applied;
        s.revision = Now();
        const bool armed = !checking && watching && Set(profile) && !watches.empty() && problem.empty() && !s.failed;
        if (!armed) SetMonitoring(false);
        WriteSummary(root, s);
        if (armed) SetMonitoring(true);
        published = s.revision;
        dirty = false;
    }
    void CheckCancel()
    {
        if (cancelApply.exchange(false))
            throw Pause{T(L"已取消应用，已完成的规则仍然有效。保存并应用可继续。",
                          L"Application cancelled. Completed rules remain active. Save and apply to continue.")};
    }
    void Cycle(bool full)
    {
        Lock lock(root);
        if (!config.version.empty()) CheckCancel();
        if (Stopping())
            return;
        Summary status = ReadSummary(root);
        auto stamp = FileStamp(Join(root, configFilename));
        if (stamp != configStamp) full = true;
        if (full || published != status.revision)
        {
            auto rows = ReadLedger(root, [this] { return Stopping() || (!config.version.empty() && cancelApply); });
            if (Stopping()) return;
            if (!config.version.empty()) CheckCancel();
            ledger.swap(rows);
            applied = status.applied;
        }
        if (full || !firewall)
        {
            auto previousVersion = config.version;
            Config next = Load(root);
            if (next.owner.empty()) Win(ERROR_FILE_NOT_FOUND);
            config = std::move(next);
            configStamp = stamp;
            if (applied == L"paused:" + config.version)
            {
                // Old summaries stored the same marker for quota pauses and user cancellations.
                if (status.problem == L"已达到授权的路径数量。请打开配置，核对并保存后继续。" ||
                    status.problem == L"Approved path limit reached. Review the rules and save to continue.")
                {
                    // Publish the retry as pending so an interrupted rescan can resume.
                    applied.clear();
                }
                else
                {
                    cancelApply = false;
                    watching = false;
                    ClearWatches();
                    return;
                }
            }
            bool previous = watching;
            watching = config.watch && Set(profile);
            bool apply = applied != config.version;
            bool cleanup = clean.exchange(false);
            if (previous && !watching && previousVersion == config.version && !cleanup)
            {
                ClearWatches();
                problem.clear();
                Publish(false);
                return;
            }
            firewall = open ? open() : StoreFirewall(config);
            // The firewall persists independently of a portable drive or its status cache.
            const auto snapshot = firewall->Inspect(&config);
            for (const auto &path : snapshot.installed)
                if (!ledger.count(path)) Save({path, L"pending", {}, 0});
            health = firewall->Health();
            problem = health;
            checked = 0;
            Publish(true);
            Full(apply, cleanup, snapshot.verified);
            CheckCancel();
            if (apply && !Stopping() && problem.empty() && !Failed())
                applied = config.version;
            Publish(false);
        }
        else if (watching && Set(profile))
        {
            Changes(pending);
            Changes(removals);
            CheckCancel();
            if (dirty || !problem.empty())
                Publish(false);
        }
        else
        {
            pending.clear();
            removals.clear();
        }
    }
    void Loop()
    {
        notified = WatchConfigFolder(root);
        bool full = true;
        DWORD last = GetTickCount();
        HANDLE waits[] = {stop, wake, notified};
        while (!Stopping())
        {
            busy = true;
            if (full)
                requested = false;
            try
            {
                Cycle(full);
            }
            catch (const Pause &pause)
            {
                Lock lock(root);
                watching = false;
                ClearWatches();
                applied = L"paused:" + config.version;
                problem = pause.reason;
                Publish(false);
            }
            catch (const Error &e)
            {
                ClearWatches();
                problem = e.message;
                Publish(false);
            }
            busy = false;
            if (full)
                last = GetTickCount();
            // A completion consumed during Full() will not wake the next wait.
            if (rebuild || (watching && (!pending.empty() || !removals.empty())))
            {
                full = rebuild;
                rebuild = false;
                continue;
            }
            full = false;
            DWORD period = (!problem.empty() || Failed()) ? 60000 : 1800000;
            DWORD elapsed = GetTickCount() - last;
            DWORD timeout = watching ? (elapsed >= period ? 0 : period - elapsed) : INFINITE;
            DWORD w = WaitForMultipleObjectsEx(3, waits, FALSE, timeout, TRUE);
            if (w == WAIT_OBJECT_0)
                break;
            if (w == WAIT_OBJECT_0 + 2)
            {
                if (!FindNextChangeNotification(notified)) Win(GetLastError());
                full = FileStamp(Join(root, configFilename)) != configStamp;
            }
            else
                full = w != WAIT_IO_COMPLETION || rebuild;
            full = full || rebuild;
            rebuild = false;
        }
    }
    void Run()
    {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        try
        {
            Check(hr);
            Loop();
        }
        catch (const Error &e)
        {
            problem = e.message;
            try { Publish(false); } catch (const Error &) {}
        }
        catch (...)
        {
            problem = L"Protection worker failed";
            try { Publish(false); } catch (const Error &) {}
        }
        // Cancellation completion routines must run before their buffers can be freed.
        ClearWatches();
        while (outstanding)
            SleepEx(INFINITE, TRUE);
        firewall.reset();
        watching = false;
        busy = false;
        if (SUCCEEDED(hr))
            CoUninitialize();
    }
};
Worker::Worker(const Text &root, HANDLE profile, OpenPolicy open, HANDLE monitoring) : impl(new Impl(root, profile, open, monitoring))
{
}
Worker::~Worker() = default;
void Worker::Refresh(bool cleanup)
{
    if (cleanup)
        impl->clean = true;
    impl->requested = true;
    SetEvent(impl->wake);
}
void Worker::CancelApply()
{
    impl->cancelApply = true;
    SetEvent(impl->wake);
}
bool Worker::Applying() const
{
    return impl->busy;
}
unsigned Worker::Checked() const
{
    return impl->checked;
}
bool Worker::Monitoring() const
{
    return impl->monitoring;
}
bool Worker::Busy() const
{
    return impl->busy || impl->watching || impl->requested;
}
} // namespace Guard
