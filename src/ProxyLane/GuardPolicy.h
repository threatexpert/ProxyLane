#pragma once
#include <algorithm>
#include <atlbase.h>
#include <atlstr.h>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

struct INetFwRule;
namespace Guard
{
using Text = std::wstring;
int Compare(const wchar_t *a, int na, const wchar_t *b, int nb);
struct Less
{
    bool operator()(const Text &a, const Text &b) const
    {
        return Compare(a.data(), (int)a.size(), b.data(), (int)b.size()) < 0;
    }
};
using Paths = std::set<Text, Less>;
inline bool Equal(const Text &a, const Text &b)
{
    return !Compare(a.data(), (int)a.size(), b.data(), (int)b.size());
}
extern bool chinese;
inline LPCWSTR T(LPCWSTR zh, LPCWSTR en)
{
    return chinese ? zh : en;
}
struct Error
{
    Text message;
};
void Check(HRESULT hr);
void Win(LONG error);
Text OwnImage();
Text Parent(const Text &path);
Text Join(const Text &folder, const Text &leaf);
Text StateFolder(const Text &root);
bool Within(const Text &path, const Text &base);
Text IdentityName(const Text &path);
bool Self(const Text &path);
ULONGLONG Now();
struct Rule
{
    Text group, path;
    bool recursive = false;
    std::vector<Text> parts;
    Text root, expandedPath, pathError;
    void Prepare();
    bool Matches(const Text &full) const;
    bool Directory(const Text &full) const;
    bool Files(const Text &folder) const;
};
struct Config
{
    bool watch = false;
    Text version, owner;
    std::vector<Rule> rules;
    Text GroupsFor(const Text &path) const;
};
struct Entry
{
    Text path, state, error;
    ULONGLONG missing = 0;
};
using Ledger = std::map<Text, Entry, Less>;
struct Summary
{
    DWORD active = 0, failed = 0, checked = 0;
    bool checking = false;
    ULONGLONG revision = 0;
    Text problem, applied;
};
extern const wchar_t configFilename[];
void UseOwnerToken(HANDLE process);
Text ExpandPathVariables(const Text &pattern);
Text ReadTextFile(const Text &path);
void WriteTextFile(const Text &path, const Text &value, bool durable = true);
ULONGLONG FileStamp(const Text &path);
HANDLE WatchConfigFolder(const Text &root);
Text NewId();
Summary ReadSummary(const Text &root);
void WriteSummary(const Text &root, const Summary &summary);
void InitializeStore(const Text &root);
Config Load(const Text &root, bool allowUnresolved = false);
void Commit(const Text &root, Config &config);
Ledger ReadLedger(const Text &root, const std::function<bool()> &cancel = {});
void Record(const Text &root, const Entry &entry);
void Forget(const Text &root, const Text &path);
class Lock
{
    CHandle mutex;

  public:
    explicit Lock(const Text &root);
    ~Lock();
};
struct Visitor
{
    std::function<bool()> cancelled;
    std::function<void(const Text &)> directory;
    std::function<void(const Text &)> file;
    std::function<void(const Text &, DWORD)> error;
};
void Scan(const Rule &rule, const Text &stateFolder, const Visitor &visit, const Text &start = Text(), bool early = false);
struct FirewallSnapshot
{
    Paths installed, verified;
};
class Policy
{
  public:
    virtual ~Policy()
    {
    }
    virtual FirewallSnapshot Inspect(const Config *config) { return {}; }
    virtual void FinishInspection() {}
    virtual Text Health() = 0;
    virtual void Ensure(const Text &path, const Text &groups = {}, bool createIfMissing = true) = 0;
    virtual void Remove(const Text &path) = 0;
    virtual void Verify(const Text &path) = 0;
};
void ConfigureScope(INetFwRule *rule);
HRESULT RepairScope(INetFwRule *rule);
bool CorrectScope(INetFwRule *rule);
std::unique_ptr<Policy> StoreFirewall(const Config &config);
using OpenPolicy = std::function<std::unique_ptr<Policy>()>;
class Worker
{
    struct Impl;
    std::unique_ptr<Impl> impl;

  public:
    Worker(const Text &store, HANDLE profile, OpenPolicy open = {}, HANDLE monitoring = nullptr);
    ~Worker();
    void Refresh(bool cleanup = false);
    bool Busy() const;
    bool Monitoring() const;
    void CancelApply();
    unsigned Checked() const;
    bool Applying() const;
};
struct ExtraService
{
    virtual ~ExtraService() {}
};
class Group;
using ExtraServiceFactory = std::function<std::unique_ptr<ExtraService>(const Group &, HANDLE owner, DWORD ownerPid, ULONGLONG ownerCreationTime, HANDLE done)>;
void ShowManager(HANDLE owner, const Text &root, Worker &worker, HANDLE show, HANDLE profile);
int Session(const Text &mode, DWORD pid, bool zh, const Text &root, ExtraServiceFactory extraService = {});
} // namespace Guard
