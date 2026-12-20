#include "stdafx.h"
#include "GuardPolicy.h"
#include <netfw.h>
namespace Guard
{
namespace
{
const wchar_t group[] = L"ProxyLane.DirectGuard";
// Block direct public IPv4/IPv6 egress while keeping loopback, RFC1918 private
// networks, IPv4 link-local, and IPv6 ULA/link-local reachable so apps bound to
// a local NIC IP can reach ProxyLane's same-IP local relay.
const wchar_t scope[] =
    L"0.0.0.0-9.255.255.255,"
    L"11.0.0.0-126.255.255.255,"
    L"128.0.0.0-169.253.255.255,"
    L"169.255.0.0-172.15.255.255,"
    L"172.32.0.0-192.167.255.255,"
    L"192.169.0.0-255.255.255.255,"
    L"::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,"
    L"fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff,"
    L"fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
using StringProperty = HRESULT (STDMETHODCALLTYPE INetFwRule::*)(BSTR *);
Text Get(INetFwRule *r, StringProperty prop)
{
    CComBSTR value;
    Check((r->*prop)(&value));
    return value ? Text(value) : Text();
}
bool RemoteAddressesMatch(const Text &raw)
{
    CString addresses(raw.c_str());
    int pos = 0;
    Paths fields;
    while (pos >= 0)
    {
        CString part = addresses.Tokenize(L",", pos);
        part.Trim();
        if (!part.IsEmpty())
            fields.insert((LPCWSTR)part);
    }
    static const wchar_t *const expectedFields[] = {
        L"0.0.0.0-9.255.255.255",
        L"11.0.0.0-126.255.255.255",
        L"128.0.0.0-169.253.255.255",
        L"169.255.0.0-172.15.255.255",
        L"172.32.0.0-192.167.255.255",
        L"192.169.0.0-255.255.255.255",
        L"::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        L"fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        L"fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
    };
    if (fields.size() != _countof(expectedFields))
        return false;
    for (size_t i = 0; i < _countof(expectedFields); ++i)
        if (!fields.count(expectedFields[i]))
            return false;
    return true;
}
} // namespace
// On a live INetFwRule retrieved from Windows Firewall, every put_*() commits a
// synchronous WFP policy update via mpssvc. Only write properties that differ.
HRESULT RepairScope(INetFwRule *r)
{
    NET_FW_RULE_DIRECTION direction;
    NET_FW_ACTION action;
    long protocol, profiles;
    VARIANT_BOOL enabled;
    Check(r->get_Direction(&direction));
    Check(r->get_Protocol(&protocol));
    Check(r->get_Profiles(&profiles));
    Check(r->get_Action(&action));
    Check(r->get_Enabled(&enabled));
    HRESULT hr = S_OK;
    if (direction != NET_FW_RULE_DIR_OUT)
    {
        hr = r->put_Direction(NET_FW_RULE_DIR_OUT);
        if (FAILED(hr)) return hr;
    }
    if (protocol != NET_FW_IP_PROTOCOL_ANY)
    {
        hr = r->put_Protocol(NET_FW_IP_PROTOCOL_ANY);
        if (FAILED(hr)) return hr;
    }
    if (!RemoteAddressesMatch(Get(r, &INetFwRule::get_RemoteAddresses)))
    {
        hr = r->put_RemoteAddresses(CComBSTR(scope));
        if (FAILED(hr)) return hr;
    }
    if ((profiles & 7) != 7)
    {
        hr = r->put_Profiles(NET_FW_PROFILE2_ALL);
        if (FAILED(hr)) return hr;
    }
    if (action != NET_FW_ACTION_BLOCK)
    {
        hr = r->put_Action(NET_FW_ACTION_BLOCK);
        if (FAILED(hr)) return hr;
    }
    if (Get(r, &INetFwRule::get_LocalAddresses) != L"*")
    {
        hr = r->put_LocalAddresses(CComBSTR(L"*"));
        if (FAILED(hr)) return hr;
    }
    if (!Equal(Get(r, &INetFwRule::get_InterfaceTypes), L"All"))
    {
        hr = r->put_InterfaceTypes(CComBSTR(L"All"));
        if (FAILED(hr)) return hr;
    }
    CComVariant interfaces;
    Check(r->get_Interfaces(&interfaces));
    if (interfaces.vt != VT_EMPTY && interfaces.vt != VT_NULL)
    {
        CComVariant empty;
        hr = r->put_Interfaces(empty);
        if (FAILED(hr)) return hr;
    }
    if (!Get(r, &INetFwRule::get_ServiceName).empty())
    {
        hr = r->put_ServiceName(CComBSTR(L""));
        if (FAILED(hr)) return hr;
    }
    if (!enabled)
    {
        hr = r->put_Enabled(VARIANT_TRUE);
        if (FAILED(hr)) return hr;
    }
    return S_OK;
}
void ConfigureScope(INetFwRule *r)
{
    Check(r->put_Direction(NET_FW_RULE_DIR_OUT));
    Check(r->put_Protocol(NET_FW_IP_PROTOCOL_ANY));
    Check(r->put_RemoteAddresses(CComBSTR(scope)));
    Check(r->put_Profiles(NET_FW_PROFILE2_ALL));
    Check(r->put_Action(NET_FW_ACTION_BLOCK));
    Check(r->put_Enabled(VARIANT_TRUE));
}
bool CorrectScope(INetFwRule *r)
{
    NET_FW_RULE_DIRECTION direction;
    NET_FW_ACTION action;
    long protocol, profiles;
    VARIANT_BOOL enabled;
    Check(r->get_Enabled(&enabled));
    Check(r->get_Direction(&direction));
    Check(r->get_Action(&action));
    Check(r->get_Profiles(&profiles));
    Check(r->get_Protocol(&protocol));
    if (!enabled || direction != NET_FW_RULE_DIR_OUT || action != NET_FW_ACTION_BLOCK ||
        protocol != NET_FW_IP_PROTOCOL_ANY || (profiles & 7) != 7)
        return false;
    CComVariant interfaces;
    Check(r->get_Interfaces(&interfaces));
    return RemoteAddressesMatch(Get(r, &INetFwRule::get_RemoteAddresses)) &&
           Get(r, &INetFwRule::get_LocalAddresses) == L"*" &&
           Equal(Get(r, &INetFwRule::get_InterfaceTypes), L"All") &&
           (interfaces.vt == VT_EMPTY || interfaces.vt == VT_NULL) && Get(r, &INetFwRule::get_ServiceName).empty();
}
namespace
{
class Firewall : public Policy
{
    CComPtr<INetFwPolicy2> policy;
    CComPtr<INetFwRules> rules;
    // The ledger identity is the path hash. Group names can change independently.
    // Index grouped display names once per reconciliation, including after a restart.
    std::map<Text, Text, Less> groupedNames;
    // One-shot inspection cache active only during a Full() pass after Inspect(&config).
    std::map<Text, CComPtr<INetFwRule>, Less> pendingRepair;
    Paths knownNames;
    bool indexed = false;
    bool snapshotActive = false;
    Text owner;
    Text RuleId(const Text &path) const
    {
        return IdentityName(owner + L"\n" + path);
    }

    FirewallSnapshot Inspect(const Config *config) override
    {
        FirewallSnapshot snapshot;
        CComPtr<IUnknown> unknown;
        Check(rules->get__NewEnum(&unknown));
        CComQIPtr<IEnumVARIANT> it(unknown);
        if (!it)
            Check(E_NOINTERFACE);
        std::map<Text, Text, Less> names;
        std::map<Text, CComPtr<INetFwRule>, Less> repair;
        Paths allNames;
        for (;;)
        {
            CComVariant item;
            HRESULT hr = it->Next(1, &item, nullptr);
            if (hr == S_FALSE)
                break;
            Check(hr);
            CComQIPtr<INetFwRule> rule(item.vt == VT_DISPATCH ? item.pdispVal : nullptr);
            if (!rule)
                continue;
            Text name = Get(rule, &INetFwRule::get_Name);
            const size_t groupLen = wcslen(group);
            if (name.size() < groupLen || Compare(name.data(), (int)groupLen, group, (int)groupLen) != 0) continue;
            allNames.insert(name);
            if (name.compare(0, groupLen, group)) continue;
            if (Get(rule, &INetFwRule::get_Grouping) != group) continue;
            Text app = Get(rule, &INetFwRule::get_ApplicationName);
            if (app.empty()) continue;
            const Text id = RuleId(app);
            const Text suffix = L" · " + id.substr(wcslen(group) + 1);
            if (name != id && !(name.compare(wcslen(group), 2, L" [") == 0 && name.size() >= suffix.size() &&
                                name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0))
                continue;
            names[app] = name;
            if (!snapshot.installed.insert(app).second)
            {
                snapshot.verified.erase(app);
                repair.erase(app);
                continue;
            }
            if (!config)
                continue;
            bool verified = false;
            if (name == DisplayName(app, config->GroupsFor(app), id))
            {
                try
                {
                    if (CorrectScope(rule))
                    {
                        snapshot.verified.insert(app);
                        verified = true;
                    }
                }
                catch (const Error &)
                {
                    // Retry this path individually so one unreadable rule cannot abort the scan.
                }
            }
            if (!verified)
                repair[app] = rule;
        }
        groupedNames.swap(names);
        knownNames.swap(allNames);
        pendingRepair.swap(repair);
        indexed = true;
        snapshotActive = (config != nullptr);
        return snapshot;
    }
    void FinishInspection() override
    {
        pendingRepair.clear();
        snapshotActive = false;
    }
    CComPtr<INetFwRule> LookupOwned(const Text &path, const Text &name)
    {
        if (snapshotActive && !knownNames.count(name))
            return nullptr;
        return Owned(path, CComBSTR(name.c_str()));
    }
    Text CurrentName(const Text &path)
    {
        if (!indexed) Inspect(nullptr);
        auto at = groupedNames.find(path);
        return at == groupedNames.end() ? RuleId(path) : at->second;
    }
    Text DisplayName(const Text &path, Text groups, const Text &id)
    {
        if (groups.empty())
            return id;
        // NetFwRule forbids a vertical bar. Keep the original group text in PL.
        for (auto &ch : groups)
            if (ch == L'|') ch = L'｜';
            else if (ch < L' ') ch = L' ';
        const Text prefix = Text(group) + L" [";
        const Text suffix = L"] " + path.substr(path.find_last_of(L'\\') + 1) + L" · " + id.substr(wcslen(group) + 1);
        // MS-FASP FW_RULE.wszName must contain fewer than 10,000 UTF-16 code units.
        const size_t available = 9999 - prefix.size() - suffix.size();
        if (groups.size() > available)
        {
            size_t end = available - 1;
            if (IS_HIGH_SURROGATE(groups[end - 1]))
                --end;
            groups.resize(end);
            groups += L"…";
        }
        return prefix + groups + suffix;
    }
    CComPtr<INetFwRule> Owned(const Text &path, const CComBSTR &id)
    {
        CComPtr<INetFwRule> rule;
        auto hr = rules->Item(id, &rule);
        if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
            return rule;
        Check(hr);
        if (!rule || Get(rule, &INetFwRule::get_Grouping) != group ||
            !Equal(Get(rule, &INetFwRule::get_ApplicationName), path))
            throw Error{T(L"同名规则的归属冲突", L"Firewall rule ownership conflict")};
        return rule;
    }

  public:
    explicit Firewall(const Text &owner) : owner(owner)
    {
        Check(policy.CoCreateInstance(__uuidof(NetFwPolicy2)));
        Check(policy->get_Rules(&rules));
    }
    Text Health() override
    {
        long profiles;
        Check(policy->get_CurrentProfileTypes(&profiles));
        for (int mask : {1, 2, 4})
            if (profiles & mask)
            {
                VARIANT_BOOL enabled;
                Check(policy->get_FirewallEnabled(static_cast<NET_FW_PROFILE_TYPE2>(mask), &enabled));
                if (!enabled)
                    return T(L"当前网络的防火墙未开启", L"Firewall disabled for an active profile");
            }
        NET_FW_MODIFY_STATE state;
        Check(policy->get_LocalPolicyModifyState(&state));
        return state == NET_FW_MODIFY_STATE_OK ? L""
                                               : T(L"系统策略限制本地规则", L"System policy restricts local rules");
    }
    void Verify(const Text &path) override
    {
        auto r = Owned(path, CComBSTR(CurrentName(path).c_str()));
        if (!r || !CorrectScope(r))
            throw Error{T(L"规则缺失、已禁用或范围有变化", L"Rule missing, disabled or changed")};
    }
    void Ensure(const Text &path, const Text &groups, bool createIfMissing) override
    {
        Text current = CurrentName(path);
        Text target = DisplayName(path, groups, RuleId(path));
        CComBSTR id(target.c_str());
        for (int attempt = 0; attempt < 2; ++attempt)
        {
            CComPtr<INetFwRule> r;
            bool fromCache = false;
            if (attempt == 0 && snapshotActive)
            {
                auto cached = pendingRepair.find(path);
                if (cached != pendingRepair.end())
                {
                    r = cached->second;
                    pendingRepair.erase(cached);
                    fromCache = true;
                }
            }
            if (!r)
                r = attempt == 0 ? LookupOwned(path, current) : Owned(path, CComBSTR(current.c_str()));
            bool add = !r;
            if (add && !createIfMissing)
                return;
            if (current != target)
            {
                // A name-only update leaves the existing outbound block in force.
                auto existing = attempt == 0 ? LookupOwned(path, target) : Owned(path, id);
                if (existing && r && !Equal(current, target))
                    throw Error{T(L"存在重复的防护规则", L"Duplicate protection rules")};
                if (!r && existing)
                {
                    r = existing;
                    add = false;
                    fromCache = false;
                }
                if (r)
                {
                    const HRESULT hr = r->put_Name(id);
                    if (fromCache && FAILED(hr))
                    {
                        knownNames.erase(current);
                        continue;
                    }
                    Check(hr);
                    knownNames.erase(current);
                    knownNames.insert(target);
                    if (groups.empty()) groupedNames.erase(path);
                    else groupedNames[path] = target;
                }
            }
            if (add)
            {
                Check(r.CoCreateInstance(__uuidof(NetFwRule)));
                Check(r->put_Name(id));
                Check(r->put_Grouping(CComBSTR(group)));
                Check(r->put_Description(CComBSTR((L"ProxyLane direct connection protection: " + path).c_str())));
                Check(r->put_ApplicationName(CComBSTR(path.c_str())));
                ConfigureScope(r);
                try
                {
                    Check(rules->Add(r));
                }
                catch (const Error &error)
                {
                    throw Error{Text(T(L"写入出站阻止规则失败：", L"Could not add outbound block rule: ")) + error.message};
                }
            }
            else
            {
                const HRESULT hr = RepairScope(r);
                if (fromCache && FAILED(hr))
                {
                    knownNames.erase(current);
                    knownNames.erase(target);
                    continue;
                }
                Check(hr);
            }
            knownNames.insert(target);
            if (groups.empty()) groupedNames.erase(path);
            else groupedNames[path] = target;
            if (!CorrectScope(r))
                throw Error{T(L"规则缺失、已禁用或范围有变化", L"Rule missing, disabled or changed")};
            return;
        }
    }
    void Remove(const Text &path) override
    {
        const Text current = CurrentName(path);
        pendingRepair.erase(path);
        if (LookupOwned(path, current))
            Check(rules->Remove(CComBSTR(current.c_str())));
        knownNames.erase(current);
        groupedNames.erase(path);
    }
};
} // namespace
std::unique_ptr<Policy> StoreFirewall(const Config &c)
{
    return std::unique_ptr<Policy>(new Firewall(c.owner));
}
} // namespace Guard
