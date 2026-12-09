#include "stdafx.h"
#include "LogonStartup.h"
#include "AutomationOptions.h"
#include "ConfigStorage.h"
#include "Localization.h"
#include "ProxyProfileStore.h"
#include "ProfileIniSection.h"
#include "../ProxyLaneHook/DnsRedirectPolicy.h"
#include "../ProxyLaneHook/DohPolicy.h"
#include "../ProxyLaneHook/ProxyTransportPolicy.h"
#include "../ProxyLaneHook/PlatformSupport.h"
#include <atlbase.h>
#include <shellapi.h>

namespace
{
    const wchar_t RunKey[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const wchar_t ValueName[] = L"ProxyLane";
    const DWORD MaxCommand = 260;
}

LONG LogonStartup::Read(Entry& entry)
{
    entry = Entry();
    CRegKey key;
    LONG status = key.Open(HKEY_CURRENT_USER, RunKey, KEY_QUERY_VALUE);
    if (status == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS) return status;
    wchar_t command[MaxCommand + 1] = {};
    DWORD type = 0, bytes = sizeof(command);
    status = RegQueryValueExW(key, ValueName, NULL, &type, reinterpret_cast<BYTE*>(command), &bytes);
    if (status == ERROR_FILE_NOT_FOUND) return ERROR_SUCCESS;
    if (status != ERROR_SUCCESS && status != ERROR_MORE_DATA) return status;
    // Keep a malformed entry removable from the settings page.
    entry.present = true;
    if (status == ERROR_MORE_DATA || type != REG_SZ || !bytes || bytes % sizeof(wchar_t) ||
        command[bytes / sizeof(wchar_t) - 1] || (wcslen(command) + 1) * sizeof(wchar_t) != bytes)
        return ERROR_INVALID_DATA;

    int count = 0;
    LPWSTR* args = CommandLineToArgvW(command, &count);
    if (!args) return GetLastError();
    if (count && *args[0]) {
        entry.executable = args[0];
        ReadLogonProfile(count, args, entry.profile);
    }
    LocalFree(args);
    return entry.profile.IsEmpty() ? ERROR_INVALID_DATA : ERROR_SUCCESS;
}

LONG LogonStartup::Enable(const CString& executable, const CString& profile)
{
    if (executable.IsEmpty() || !ProfileIniSection::IsValidName(profile)) return ERROR_INVALID_PARAMETER;
    const CString command = L"\"" + executable + L"\" --logon-start --profile " + QuoteCommandLineArgument(profile);
    if (command.GetLength() > MaxCommand) return ERROR_FILENAME_EXCED_RANGE;
    CRegKey key;
    LONG status = key.Create(HKEY_CURRENT_USER, RunKey, NULL, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE);
    return status == ERROR_SUCCESS ? key.SetStringValue(ValueName, command) : status;
}

LONG LogonStartup::Disable()
{
    CRegKey key;
    LONG status = key.Open(HKEY_CURRENT_USER, RunKey, KEY_SET_VALUE);
    if (status == ERROR_SUCCESS) status = key.DeleteValue(ValueName);
    return status == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : status;
}

CString LogonStartup::ProfileProblem(const CString& configPath, const CString& profile)
{
    if (configPath.IsEmpty()) return Localization::Get(L"logon.unreadable");
    const DWORD attributes = GetFileAttributes(configPath);
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY))
        return Localization::Get(L"logon.unreadable");

    CIniFile ini;
    ini.SetIniFileName(configPath);
    CProxyProfileStore store(ini);
    CIniFile::Section section;
    if (!ini.ReadSection(ProfileIniSection::FromName(profile), section))
        return Localization::Get(L"logon.unreadable");
    if (section.empty()) return Localization::Get(L"logon.missing_profile");
    CfgProxyItem item;
    item.strName = profile;
    const CString transport = section[L"Transport"];
    if ((!transport.IsEmpty() && transport.CompareNoCase(L"PLAIN") && transport.CompareNoCase(L"GONC_TLS_PSK")) ||
        !store.Load(item)) return Localization::Get(L"status.invalid_config");

    ProxyChain chain;
    if (item.bChain) {
        CString key, name;
        if (!store.ResolveChain(item.chainHops, chain, key, name))
            return name.IsEmpty() ? Localization::Get(key) : Localization::Format(key, (LPCTSTR)name);
    } else if (item.pi.GetProxyType() != PROXYTYPE_NOPROXY) {
        CString port = section[L"Port"];
        port.Trim();
        if (port.IsEmpty() || port.GetLength() > 5 || port.SpanIncluding(L"0123456789") != port ||
            _wtoi(port) < 1 || _wtoi(port) > 65535) return Localization::Get(L"profile.invalid_endpoint");
        if (item.nTransportMode == PROXY_TRANSPORT_GONC_TLS_PSK) {
            if (!ProxySupportsOptionalModules()) return Localization::Get(L"profile.secure_transport_unavailable");
            if (!ProxyTransportPolicy::SupportsGoncTlsPsk(item.pi.GetProxyType())) return Localization::Get(L"profile.secure_transport_unsupported");
            const int bytes = WideCharToMultiByte(CP_UTF8, 0, item.strTransportPsk, item.strTransportPsk.GetLength(), NULL, 0, NULL, NULL);
            if (bytes <= 0 || bytes >= sizeof(item.pi.strTransportPsk.szbuf)) return Localization::Get(L"profile.psk_required");
        }
    }
    FakeIp::IPv4Pool pool;
    if (!FakeIp::Parse((LPCWSTR)item.strFakeIpRange, pool))
        return Localization::Get(L"profile.invalid_fake_ip");
    if (item.dnsOpt == PSI_DNSOPT_DOH) {
        if (!ProxySupportsOptionalModules()) return Localization::Get(L"profile.doh_unavailable");
        if (!item.bChain && item.pi.GetProxyType() == PROXYTYPE_NOPROXY) return Localization::Get(L"profile.doh_requires_proxy");
        std::vector<_SockAddr> endpoints;
        if (!DohPolicy::Parse(CStringA(item.strDohUrl.Trim()), CStringA(item.strDohBootstrap.Trim()), item.bBlockIPv6 != FALSE, endpoints))
            return Localization::Get(L"profile.invalid_doh");
    } else if (item.dnsOpt == PSI_DNSOPT_REMOTE && item.bRedirectPrivateDNS) {
        _SockAddr address;
        if (!DnsRedirectPolicy::SetPublicResolver(address, CStringA(item.strRedirectDNS.Trim())))
            return Localization::Get(L"profile.invalid_redirect_dns");
    }
    return CString();
}
