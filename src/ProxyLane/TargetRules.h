#pragma once

// Target address rules: one rule per line, matched against "host:port",
// "a.b.c.d:port" or "[ipv6]:port". A host may also be a CIDR block such as
// "192.168.0.0/16:*" or "[fc00::/7]:*"; CIDR rules match addresses only,
// never connections that carry a domain name.

#include <windows.h>
#include <shlwapi.h>
#include <string>
#include <stdio.h>
#include <vector>
#include "../ProxyLaneHook/structinfo.h"
#pragma comment(lib, "shlwapi.lib")

namespace TargetRules
{
	enum Problem
	{
		RULE_OK,
		RULE_MISSING_PORT,   // "*his-company.domain": keys always end in ":port".
		RULE_IPV6_BRACKETS,  // "fe80::1:443": IPv6 hosts must be written as "[fe80::1]:443".
		RULE_BAD_CIDR,       // "192.168.0.0/33:*"
		RULE_BAD_PORT,       // "*.example.com:80-90"
	};

	struct Rule
	{
		std::wstring text;   // Whole wildcard pattern for non-CIDR rules.
		bool cidr = false;
		bool ipv6 = false;
		BYTE network[16] = {};
		int prefix = 0;
		std::wstring port;   // Port wildcard for CIDR rules.
	};

	// Lines added by the "Private networks" button.
	static const wchar_t* const PrivateNetworks[] = {
		L"10.0.0.0/8:*", L"172.16.0.0/12:*", L"192.168.0.0/16:*", L"169.254.0.0/16:*",
		L"[fc00::/7]:*", L"[fe80::/10]:*",
	};

	inline bool ValidPort(const std::wstring& port)
	{
		if (port.empty()) return false;
		bool wildcard = false;
		unsigned value = 0;
		for (wchar_t c : port)
		{
			if (c == L'*' || c == L'?') { wildcard = true; continue; }
			if (c < L'0' || c > L'9') return false;
			value = value * 10 + (c - L'0');
			if (value > 65535) return false;
		}
		return wildcard || value > 0;
	}

	inline bool ParseNetwork(const std::wstring& host, bool ipv6, Rule& rule)
	{
		const size_t slash = host.find(L'/');
		if (slash == std::wstring::npos || slash == 0 || slash + 1 >= host.size() ||
			host.size() - slash - 1 > 3)
			return false;
		int prefix = 0;
		for (size_t i = slash + 1; i < host.size(); ++i)
		{
			if (host[i] < L'0' || host[i] > L'9') return false;
			prefix = prefix * 10 + (host[i] - L'0');
		}
		if (prefix > (ipv6 ? 128 : 32)) return false;
		std::string address;
		int dots = 0;
		for (size_t i = 0; i < slash; ++i)
		{
			if (host[i] > 127) return false;
			if (host[i] == L'.') ++dots;
			address += static_cast<char>(host[i]);
		}
		// inet_addr also takes short forms such as "192.168.0"; require all four parts.
		if (!ipv6 && dots != 3) return false;
		_SockAddr parsed;
		parsed.Clear();
		if (!parsed.SetIP(address.c_str()) || (ipv6 ? !parsed.IsIPv6() : !parsed.IsIPv4()))
			return false;
		rule.cidr = true;
		rule.ipv6 = ipv6;
		rule.prefix = prefix;
		if (ipv6)
			CopyMemory(rule.network, parsed.GetAddr6()->u.Byte, 16);
		else
		{
			const DWORD ip = parsed.GetdwIP();
			CopyMemory(rule.network, &ip, 4);
		}
		return true;
	}

	// Parses one trimmed, non-comment line. Rules with a problem never match,
	// so callers may keep them and still warn about them.
	inline Problem Parse(const std::wstring& line, Rule& rule)
	{
		rule = Rule();
		rule.text = line;
		std::wstring host, port;
		bool bracketed = false;
		if (!line.empty() && line[0] == L'[')
		{
			const size_t close = line.find(L']');
			if (close == std::wstring::npos) return RULE_IPV6_BRACKETS;
			host = line.substr(1, close - 1);
			if (close + 1 >= line.size()) return RULE_MISSING_PORT;
			if (line[close + 1] != L':') return RULE_BAD_PORT;
			port = line.substr(close + 2);
			bracketed = true;
		}
		else
		{
			const size_t colon = line.rfind(L':');
			if (colon == std::wstring::npos)
			{
				// Without ":" only a trailing wildcard can still cover the port.
				const wchar_t last = line.empty() ? 0 : line.back();
				return last == L'*' || last == L'?' || (last >= L'0' && last <= L'9')
					? RULE_OK : RULE_MISSING_PORT;
			}
			host = line.substr(0, colon);
			port = line.substr(colon + 1);
			if (host.find(L':') != std::wstring::npos && line[0] != L'*' && line[0] != L'?')
				return RULE_IPV6_BRACKETS;
		}
		if (port.empty()) return RULE_MISSING_PORT;
		if (!ValidPort(port)) return RULE_BAD_PORT;
		if (host.find(L'/') != std::wstring::npos)
		{
			if (!ParseNetwork(host, bracketed, rule)) return RULE_BAD_CIDR;
			rule.port = port;
		}
		return RULE_OK;
	}

	inline bool PrefixMatches(const BYTE* address, const BYTE* network, int prefix)
	{
		const int bytes = prefix / 8, bits = prefix % 8;
		if (memcmp(address, network, bytes) != 0) return false;
		if (!bits) return true;
		const BYTE mask = static_cast<BYTE>(0xff << (8 - bits));
		return (address[bytes] & mask) == (network[bytes] & mask);
	}

	// `key` is the text form used in the log: "host:port", "a.b.c.d:port" or
	// "[ipv6]:port". IPv4 CIDR rules also match IPv4-mapped IPv6 destinations.
	inline bool Matches(const Rule& rule, const std::wstring& key, const PRCClient& client)
	{
		if (!rule.cidr)
			return PathMatchSpecW(key.c_str(), rule.text.c_str()) != FALSE;
		if (client.szDomainName[0]) return false;
		wchar_t port[8];
		swprintf_s(port, L"%u", static_cast<unsigned>(client.dstAddr.GetPort()));
		if (!PathMatchSpecW(port, rule.port.c_str())) return false;
		if (rule.ipv6)
			return client.dstAddr.IsIPv6() &&
				PrefixMatches(client.dstAddr.GetAddr6()->u.Byte, rule.network, rule.prefix);
		if (!client.dstAddr.IsIPv4() && !client.dstAddr.IsIPv4Mapped()) return false;
		const DWORD ip = client.dstAddr.GetdwIP();
		return PrefixMatches(reinterpret_cast<const BYTE*>(&ip), rule.network, rule.prefix);
	}

	// A query sent straight to a resolver follows the DNS setting: with
	// remote DNS or DoH it stays on the proxy, whatever the address rules say,
	// so a rule such as "192.168.0.0/16:*" cannot send every lookup to the
	// router. Rules on domain names still apply.
	inline bool DnsSettingWins(const PRCClient& client, int dnsOption, int proxyType)
	{
		return proxyType != PROXYTYPE_NOPROXY && !client.szDomainName[0] &&
			client.dstAddr.GetPort() == 53 &&
			(dnsOption == PSI_DNSOPT_REMOTE || dnsOption == PSI_DNSOPT_DOH);
	}
}
