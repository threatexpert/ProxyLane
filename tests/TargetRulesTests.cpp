#include <windows.h>
#include <assert.h>
#include <string.h>
#include "TargetRules.h"

using namespace TargetRules;

static PRCClient Client(const char* ip, WORD port, const char* domain = "")
{
	PRCClient client = {};
	client.dstAddr.Clear();
	assert(client.dstAddr.SetIP(ip));
	client.dstAddr.SetPort(port);
	strcpy_s(client.szDomainName, domain);
	return client;
}

static bool Match(const wchar_t* line, const wchar_t* key, const PRCClient& client)
{
	Rule rule;
	Parse(line, rule);
	return Matches(rule, key, client);
}

static Problem Check(const wchar_t* line)
{
	Rule rule;
	return Parse(line, rule);
}

int main()
{
	// Existing wildcard rules keep their meaning.
	for (const wchar_t* line : {L"*.discord.gg:443", L"*:443", L"192.168.*:*", L"[::1]:80", L"*", L"*.example.com*",
		L"*:*", L"host.example:4?3"})
		assert(Check(line) == RULE_OK);
	const PRCClient lan = Client("192.168.0.1", 53);
	assert(Match(L"192.168.*:*", L"192.168.0.1:53", lan));
	assert(Match(L"*", L"192.168.0.1:53", lan));
	const PRCClient named = Client("198.18.0.10", 443, "www.his-company.domain");
	assert(Match(L"*his-company.domain:*", L"www.his-company.domain:443", named));

	// A rule without a port can never match "host:port".
	assert(Check(L"*his-company.domain") == RULE_MISSING_PORT);
	assert(!Match(L"*his-company.domain", L"www.his-company.domain:443", named));
	assert(Check(L"his-company.domain:") == RULE_MISSING_PORT);
	assert(Check(L"[fe80::1]") == RULE_MISSING_PORT);
	assert(Check(L"fe80::1:443") == RULE_IPV6_BRACKETS);
	assert(Check(L"[fe80::1:443") == RULE_IPV6_BRACKETS);
	assert(Check(L"*.example.com:80-90") == RULE_BAD_PORT);
	assert(Check(L"*.example.com:65536") == RULE_BAD_PORT);
	assert(Check(L"*.example.com:0") == RULE_BAD_PORT);
	assert(Check(L"[::1]x80") == RULE_BAD_PORT);

	// CIDR blocks.
	for (const wchar_t* line : {L"192.168.0.0/33:*", L"192.168.0/16:*", L"[fc00::/129]:*", L"[192.168.0.0/16]:*",
		L"fc00::/7:*", L"10.0.0.0/:*", L"/8:*", L"10.0.0.0/8x:*"})
		assert(Check(line) != RULE_OK);
	for (const wchar_t* line : PrivateNetworks)
		assert(Check(line) == RULE_OK);
	assert(Match(L"192.168.0.0/16:*", L"192.168.0.1:53", lan));
	assert(Match(L"192.168.0.0/24:53", L"192.168.0.1:53", lan));
	assert(!Match(L"192.168.0.0/24:443", L"192.168.0.1:53", lan));
	assert(Match(L"192.168.0.0/24:5?", L"192.168.0.1:53", lan));
	assert(!Match(L"192.168.1.0/24:*", L"192.168.0.1:53", lan));
	assert(Match(L"172.16.0.0/12:*", L"172.31.255.1:80", Client("172.31.255.1", 80)));
	assert(!Match(L"172.16.0.0/12:*", L"172.32.0.1:80", Client("172.32.0.1", 80)));
	assert(Match(L"0.0.0.0/0:*", L"8.8.8.8:53", Client("8.8.8.8", 53)));
	// IPv4 blocks also cover IPv4-mapped destinations from dual-stack sockets.
	assert(Match(L"10.0.0.0/8:*", L"[::ffff:10.1.2.3]:80", Client("::ffff:10.1.2.3", 80)));
	assert(Match(L"[fc00::/7]:*", L"[fd12::1]:443", Client("fd12::1", 443)));
	assert(!Match(L"[fc00::/7]:*", L"[2001:db8::1]:443", Client("2001:db8::1", 443)));
	assert(Match(L"[fe80::/10]:*", L"[fe80::1]:443", Client("fe80::1", 443)));
	assert(!Match(L"[fe80::/10]:*", L"[fec0::1]:443", Client("fec0::1", 443)));
	assert(!Match(L"[fc00::/7]:*", L"10.1.2.3:80", Client("10.1.2.3", 80)));
	// CIDR rules match addresses, never named destinations.
	assert(!Match(L"198.18.0.0/16:*", L"www.his-company.domain:443", named));

	// Queries sent straight to a resolver follow the DNS setting.
	assert(DnsSettingWins(lan, PSI_DNSOPT_REMOTE, PROXYTYPE_SOCKS5));
	assert(DnsSettingWins(lan, PSI_DNSOPT_DOH, PROXYTYPE_SOCKS5));
	assert(!DnsSettingWins(lan, PSI_DNSOPT_LOCAL, PROXYTYPE_SOCKS5));
	assert(!DnsSettingWins(lan, PSI_DNSOPT_REMOTE, PROXYTYPE_NOPROXY));
	assert(!DnsSettingWins(Client("192.168.0.1", 80), PSI_DNSOPT_REMOTE, PROXYTYPE_SOCKS5));
	assert(!DnsSettingWins(Client("192.168.0.1", 53, "ns.his-company.domain"), PSI_DNSOPT_REMOTE, PROXYTYPE_SOCKS5));
	return 0;
}
