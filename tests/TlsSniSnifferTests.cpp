#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iostream>
#include <vector>
#include "../src/ProxyLaneHook/TlsSniSniffer.h"
#include "../src/ProxyLaneHook/ProcessRegistry.h"

namespace
{
	int Fail(const char* message)
	{
		std::cerr << "TlsSniSnifferTests failed: " << message << std::endl;
		return 1;
	}
}
#include "TlsHelloFixture.h"


int TlsSniSnifferTestsMain()
{
	using namespace TlsSniSniffer;

	// 1. Valid ClientHello with uppercase + trailing dot SNI
	std::string host;
	std::vector<BYTE> hello = BuildClientHello("ChatGPT.COM.", false);
	if (ParseClientHello(hello.data(), hello.size(), host) != PARSE_FOUND || host != "chatgpt.com")
		return Fail("valid TLS ClientHello SNI extraction failed");

	// 2. Fragmented ClientHello waits for complete record before deciding
	if (ParseClientHello(hello.data(), 4, host) != PARSE_NEED_MORE)
		return Fail("4-byte prefix should request more data");
	if (ParseClientHello(hello.data(), 9, host) != PARSE_NEED_MORE)
		return Fail("9-byte prefix should request more data");
	if (ParseClientHello(hello.data(), hello.size() - 5, host) != PARSE_NEED_MORE)
		return Fail("truncated extensions should request more data to avoid missing ECH");

	// 3. ECH extension after SNI rejects override
	std::vector<BYTE> echHello = BuildClientHello("cloudflare-ech.com", true);
	if (ParseClientHello(echHello.data(), echHello.size(), host) != PARSE_ECH_PRESENT || !host.empty())
		return Fail("ECH ClientHello must not override with outer SNI");

	// 4. Non-TLS traffic fails fast
	const char* httpReq = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
	if (ParseClientHello(reinterpret_cast<const BYTE*>(httpReq), strlen(httpReq), host) != PARSE_NOT_TLS)
		return Fail("HTTP request should return PARSE_NOT_TLS");
	const char* sshBanner = "SSH-2.0-OpenSSH_9.0\r\n";
	if (ParseClientHello(reinterpret_cast<const BYTE*>(sshBanner), strlen(sshBanner), host) != PARSE_NOT_TLS)
		return Fail("SSH banner should return PARSE_NOT_TLS");

	// 5. Missing or invalid SNI (IP literal, single label, .local, no extensions)
	std::vector<BYTE> noExt = BuildClientHello("", false, true);
	if (ParseClientHello(noExt.data(), noExt.size(), host) != PARSE_NO_SNI)
		return Fail("ClientHello without extensions should return PARSE_NO_SNI");
	std::vector<BYTE> ipSni = BuildClientHello("31.13.67.33", false);
	if (ParseClientHello(ipSni.data(), ipSni.size(), host) != PARSE_NO_SNI)
		return Fail("IPv4 literal SNI should be rejected");
	std::vector<BYTE> localSni = BuildClientHello("printer.local", false);
	if (ParseClientHello(localSni.data(), localSni.size(), host) != PARSE_NO_SNI)
		return Fail(".local SNI should be rejected");
	std::vector<BYTE> bareSni = BuildClientHello("localhost", false);
	if (ParseClientHello(bareSni.data(), bareSni.size(), host) != PARSE_NO_SNI)
		return Fail("single-label SNI should be rejected");

	// 6. Five-gate ShouldSniff eligibility matrix
	PRCClient client;
	client.zero();
	client.dstAddr.SetIP("31.13.67.33");
	client.dstAddr.SetPort(443);

	ProxySettingsInfo psi = {};
	psi.nDNSOption = PSI_DNSOPT_DOH;

	ProxyInfo proxy;
	memset(&proxy, 0, sizeof(proxy));
	strcpy_s(proxy.strProxyType.szbuf, sizeof(proxy.strProxyType.szbuf), "SOCKS5");
	proxy.dohEnabled = 1;

	if (ShouldSniff(client, psi, proxy, false))
		return Fail("pre-start suspended process must not trigger SNI sniffing");
	if (!ShouldSniff(client, psi, proxy, true))
		return Fail("late-attached process with DoH + direct public IP should trigger SNI sniffing");

	psi.nDNSOption = PSI_DNSOPT_REMOTE;
	proxy.dohEnabled = 0;
	if (!ShouldSniff(client, psi, proxy, true))
		return Fail("late-attached process with Remote DNS + SOCKS5 should trigger SNI sniffing");

	psi.nDNSOption = PSI_DNSOPT_LOCAL;
	if (ShouldSniff(client, psi, proxy, true))
		return Fail("local DNS mode must not trigger SNI sniffing");

	psi.nDNSOption = PSI_DNSOPT_REMOTE;
	strcpy_s(client.szDomainName, sizeof(client.szDomainName), "chatgpt.com");
	if (ShouldSniff(client, psi, proxy, true))
		return Fail("connection with existing domain name must not trigger SNI sniffing");
	client.szDomainName[0] = '\0';

	// Private / loopback / non-public IP checks
	const char* nonPublic[] = { "127.0.0.1", "10.0.0.5", "172.16.88.36", "192.168.1.1", "100.64.0.1", "169.254.1.1", "fe80::1", "fc00::1" };
	for (size_t i = 0; i < _countof(nonPublic); ++i)
	{
		client.dstAddr.Clear();
		client.dstAddr.SetIP(nonPublic[i]);
		client.dstAddr.SetPort(443);
		if (ShouldSniff(client, psi, proxy, true))
			return Fail("non-public destination must not trigger SNI sniffing");
	}
	client.dstAddr.Clear();
	client.dstAddr.SetIP("2606:4700::1111");
	client.dstAddr.SetPort(443);
	if (!ShouldSniff(client, psi, proxy, true))
		return Fail("public IPv6 destination should trigger SNI sniffing");

	// Proxy type gates
	strcpy_s(proxy.strProxyType.szbuf, sizeof(proxy.strProxyType.szbuf), "DIRECT");
	if (ShouldSniff(client, psi, proxy, true))
		return Fail("DIRECT (NOPROXY) route must not trigger SNI sniffing");
	strcpy_s(proxy.strProxyType.szbuf, sizeof(proxy.strProxyType.szbuf), "SOCKS4");
	proxy.dohEnabled = 0;
	if (ShouldSniff(client, psi, proxy, true))
		return Fail("SOCKS4 without DoH must not trigger SNI sniffing");
	proxy.dohEnabled = 1;
	psi.nDNSOption = PSI_DNSOPT_DOH;
	if (!ShouldSniff(client, psi, proxy, true))
		return Fail("SOCKS4 with DoH should trigger SNI sniffing");

	// A name learned from TLS is not an instruction to resolve again on bypass.
	strcpy_s(client.szDomainName, "relay.example");
	for (const char* ip : {"192.0.2.10", "2001:db8::10"})
	{
		client.dstAddr.Clear();
		client.dstAddr.SetIP(ip);
		client.dstAddr.SetPort(8443);
		strcpy_s(proxy.strProxyType.szbuf, "DIRECT");
		if (ConnectByName(client, proxy, true) || !ConnectByName(client, proxy, false))
			return Fail("preserve direct IP only for a name learned from SNI");
		strcpy_s(proxy.strProxyType.szbuf, "SOCKS5");
		if (!ConnectByName(client, proxy, true))
			return Fail("remote proxy still receives the SNI name");
		client.routingFlags |= PRC_CLIENT_FLAG_DOH_RESOLVED;
		if (ConnectByName(client, proxy, true) || ConnectByName(client, proxy, false))
			return Fail("an explicit DoH address wins over either name");
		client.routingFlags = 0;
	}

	// 7. CProcessRegistry late-attached tracking and PID reuse safety
	CProcessRegistry registry;
	registry.MarkLateAttached(75240, 100000ULL);
	if (!registry.IsLateAttached(75240, 100000ULL))
		return Fail("marked late-attached process should report true");
	if (registry.IsLateAttached(75240, 200000ULL))
		return Fail("reused PID with different creationTime must not match late-attached");
	if (registry.IsLateAttached(75376, 100000ULL))
		return Fail("unmarked suspended child must not report late-attached");

	std::cout << "TLS SNI sniffer tests passed" << std::endl;
	return 0;
}
