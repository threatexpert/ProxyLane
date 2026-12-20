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

	void PushU16(std::vector<BYTE>& out, unsigned int value)
	{
		out.push_back(static_cast<BYTE>((value >> 8) & 0xFF));
		out.push_back(static_cast<BYTE>(value & 0xFF));
	}

	void PushU24(std::vector<BYTE>& out, unsigned int value)
	{
		out.push_back(static_cast<BYTE>((value >> 16) & 0xFF));
		out.push_back(static_cast<BYTE>((value >> 8) & 0xFF));
		out.push_back(static_cast<BYTE>(value & 0xFF));
	}

	std::vector<BYTE> BuildClientHello(const std::string& sni, bool includeEch, bool omitExtensions = false)
	{
		std::vector<BYTE> exts;
		if (!sni.empty())
		{
			// server_name extension (0x0000)
			std::vector<BYTE> sniBody;
			PushU16(sniBody, static_cast<unsigned int>(3 + sni.size()));
			sniBody.push_back(0x00); // host_name
			PushU16(sniBody, static_cast<unsigned int>(sni.size()));
			sniBody.insert(sniBody.end(), sni.begin(), sni.end());

			PushU16(exts, 0x0000);
			PushU16(exts, static_cast<unsigned int>(sniBody.size()));
			exts.insert(exts.end(), sniBody.begin(), sniBody.end());
		}
		// Include a dummy ALPN extension
		{
			PushU16(exts, 0x0010);
			PushU16(exts, 5);
			PushU16(exts, 3);
			exts.push_back(2);
			exts.push_back('h');
			exts.push_back('2');
		}
		if (includeEch)
		{
			PushU16(exts, 0xfe0d); // RFC 9637 ECH
			PushU16(exts, 4);
			exts.push_back(0);
			exts.push_back(1);
			exts.push_back(2);
			exts.push_back(3);
		}

		std::vector<BYTE> body;
		body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy_version
		for (int i = 0; i < 32; ++i) body.push_back(static_cast<BYTE>(i)); // Random
		body.push_back(0); // SessionID len
		PushU16(body, 2); // CipherSuites len
		PushU16(body, 0x1301); // TLS_AES_128_GCM_SHA256
		body.push_back(1); // CompressionMethods len
		body.push_back(0); // null compression
		if (!omitExtensions)
		{
			PushU16(body, static_cast<unsigned int>(exts.size()));
			body.insert(body.end(), exts.begin(), exts.end());
		}

		std::vector<BYTE> handshake;
		handshake.push_back(0x01); // ClientHello
		PushU24(handshake, static_cast<unsigned int>(body.size()));
		handshake.insert(handshake.end(), body.begin(), body.end());

		std::vector<BYTE> record;
		record.push_back(0x16); // Handshake
		record.push_back(0x03); record.push_back(0x01); // TLS 1.0 record layer
		PushU16(record, static_cast<unsigned int>(handshake.size()));
		record.insert(record.end(), handshake.begin(), handshake.end());
		return record;
	}
}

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
