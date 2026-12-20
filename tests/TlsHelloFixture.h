#pragma once
#include <vector>
#include <string>

namespace
{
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
