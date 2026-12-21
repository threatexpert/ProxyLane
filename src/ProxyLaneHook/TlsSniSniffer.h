#pragma once
#include "structinfo.h"
#include <string>

namespace TlsSniSniffer
{
	const size_t MaxHelloBytes = 4096;
	const DWORD TimeoutMs = 200;

	enum ParseResult
	{
		PARSE_FOUND = 0,
		PARSE_NEED_MORE,
		PARSE_NOT_TLS,
		PARSE_ECH_PRESENT,
		PARSE_NO_SNI,
		PARSE_INVALID
	};

	inline bool IsPublicAddress(const _SockAddr& addr)
	{
		if (addr.IsAny() || addr.IsLoopback())
			return false;
		if (addr.IsIPv4() || addr.IsIPv4Mapped())
		{
			const DWORD ip = addr.GetdwIP();
			const BYTE* b = reinterpret_cast<const BYTE*>(&ip);
			// Exclude 0/8, 10/8, 100.64/10 (CGNAT), 127/8, 169.254/16,
			// 172.16/12, 192.168/16, and 224/4+ (multicast/reserved).
			if (b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224)
				return false;
			if (b[0] == 100 && (b[1] & 0xC0) == 64)
				return false;
			if (b[0] == 169 && b[1] == 254)
				return false;
			if (b[0] == 172 && (b[1] & 0xF0) == 16)
				return false;
			if (b[0] == 192 && b[1] == 168)
				return false;
			return true;
		}
		if (addr.IsIPv6())
		{
			const BYTE* b = addr.GetAddr6()->u.Byte;
			// Exclude multicast ff00::/8, link-local fe80::/10, ULA fc00::/7.
			if (b[0] == 0xff)
				return false;
			if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
				return false;
			if ((b[0] & 0xfe) == 0xfc)
				return false;
			return true;
		}
		return false;
	}

	// SNI is a routing hint. A direct rule must preserve the application's
	// selected endpoint. Genuine name-based requests (including FakeIP) keep
	// their existing resolution behavior.
	inline bool ConnectByName(PRCClient& client, ProxyInfo& proxy, bool nameFromSni)
	{
		return client.IsDNValid() && !client.HasProxyDestination() &&
			(!nameFromSni || proxy.GetProxyType() != PROXYTYPE_NOPROXY);
	}

	inline bool ShouldSniff(
		const PRCClient& client,
		const ProxySettingsInfo& settings,
		ProxyInfo& proxy,
		bool lateAttached)
	{
		if (!lateAttached)
			return false;
		if (settings.nDNSOption == PSI_DNSOPT_LOCAL)
			return false;
		if (client.szDomainName[0] != '\0')
			return false;
		if (client.HasProxyDestination())
			return false;
		if (!IsPublicAddress(client.dstAddr))
			return false;
		const int type = proxy.GetProxyType();
		if (type == PROXYTYPE_NOPROXY)
			return false;
		if (type == PROXYTYPE_SOCKS4 && !proxy.dohEnabled)
			return false;
		return true;
	}

	inline bool NormalizeValidHost(const char* raw, size_t len, std::string& out)
	{
		out.clear();
		if (!raw || len == 0)
			return false;
		// Strip a single trailing root dot if present.
		if (len > 1 && raw[len - 1] == '.')
			--len;
		if (len == 0 || len > 253 || len >= sizeof(((PRCClient*)0)->szDomainName))
			return false;

		std::string normalized;
		normalized.reserve(len);
		bool hasDot = false;
		bool allDigitsAndDots = true;
		size_t labelLen = 0;

		for (size_t i = 0; i < len; ++i)
		{
			const unsigned char c = static_cast<unsigned char>(raw[i]);
			if (c == '.')
			{
				if (labelLen == 0 || normalized[normalized.size() - 1] == '-')
					return false;
				hasDot = true;
				labelLen = 0;
				normalized.push_back('.');
				continue;
			}
			if (c >= 'A' && c <= 'Z')
			{
				allDigitsAndDots = false;
				normalized.push_back(static_cast<char>(c - 'A' + 'a'));
			}
			else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')
			{
				if (c == '-' && labelLen == 0)
					return false;
				if (c < '0' || c > '9')
					allDigitsAndDots = false;
				normalized.push_back(static_cast<char>(c));
			}
			else
			{
				return false;
			}
			++labelLen;
			if (labelLen > 63)
				return false;
		}
		if (!hasDot || labelLen == 0 || normalized[normalized.size() - 1] == '-' || allDigitsAndDots)
			return false;

		// Reject local-only suffixes.
		if (normalized.size() >= 6 &&
			normalized.compare(normalized.size() - 6, 6, ".local") == 0)
			return false;
		if (normalized.size() >= 10 &&
			normalized.compare(normalized.size() - 10, 10, ".localhost") == 0)
			return false;

		out.swap(normalized);
		return true;
	}

	inline ParseResult ParseClientHello(const BYTE* data, size_t len, std::string& sniOut)
	{
		sniOut.clear();
		if (!data || len == 0)
			return PARSE_NEED_MORE;

		// TLS Record Header: ContentType(1) + LegacyVersion(2) + Length(2)
		if (data[0] != 0x16)
			return PARSE_NOT_TLS;
		if (len >= 2 && data[1] != 0x03)
			return PARSE_NOT_TLS;
		if (len >= 3 && data[2] > 0x04)
			return PARSE_NOT_TLS;
		if (len < 5)
			return PARSE_NEED_MORE;

		const size_t recordLen = (static_cast<size_t>(data[3]) << 8) | data[4];
		if (recordLen == 0 || recordLen > 16384)
			return PARSE_NOT_TLS;
		if (len >= 6 && data[5] != 0x01)
			return PARSE_NOT_TLS;
		if (len < 9)
			return PARSE_NEED_MORE;

		const size_t handshakeLen =
			(static_cast<size_t>(data[6]) << 16) |
			(static_cast<size_t>(data[7]) << 8) |
			data[8];
		if (handshakeLen < 38 || handshakeLen > 16380)
			return PARSE_NOT_TLS;

		const size_t recordEnd = 5 + recordLen;
		const bool truncatedInBuffer = len < recordEnd;
		const size_t availEnd = truncatedInBuffer ? len : recordEnd;
		const size_t helloEnd = 9 + handshakeLen;
		if (helloEnd > recordEnd)
		{
			// ClientHello split across multiple TLS records is unsupported; avoid stalling.
			return PARSE_INVALID;
		}
		if (availEnd < helloEnd)
		{
			// Wait for the full ClientHello so an ECH extension near the end cannot be missed.
			return (recordEnd <= MaxHelloBytes) ? PARSE_NEED_MORE : PARSE_INVALID;
		}

		// ClientHello: Version(2) + Random(32)
		size_t pos = 9;
		if (pos + 34 > helloEnd)
			return PARSE_INVALID;
		if (data[pos] != 0x03)
			return PARSE_NOT_TLS;
		pos += 34;

		// SessionID: 1-byte length + bytes
		if (pos + 1 > helloEnd)
			return PARSE_INVALID;
		const size_t sessionIdLen = data[pos++];
		if (sessionIdLen > 32 || pos + sessionIdLen > helloEnd)
			return PARSE_INVALID;
		pos += sessionIdLen;

		// CipherSuites: 2-byte length + pairs
		if (pos + 2 > helloEnd)
			return PARSE_INVALID;
		const size_t cipherSuitesLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
		pos += 2;
		if (cipherSuitesLen < 2 || (cipherSuitesLen & 1) != 0 || pos + cipherSuitesLen > helloEnd)
			return PARSE_INVALID;
		pos += cipherSuitesLen;

		// CompressionMethods: 1-byte length + bytes
		if (pos + 1 > helloEnd)
			return PARSE_INVALID;
		const size_t compressionLen = data[pos++];
		if (compressionLen < 1 || pos + compressionLen > helloEnd)
			return PARSE_INVALID;
		pos += compressionLen;

		// Optional Extensions block
		if (pos == helloEnd)
			return PARSE_NO_SNI;
		if (pos + 2 > helloEnd)
			return PARSE_INVALID;
		const size_t extensionsLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
		pos += 2;
		if (pos + extensionsLen != helloEnd)
			return PARSE_INVALID;

		bool foundSni = false;
		std::string candidateHost;

		while (pos < helloEnd)
		{
			if (pos + 4 > helloEnd)
				return PARSE_INVALID;
			const unsigned int extType = (static_cast<unsigned int>(data[pos]) << 8) | data[pos + 1];
			const size_t extLen = (static_cast<size_t>(data[pos + 2]) << 8) | data[pos + 3];
			pos += 4;
			if (pos + extLen > helloEnd)
				return PARSE_INVALID;

			if (extType == 0xfe0d)
			{
				// RFC 9637 Encrypted Client Hello: outer SNI is a public cover name, not the real host.
				sniOut.clear();
				return PARSE_ECH_PRESENT;
			}
			if (extType == 0x0000 && !foundSni)
			{
				// server_name extension: 2-byte list length + entries(1-byte type + 2-byte len + bytes)
				if (extLen < 2)
					return PARSE_INVALID;
				const size_t listLen = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
				if (2 + listLen != extLen)
					return PARSE_INVALID;
				size_t entryPos = pos + 2;
				const size_t listEnd = pos + extLen;
				while (entryPos < listEnd)
				{
					if (entryPos + 3 > listEnd)
						return PARSE_INVALID;
					const BYTE nameType = data[entryPos];
					const size_t nameLen =
						(static_cast<size_t>(data[entryPos + 1]) << 8) | data[entryPos + 2];
					entryPos += 3;
					if (entryPos + nameLen > listEnd)
						return PARSE_INVALID;
					if (nameType == 0x00 && !foundSni)
					{
						if (NormalizeValidHost(
							reinterpret_cast<const char*>(data + entryPos), nameLen, candidateHost))
						{
							foundSni = true;
						}
					}
					entryPos += nameLen;
				}
			}
			pos += extLen;
		}

		if (!foundSni)
			return PARSE_NO_SNI;
		sniOut.swap(candidateHost);
		return PARSE_FOUND;
	}

	// Consume a bounded prefix exactly once. Leaving an incomplete TLS header
	// in Winsock's queue would re-arm FD_READ on the same bytes indefinitely.
	class ClientPrefix
	{
		std::string bytes;
		size_t offset = 0;
		bool eof = false;
	public:
		enum Result { Waiting, Finished, Failed };
		Result Read(SOCKET socket, bool finish, std::string& host)
		{
			host.clear();
			char block[MaxHelloBytes];
			const int count = ::recv(socket, block, static_cast<int>(MaxHelloBytes - bytes.size()), 0);
			if (count < 0)
			{
				if (WSAGetLastError() != WSAEWOULDBLOCK) return Failed;
				return finish ? Finished : Waiting;
			}
			if (!count)
			{
				eof = true;
				return Finished;
			}
			bytes.append(block, count);
			const auto result = ParseClientHello(reinterpret_cast<const BYTE*>(bytes.data()), bytes.size(), host);
			return !finish && result == PARSE_NEED_MORE && bytes.size() < MaxHelloBytes ? Waiting : Finished;
		}

		bool Pending() const { return offset < bytes.size() || eof; }
		int Replay(void* buffer, int size, int flags)
		{
			const size_t left = bytes.size() - offset;
			if (!left)
			{
				if (eof && !(flags & MSG_PEEK)) eof = false;
				return 0;
			}
			if (size <= 0) return 0;
			const size_t n = left < static_cast<size_t>(size) ? left : static_cast<size_t>(size);
			memcpy(buffer, bytes.data() + offset, n);
			if (!(flags & MSG_PEEK))
			{
				offset += n;
				if (offset == bytes.size())
				{
					std::string().swap(bytes);
					offset = 0;
				}
			}
			return static_cast<int>(n);
		}
	};
}
