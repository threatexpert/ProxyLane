#pragma once
#include <atomic>


#include "structinfo.h"
#include "HookFailureDiagnostics.h"
#include "TSSTL.h"
#include "PRCPipeClient.h"
#include "DnsRedirectPolicy.h"
#include "DohPolicy.h"
#include "HookDispatch.h"
#include "DetourHooks.h"
#include "UdpBlockLogLimiter.h"

using namespace std;

typedef enum
{
	HOOKMODULE_WS2_32 = 0,
	HOOKMODULE_KERNEL32,
	HOOKMODULE_ADVAPI32,
	HOOKMODULE_LIBRARYLOADER,
	HOOKMODULE_IPHLPAPI,
	HOOKMODULE_COUNT
}eHOOKMODUDLE;

//getaddrinfo
typedef enum
{
	HOOKAPI_connect = 0,
	HOOKAPI_WSAConnect,
	HOOKAPI_gethostbyname,
	HOOKAPI_WSAAsyncGetHostByName,
	HOOKAPI_getaddrinfo,
	HOOKAPI_getpeername,
	HOOKAPI_closesocket,
	HOOKAPI_sendto,
	HOOKAPI_WSASendTo,
	HOOKAPI_WSAIoctl,
	HOOKAPI_GetAddrInfoExW,
	HOOKAPI_GetAddrInfoW,

	//kernel32
	HOOKAPI_CreateProcessInternalW,
	HOOKAPI_CreateProcessWithLogonW,
	HOOKAPI_CreateProcessW,

	HOOKAPI_IcmpSendEcho,
	HOOKAPI_IcmpSendEcho2,
	HOOKAPI_IcmpSendEcho2Ex,
	HOOKAPI_Icmp6SendEcho2,
	HOOKAPI_LoadLibraryExW,
	HOOKAPI_send,
	HOOKAPI_WSASend,
	HOOKAPI_COUNT
}eHOOKFUN; 

enum HookDecision
{
	HOOK_BYPASS = 0,
	HOOK_REDIRECTED,
	HOOK_FAILED
};


class CGlobalProxy;

class CAsyncSocketExLayer;

// GetHostent is inline below and must bypass our DNS hook as well.
hostent* WSAAPI Bypass_gethostbyname(const char* name);

class CHookWinsock
{

	

	//hook info struct
	typedef DetourHookBinding HOOKSTRUCT;

	//

	typedef struct  
	{
		char name[MAX_PATH];

		operator char*() 
		{ 
			return &name[0];
		}

		char * operator =(const char *lpsz)
		{
			int i=0;

			while(i<sizeof(name)-1 && lpsz[i])
			{
				name[i] = lpsz[i];
				i++;
			}
			name[i] = '\0';
			return name;
		}
	}MODULENAME;


	//CDummyDNS start

	//将进程的dns请求拦截下来， 记下请求解析的域名，然后返回一个特制的ip，
	//如果这个特制的ip出现在之后的connect动作， 则在之后的代理会用原请求解析的域名去解析并连接
	class CDummyDNS
	{
		static const DWORD LastAddressId = 0xfffe;

	public:
		typedef struct
		{
			DWORD dummyIP;
			IN6_ADDR dummyIPv6;
			char szHost[256];
		}INFO;

		CDummyDNS() : m_ipv4Pool(FakeIp::DefaultPool), m_addressId(0), m_DummyHandle(0x520307) {}

		~CDummyDNS()
		{

		}

		void SetIPv4Pool(FakeIp::IPv4Pool pool) { m_ipv4Pool = pool; }

		BOOL IsDummyIP(DWORD dwip)
		{
			return m_ipv4Pool.Contains(ntohl(dwip));
		}

		BOOL IsDummyIPv6(const IN6_ADDR *address)
		{
			return address && address->u.Byte[0] == 0xfd &&
				address->u.Byte[1] == 0xff;
		}

		HANDLE GetDummyHandle(const char* name, char* buf, int buflen)
		{
			if(m_DummyHandle > 0xffff0000)
				m_DummyHandle = 0x520307;

			DWORD dummyip = GetDummyIP(name);
			if (!dummyip)
			{
				WSASetLastError(WSAENOBUFS);
				return NULL;
			}
			const hostent *entry = GetHostent(dummyip);
			if (!entry)
				return NULL;
			buflen = min(sizeof(hostent), buflen);
			memcpy(buf, entry, buflen);
#pragma warning(push)
#pragma warning(disable : 4312)
			return (HANDLE)m_DummyHandle++;
#pragma warning(pop)
		}

		DWORD GetDummyIP(const char *host, IN6_ADDR *ipv6 = NULL)
		{
			CTSList<INFO>::critical lock = m_ls;
			for (auto it = m_ls.begin(); it != m_ls.end(); ++it)
			{
				if (_stricmp(host, it->szHost) == 0)
				{
					if (ipv6)
						*ipv6 = it->dummyIPv6;
					return it->dummyIP;
				}
			}

			// Stop before the broadcast address. Cached entries keep their original address.
			if (m_addressId >= LastAddressId ||
				m_addressId >= m_ipv4Pool.hostMask - FakeIp::FirstHostOffset)
				return 0;

			const DWORD addressId = m_addressId + 1;
			const DWORD ipv4Offset = FakeIp::FirstHostOffset + m_addressId;
			INFO info = {};
			info.dummyIP = htonl(m_ipv4Pool.network | ipv4Offset);
			info.dummyIPv6.u.Byte[0] = 0xfd;
			info.dummyIPv6.u.Byte[1] = 0xff;
			// Keep the existing IPv6 encoding independent of the IPv4 pool.
			const DWORD ipv6Tail = htonl(0x7fff0000 | addressId);
			CopyMemory(&info.dummyIPv6.u.Byte[12], &ipv6Tail, sizeof(ipv6Tail));
			strncpy(info.szHost, host, sizeof(info.szHost) - 1);

			m_ls.push_front(info);
			m_addressId = addressId;
			if (ipv6)
				*ipv6 = info.dummyIPv6;
			return info.dummyIP;
		}

		BOOL GetHostByIP(DWORD dummyip, char *lpbuf, int bufsize)
		{
			CTSList<INFO>::critical lc = m_ls;
			for(list<INFO>::iterator it=m_ls.begin(); it!=m_ls.end(); it++)
			{
				if((*it).dummyIP == dummyip)
				{
					strncpy(lpbuf, (*it).szHost, bufsize);
					return TRUE;
				}
			}
			return FALSE;
		};

		BOOL GetHostByIPv6(const IN6_ADDR *address, char *lpbuf, int bufsize)
		{
			if (!address || !lpbuf || bufsize <= 0)
				return FALSE;
			CTSList<INFO>::critical lc = m_ls;
			for(list<INFO>::iterator it=m_ls.begin(); it!=m_ls.end(); it++)
			{
				if (IN6_ARE_ADDR_EQUAL(&it->dummyIPv6, address))
				{
					strncpy(lpbuf, it->szHost, bufsize - 1);
					lpbuf[bufsize - 1] = '\0';
					return TRUE;
				}
			}
			return FALSE;
		}

		hostent *GetHostent(DWORD nIP)
		{
			hostent *p = Bypass_gethostbyname("127.0.0.1");
			//????
			if (p)
			{
				*(DWORD*)p->h_addr_list[0] = nIP;
			}
			return p;
			//m_ht = *p;
			//*(DWORD*)(m_ht.h_addr_list[0]) = nIP;
			//return &m_ht;
		};

	private:

		FakeIp::IPv4Pool m_ipv4Pool;
		DWORD m_addressId;
		DWORD m_DummyHandle;
		CTSList<INFO> m_ls;
	};//CDummyDNS end

	class CHackedSocket
	{
	public:
		CHackedSocket(CHookWinsock *pHW)
		{
			m_pHW = pHW;
			m_nextSocketGeneration = 0;
		}
		~CHackedSocket()
		{

		}

		typedef PRCClient CONNINFO;
		struct SOCKETGEN
		{
			SOCKET s;
			int sType;
			ULONGLONG generation;
			bool pendingPeerUpdate;
		};
		struct UDP_PAYLOAD_LIMIT
		{
			SOCKET s;
			ULONGLONG generation;
			_SockAddr destination;
			_SockAddr relay;
			char domain[256];
			size_t maxPayload;
			BOOL connected;
		};

		ULONGLONG GetSocketGeneration(SOCKET s, int sType)
		{
			CTSList<SOCKETGEN>::critical lc = m_socketGenerations;
			for (CTSList<SOCKETGEN>::iterator it = m_socketGenerations.begin();
				it != m_socketGenerations.end(); ++it)
			{
				if (it->s == s && it->sType == sType)
					return it->generation;
			}
			SOCKETGEN item = {};
			item.s = s;
			item.sType = sType;
			item.generation = ++m_nextSocketGeneration;
			if (!item.generation)
				item.generation = ++m_nextSocketGeneration;
			m_socketGenerations.push_back(item);
			return item.generation;
		}

		bool HasUdpGeneration(SOCKET s, bool pendingOnly = false)
		{
			CTSList<SOCKETGEN>::critical lock = m_socketGenerations;
			for (const auto& item : m_socketGenerations)
				if (item.s == s && item.sType == SOCK_DGRAM) return !pendingOnly || item.pendingPeerUpdate;
			return false;
		}

		bool NeedsPeerUpdate(SOCKET s)
		{
			return m_pendingPeers.load(std::memory_order_relaxed) && HasUdpGeneration(s, true);
		}

		void SetPeerUpdatePending(const PRCClient& client, bool pending)
		{
			CTSList<SOCKETGEN>::critical lock = m_socketGenerations;
			for (auto& item : m_socketGenerations)
			{
				if (item.s != client.s || item.generation != client.socketGeneration) continue;
				if (item.pendingPeerUpdate != pending)
				{
					item.pendingPeerUpdate = pending;
					m_pendingPeers.fetch_add(pending ? 1 : -1, std::memory_order_relaxed);
				}
				break;
			}
		}

		void push(CONNINFO *pCI)
		{
			CTSList<CONNINFO>::critical lc = m_ls;
			for (CTSList<CONNINFO>::iterator it = m_ls.begin(); it != m_ls.end(); ++it)
			{
				if (it->s == pCI->s && it->sType == pCI->sType &&
					it->srcAddr.GetPort() == pCI->srcAddr.GetPort() &&
					it->dstAddr == pCI->dstAddr &&
					_stricmp(it->szDomainName, pCI->szDomainName) == 0)
				{
					*it = *pCI;
					return;
				}
			}
			m_ls.push_front(*pCI);
		}

		int remove(SOCKET s, CONNINFO *removedInfo = NULL)
		{
			int nCount = 0;
			{
				CTSList<CONNINFO>::critical lc = m_ls;
				for(CTSList<CONNINFO>::iterator it=m_ls.begin(); it!=m_ls.end();)
				{
					if(it->s == s)
					{
						if (!nCount && removedInfo)
							*removedInfo = *it;
						m_ls.erase(it++);
						nCount++;
					}else
					{
						it++;
					}
				}
			}
			{
				CTSList<SOCKETGEN>::critical lc = m_socketGenerations;
				for (CTSList<SOCKETGEN>::iterator it = m_socketGenerations.begin();
					it != m_socketGenerations.end(); )
				{
					if (it->s == s)
					{
						if (it->pendingPeerUpdate) m_pendingPeers.fetch_sub(1, std::memory_order_relaxed);
						m_socketGenerations.erase(it++);
					}
					else
						++it;
				}
			}
			{
				CTSList<UDP_PAYLOAD_LIMIT>::critical lc = m_udpPayloadLimits;
				for (CTSList<UDP_PAYLOAD_LIMIT>::iterator it = m_udpPayloadLimits.begin();
					it != m_udpPayloadLimits.end(); )
				{
					if (it->s == s)
						m_udpPayloadLimits.erase(it++);
					else
						++it;
				}
			}
			return nCount;
		}

		void SetUDPMaxPayload(CONNINFO *pCI, size_t maxPayload)
		{
			if (!pCI || pCI->sType != SOCK_DGRAM)
				return;
			CTSList<UDP_PAYLOAD_LIMIT>::critical lc = m_udpPayloadLimits;
			for (CTSList<UDP_PAYLOAD_LIMIT>::iterator it = m_udpPayloadLimits.begin();
				it != m_udpPayloadLimits.end(); ++it)
			{
				if (it->s == pCI->s && it->generation == pCI->socketGeneration &&
					it->destination == pCI->dstAddr &&
					_stricmp(it->domain, pCI->szDomainName) == 0)
				{
					it->maxPayload = maxPayload;
					it->relay = pCI->udpAddr;
					return;
				}
			}
			UDP_PAYLOAD_LIMIT item;
			ZeroMemory(&item, sizeof(item));
			item.s = (SOCKET)pCI->s;
			item.generation = pCI->socketGeneration;
			item.destination = pCI->dstAddr;
			item.relay = pCI->udpAddr;
			strncpy(item.domain, pCI->szDomainName, sizeof(item.domain) - 1);
			item.maxPayload = maxPayload;
			item.connected = FALSE;
			m_udpPayloadLimits.push_front(item);
		}

		BOOL GetUDPMaxPayload(CONNINFO *pCI, size_t *maxPayload)
		{
			if (!pCI || !maxPayload)
				return FALSE;
			CTSList<UDP_PAYLOAD_LIMIT>::critical lc = m_udpPayloadLimits;
			for (CTSList<UDP_PAYLOAD_LIMIT>::iterator it = m_udpPayloadLimits.begin();
				it != m_udpPayloadLimits.end(); ++it)
			{
				if (it->s == pCI->s && it->generation == pCI->socketGeneration &&
					it->destination == pCI->dstAddr &&
					_stricmp(it->domain, pCI->szDomainName) == 0)
				{
					*maxPayload = it->maxPayload;
					return TRUE;
				}
			}
			return FALSE;
		}

		void SetConnectedUdpPeer(SOCKET s, const _SockAddr& peer)
		{
			CTSList<UDP_PAYLOAD_LIMIT>::critical lock = m_udpPayloadLimits;
			for (auto& route : m_udpPayloadLimits)
				if (route.s == s) route.connected = (route.relay == peer);
		}

		BOOL GetConnectedUDPMaxPayload(SOCKET s, size_t *maxPayload)
		{
			if (!maxPayload)
				return FALSE;
			CTSList<UDP_PAYLOAD_LIMIT>::critical lc = m_udpPayloadLimits;
			for (CTSList<UDP_PAYLOAD_LIMIT>::iterator it = m_udpPayloadLimits.begin();
				it != m_udpPayloadLimits.end(); ++it)
			{
				if (it->s == s && it->connected)
				{
					*maxPayload = it->maxPayload;
					return TRUE;
				}
			}
			return FALSE;
		}

		BOOL GetInfo(SOCKET s, CONNINFO *pCI)
		{
			CTSList<CONNINFO>::critical lc = m_ls;

			for(CTSList<CONNINFO>::iterator it=m_ls.begin(); it!=m_ls.end(); it++)
			{
				if(it->s == s)
				{
					*pCI = *it;
					return TRUE;
				}
			}
			return FALSE;
		}

		HookDecision CanHackIt(const LPPRCClient pCI, CPRCPipeClient& pipeClient,
			LPProxyInfo proxyInfo = NULL)
		{
			ProxyInfo pi;
			if (!pipeClient.PRCGetProxyInfo((LPPRCClient)pCI, &pi))
				return HOOK_FAILED;
			if (proxyInfo)
				*proxyInfo = pi;
            if (m_pHW->IsDohDnsDestination(pCI->dstAddr)) {
                if (pi.GetProxyType() != PROXYTYPE_NOPROXY) return HOOK_REDIRECTED;
                if (m_pHW->IsDummyIPv4Destination(pCI->dstAddr)) {
                    WSASetLastError(WSAEHOSTUNREACH);
                    return HOOK_FAILED;
                }
                return HOOK_BYPASS;
            }

			// Remote-DNS mode intentionally overrides the general LAN bypass for
			// private :53 endpoints.  PRC keeps the original address for identity
			// and substitutes only the upstream destination.
			if (DnsRedirectPolicy::ShouldRedirect(*pCI, m_pHW->m_psi, pi))
				return HOOK_REDIRECTED;
			if (pCI->IsFakeIpDns() && !pCI->IsDNValid())
			{
				WSASetLastError(WSAEHOSTUNREACH);
				return HOOK_FAILED;
			}

			if (pCI->IsDNValid())
				return HOOK_REDIRECTED;
			if (pCI->dstAddr.IsIPv6())
				return HOOK_REDIRECTED;

			//如果程序要访问本地局域网络，但是代理服务器是公网的，则不劫持这个socket
			in_addr dstaddr;
			in_addr proxyaddr;

			dstaddr.s_addr = pCI->dstAddr.GetdwIP();
			proxyaddr.s_addr = inet_addr(pi.strProxyHost);

			if (!dstaddr.s_addr || dstaddr.s_addr == INADDR_NONE)
				return HOOK_BYPASS;
			if (!proxyaddr.s_addr || proxyaddr.s_addr == INADDR_NONE)
				return HOOK_REDIRECTED;

			if (m_pHW->m_psi.bHookLanIP)
				return HOOK_REDIRECTED;

			if (dstaddr.s_net == 127)
			{
				if (proxyaddr.s_net != 127)
				{
					return HOOK_BYPASS;
				}
			}else if (dstaddr.s_net == 192 && dstaddr.s_host == 168)
			{
				if (proxyaddr.s_net != dstaddr.s_net || proxyaddr.s_host != dstaddr.s_host || proxyaddr.s_lh != dstaddr.s_lh)
				{
					return HOOK_BYPASS;
				}
			}else if (dstaddr.s_net == 172 && dstaddr.s_host >= 16 && dstaddr.s_host <= 131)
			{
				if (proxyaddr.s_net != dstaddr.s_net || proxyaddr.s_host != dstaddr.s_host || proxyaddr.s_lh != dstaddr.s_lh)
				{
					return HOOK_BYPASS;
				}
			}else if (dstaddr.s_net == 10)
			{
				if (proxyaddr.s_net != dstaddr.s_net || proxyaddr.s_host != dstaddr.s_host || proxyaddr.s_lh != dstaddr.s_lh)
				{
					return HOOK_BYPASS;
				}
			}

			return HOOK_REDIRECTED;
		}

		BOOL IsUDPReqHacked(const CONNINFO *pCI)
		{
			CTSList<CONNINFO>::critical lc = m_ls;

			//链中记录着所有劫持过的udp包的客户端信息
			for (CTSList<CONNINFO>::iterator it=m_ls.begin(); it!=m_ls.end(); it++)
			{
				if(it->s == pCI->s && it->sType == SOCK_DGRAM)
				{
					//判断原地址是否一致
					if ( it->srcAddr.GetPort() != ((LPPRCClient)pCI)->srcAddr.GetPort()
						|| (!it->srcAddr.IsAny() && !it->srcAddr.SameAddress(((LPPRCClient)pCI)->srcAddr))
						)
						continue;//当前节点信息不一致， 但不能确定没劫持过这个socket， 继续查找其他节点

					// Each destination has a stable local PRC route. This lets the
					// application send raw payloads while the PRC still knows which
					// SOCKS5 destination header to add.
					if (((LPPRCClient)pCI)->IsDNValid())
					{
						if (!it->IsDNValid())
							continue;
						if (_stricmp(it->szDomainName, ((LPPRCClient)pCI)->szDomainName) != 0 ||
							it->dstAddr.GetPort() != ((LPPRCClient)pCI)->dstAddr.GetPort())
							continue;
					}
					else
					{
						if (it->IsDNValid() ||
							!(it->dstAddr == ((LPPRCClient)pCI)->dstAddr))
							continue;
					}

					((LPPRCClient)pCI)->udpAddr = it->udpAddr;

					return TRUE;
				}
			}
			return FALSE;
		}

		BOOL IsUDPRouteAddress(SOCKET s, _SockAddr *destination)
		{
			if (!destination ||
				(destination->sa_family != AF_INET && destination->sa_family != AF_INET6))
				return FALSE;

			CTSList<CONNINFO>::critical lc = m_ls;
			for (CTSList<CONNINFO>::iterator it = m_ls.begin();
				it != m_ls.end(); ++it)
			{
				if (it->s != s || it->sType != SOCK_DGRAM ||
					it->udpAddr.GetPort() != destination->GetPort())
					continue;

				if (it->udpAddr.SameAddress(*destination) ||
					(it->udpAddr.IsAny() && destination->IsLoopback()))
					return TRUE;
			}
			return FALSE;
		}

		//在接收后 代替 源地址
		//dwIP、Port是udp包头中的地址信息
		//如果来自PRC的包， 则要把源地址代替为dwIP、Port
		BOOL ReplaceAddr(SOCKET s, _SockAddr* from, DWORD dwIP, WORD Port)
		{
			_SockAddr srcAddr;
			int srcaddrlen = sizeof(_SockAddr);
			//查询该socket绑定的地址
			if(getsockname(s, &srcAddr, &srcaddrlen) == SOCKET_ERROR)
			{
				return FALSE;
			}

			CTSList<CONNINFO>::critical lc = m_ls;

			for (CTSList<CONNINFO>::iterator it=m_ls.begin(); it!=m_ls.end(); it++)
			{
				if(it->s == s)
				{
					if (it->srcAddr.GetPort() != srcAddr.GetPort()
						|| (!it->srcAddr.IsAny() && !it->srcAddr.SameAddress(srcAddr))
						)
						continue;

					//确定包是来自PRC的（udpAddr是本地udp代理的地址）
					if (from->GetPort() != it->udpAddr.GetPort()
						|| (!it->udpAddr.IsAny() && !it->udpAddr.SameAddress(*from))
						)
					{
						continue;
					}

					//判断客户端发包时的目的地址是域名还是IP
					if (it->IsDNValid())
					{
						//域名
						//把地址代替为 dummyIP!
						from->SetIPLong(it->dstAddr.GetdwIP());
						from->SetPort(ntohs(Port));
						return TRUE;
					}else
					{
						//IP
						//将udp包头的IP信息代替进去
						from->SetIPLong(dwIP);
						from->SetPort(ntohs(Port));
						return TRUE;
					}

				}
			}

			//包不是来自PRC？？

			return FALSE;
		}



	private:
		CTSList<CONNINFO> m_ls;
		CTSList<SOCKETGEN> m_socketGenerations;
		CTSList<UDP_PAYLOAD_LIMIT> m_udpPayloadLimits;
		ULONGLONG m_nextSocketGeneration;
		std::atomic<int> m_pendingPeers{0};
		CHookWinsock *m_pHW;

	};



public:
	CHookWinsock(void);
	~CHookWinsock(void);

	CString GetLastError();

	BOOL IsHookEnabled();
	BOOL EnableHook();
	BOOL DisableHook();

	BOOL SetPRCPipeName(LPCSTR lpszPipeName);
	// Reuse installed hooks; only switch the service endpoint after validation.
	BOOL RebindPRC(LPCSTR lpszPipeName);
	CString GetPRCPipeName();
	HRESULT BuildShellLaunch(LPCWSTR file, LPCWSTR args, LPCWSTR directory, LPCWSTR verb,
		int show, std::wstring& helper, std::wstring& command);
	void LogShellLaunchFailure(LPCWSTR file, HRESULT error);
	bool IsShellHelper(LPCWSTR application, LPCWSTR command, LPCWSTR directory);




	BOOL HookWinsock();

	BOOL ApplyHooks(bool attach);
	BOOL SetHookFailure(DWORD error, const char* stage, const char* module, const char* api);
	BOOL ReportHookFailure(CPRCPipeClient* client);
	BOOL HookAPI(eHOOKMODUDLE ehm, eHOOKFUN ehf, char *exportfunc, LPVOID myfuncaddr, PVOID* original);

	BOOL IsHostNameReserved(const char *name);

	//负责dns的几个API
	hostent* WSAAPI inhook_gethostbyname(const char* name);

	HANDLE WSAAPI inhook_WSAAsyncGetHostByName(HWND hWnd, unsigned int wMsg, const char* name, char* buf, int buflen);

	int WSAAPI inhook_getaddrinfo(IN const char FAR * nodename, IN const char FAR * servname, IN const struct addrinfo FAR * hints, OUT struct addrinfo FAR * FAR * res);

	//负责建立连接的API
	int WSAAPI inhook_connect(SOCKET s, const struct sockaddr FAR * name, int namelen);

	int WSAAPI inhook_WSAConnect(SOCKET s, const struct sockaddr* name, int namelen, LPWSABUF lpCallerData, LPWSABUF lpCalleeData, LPQOS lpSQOS, LPQOS lpGQOS);

	//处理拦截下来的连接
	HookDecision HackConnect(SOCKET s, _SockAddr &addrname);
	void SyncUdpPeer(SOCKET s);
	void ReadUdpPeer(PRCClient& client, _SockAddr& peer);

	//
	BOOL HackDNS(const char *name);

	int WSAAPI inhook_getpeername(SOCKET s, struct sockaddr* name, int* namelen);

	int WSAAPI inhook_closesocket(SOCKET s);

	int WSAAPI inhook_sendto(SOCKET s, const char* buf, int len, int flags, const struct sockaddr* to, int tolen);

	void NotifyQuicUdp();
	void NotifyConnectedQuicUdp(SOCKET s);
	int WSAAPI inhook_WSASendTo(
		SOCKET s,
		LPWSABUF lpBuffers,
		DWORD dwBufferCount,
		LPDWORD lpNumberOfBytesSent,
		DWORD dwFlags,
		const struct sockaddr* lpTo,
		int iToLen,
		LPWSAOVERLAPPED lpOverlapped,
		LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
		);

	HookDecision HackSendTo(SOCKET s, _SockAddr &addrname, LPPRCClient lpC,
		size_t *maxPayload = NULL);

	int
		WSAAPI
		inhook_WSAIoctl(
		SOCKET s,
		DWORD dwIoControlCode,
		LPVOID lpvInBuffer,
		DWORD cbInBuffer,
		LPVOID lpvOutBuffer,
		DWORD cbOutBuffer,
		LPDWORD lpcbBytesReturned,
		LPWSAOVERLAPPED lpOverlapped,
		LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine
		);

	BOOL PASCAL inhook_ConnectEx(
		SOCKET s,
		const struct sockaddr *name,
		int namelen,
		PVOID lpSendBuffer,
		DWORD dwSendDataLength,
		LPDWORD lpdwBytesSent,
		LPOVERLAPPED lpOverlapped
		);
	INT PASCAL inhook_WSASendMsg(SOCKET s, LPWSAMSG lpMsg, DWORD dwFlags,
		LPDWORD lpNumberOfBytesSent, LPWSAOVERLAPPED lpOverlapped,
		LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

		INT
			WSAAPI
			inhook_GetAddrInfoExW(
			PCWSTR          pName,
			PCWSTR          pServiceName,
			DWORD           dwNameSpace,
			LPGUID          lpNspId,
			const ADDRINFOEXW *hints,
			PADDRINFOEXW *  ppResult,
		struct timeval *timeout,
			LPOVERLAPPED    lpOverlapped,
			LPLOOKUPSERVICE_COMPLETION_ROUTINE  lpCompletionRoutine,
			LPHANDLE        lpHandle
			);

		int WSAAPI inhook_GetAddrInfoW(
			_In_opt_  PCWSTR pNodeName,
			_In_opt_  PCWSTR pServiceName,
			_In_opt_  const ADDRINFOW *pHints,
			_Out_     PADDRINFOW *ppResult
			);
	//////////////////////////////////////////////////////////////////////////

	BOOL WINAPI inhook_CreateProcessInternalW(  HANDLE hToken,
		LPCWSTR lpApplicationName,
		LPWSTR lpCommandLine,
		LPSECURITY_ATTRIBUTES lpProcessAttributes,
		LPSECURITY_ATTRIBUTES lpThreadAttributes,
		BOOL bInheritHandles,
		DWORD dwCreationFlags,
		LPVOID lpEnvironment,
		LPCWSTR lpCurrentDirectory,
		LPSTARTUPINFOW lpStartupInfo,
		LPPROCESS_INFORMATION lpProcessInformation,
		PHANDLE hNewToken,
		decltype(&::CreateProcessW) publicEntry = NULL);

	BOOL WINAPI inhook_CreateProcessWithLogonW(LPCWSTR username, LPCWSTR domain,
		LPCWSTR password, DWORD logonFlags, LPCWSTR applicationName,
		LPWSTR commandLine, DWORD creationFlags, LPVOID environment,
		LPCWSTR currentDirectory, LPSTARTUPINFOW startup,
		LPPROCESS_INFORMATION process);

private:
	ProxySettingsInfo m_psi;
	DWORD m_ProcessCreationTls;
	// True means the helper creation was attempted; created and GetLastError
	// are its API result. False means continue with the original process path.
	bool TryCreateAppLauncher(HANDLE token, LPCWSTR applicationName, LPCWSTR commandLine,
		LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes,
		BOOL inheritHandles, DWORD creationFlags, LPVOID environment,
		LPCWSTR currentDirectory, LPSTARTUPINFOW startup,
		LPPROCESS_INFORMATION process, PHANDLE newToken, BOOL& created);
	void FinishChildCreation(LPPROCESS_INFORMATION process, BOOL ownsSuspension,
		LPCWSTR applicationName, LPCWSTR commandLine);

	BOOL m_bHookEnabled;

	CDummyDNS m_DummyDNS;
	CHackedSocket m_HackedSocket;

	MODULENAME   m_ModuleName[HOOKMODULE_COUNT];
	HOOKSTRUCT m_HookedInfo[HOOKAPI_COUNT];
	const char* m_HookModules[HOOKAPI_COUNT];
	const char* m_HookApis[HOOKAPI_COUNT];
	HookFailureDiagnostics m_hookFailure;
	DWORD m_tlsError;



	CString m_szLastError;
	CString m_szPRCPipeName;
	AppLauncherHostInfo m_appLauncherHost;
	// Protect name snapshots separately from potentially blocking pipe I/O.
	CRITICAL_SECTION m_PRCPipeNameLock;
	CHAR m_LocalDnsHostName[256];
	WCHAR m_ChildGuardName[64];
	BOOL m_ChildGuardInstalled;
	CPRCPipeClient m_RequestPipe;
	CRITICAL_SECTION m_RequestPipeLock;
	BOOL EnsureRequestPipe();
	void LogBlockedIPv6(SOCKET socketHandle, const _SockAddr& destination);
	void LogBlockedUDP(SOCKET socketHandle, const SOCKADDR* destination, int length);
	BOOL IsDummyIPv4Destination(const _SockAddr& address)
	{
		return (m_psi.nDNSOption == PSI_DNSOPT_REMOTE || m_psi.nDNSOption == PSI_DNSOPT_DOH) &&
			address.IsIPv4() && m_DummyDNS.IsDummyIP(address.GetdwIP());
	}
	BOOL IsFakeIpDnsDestination(const _SockAddr& address)
	{
		return address.GetPort() == 53 && IsDummyIPv4Destination(address);
	}
	BOOL IsUnreservedLoopback(const _SockAddr& address)
	{
		return address.IsLoopback() && !IsDummyIPv4Destination(address);
	}
	BOOL ResolveFakeDestination(PRCClient& client);
    BOOL IsDohDnsDestination(const _SockAddr& address) {
        if (m_psi.nDNSOption != PSI_DNSOPT_DOH || address.GetPort() != 53) return FALSE;
        return DohPolicy::DnsDestination(address) ||
            (address.IsIPv4() && m_DummyDNS.IsDummyIP(address.GetdwIP())) ||
            (address.IsIPv6() && m_DummyDNS.IsDummyIPv6(address.GetAddr6()));
    }
    BOOL ShouldHandleUdpDestination(const SOCKADDR* destination, int length);
	BOOL IsUdpLoopbackDestination(SOCKET socketHandle, const SOCKADDR* destination, int length);
	struct UdpSendTarget {
		_SockAddr address;
		SOCKADDR_STORAGE storage;
		const SOCKADDR* destination;
		int length;
	};
	BOOL PrepareUdpSend(SOCKET socketHandle, const SOCKADDR* destination, int length,
		LPWSABUF buffers, DWORD count, UdpSendTarget& target,
		BOOL validPayloadLength = TRUE);
	CUdpBlockLogLimiter m_udpBlockLogLimiter;

};

// Stable bypass entry points; callers must not cache Detours trampoline addresses.
int WSAAPI Bypass_connect(SOCKET s, const sockaddr* name, int length);
HANDLE WSAAPI Bypass_WSAAsyncGetHostByName(HWND window, unsigned int message,
	const char* name, char* buffer, int length);
int WSAAPI Bypass_sendto(SOCKET s, const char* buffer, int length, int flags,
	const sockaddr* to, int toLength);
int WSAAPI Bypass_WSASendTo(SOCKET s, LPWSABUF buffers, DWORD count,
	LPDWORD sent, DWORD flags, const sockaddr* to, int toLength,
	LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion);
