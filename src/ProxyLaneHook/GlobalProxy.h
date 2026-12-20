#pragma once

#include "ProxyModule.h"
#include "AppContainerPipeAccess.h"
#include "NpcapUdpReplies.h"
#include <list>

using namespace std;

class CProxyReceptionCentre;
class CProxySettings;
class CProxyLog;
class CProxyTesterMgr;

class CGlobalProxy
	: public IGlobalProxy
{
public:
	CGlobalProxy(void);
	~CGlobalProxy(void);

	LPCSTR  GetLastErrorA();
	LPCWSTR GetLastErrorW();

	IProxyReceptionCentre* GetPRCInstance();
	IProxySettings* GetSettingsInstance();
	IProxyLog* GetLogInstance();

	IProxyTester* CreateTester();

	BOOL IsProxyEnabled();
	BOOL EnableProxy();
	BOOL DisableProxy();
	CAppContainerPipeAccess& GetPipeAccess() { return GetProxyLanePipeAccess(); }

	INT  AddRef();
	INT  Release();
	IProxyTlsControl* GetTlsControl() override;
	IProxyMonitor* GetMonitorInstance() override;
	IProxyProcessRegistry* GetProcessRegistry() override;
	NpcapStatus ConfigureNpcap(NpcapAction action, char* detail, size_t capacity) override
	{ return m_npcap.Configure(action, detail, capacity); }
	void SetNpcapRelay(INpcapUdpRelay* relay) override { m_npcap.SetRelay(relay); }
	BOOL IsNpcapUsingRelay() override { return m_npcap.IsUsingRelay(); }
	BOOL DeliverNpcapUdp(const _SockAddr* source, const _SockAddr* application,
		const char* data, int length, NpcapStatus* outStatus, char* detail, size_t capacity) override
	{
		if (!source || !application) return FALSE;
		return m_npcap.DeliverWithStatus(*source, *application, data, length, outStatus, detail, capacity) ? TRUE : FALSE;
	}
	CNpcapUdpReplies& UdpReplies() { return m_npcap; }

private:
	CNpcapUdpReplies m_npcap;
	CString m_szLastError;
	CStringA m_szLastErrorA;
	CStringW m_szLastErrorW;

	INT m_Ref;

	//list<ProxyInfo> m_ProxyList;
	//CStringA  m_SelectedProxy;
	//LONG m_bSupportMethod;
	BOOL m_bProxyEnaled;

	CProxyReceptionCentre *m_pProxyRC;
	CProxySettings *m_pProxySettings;
	CProxyLog *m_pProxyLog;
	CProxyTesterMgr *m_pProxyTesterMgr;

};
