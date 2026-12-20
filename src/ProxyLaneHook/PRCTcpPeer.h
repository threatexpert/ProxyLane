#pragma once


#include "asynsocket\AsyncSocketEx.h"
#include "asynsocket\AsyncProxySocketLayer.h"
#include "asynsocket\AsyncSecureSocketLayer.h"
#include "ProxyModule.h"
#include "ProxyChainLayers.h"
#include "TimeoutMonitor.h"
#include "TlsSniSniffer.h"

class CTcpProxyTask;
class CProxyDataHandle;

class CPRCTcpPeer
	: public CAsyncSocketEx
{
	friend class CMitmBridge;
	friend class CTcpProxyTask;
	TlsSniSniffer::ClientPrefix m_prefix;

#define MAXTCPBUFSIZE 1024*4

public:
	CPRCTcpPeer(CTcpProxyTask *pNotify);
	~CPRCTcpPeer(void);

	BOOL ConnectProxy(LPPRCClient lpPRCClient, LPProxyInfo lpProxyInfo,
	IProxyLog::ConnectionStage& stage, const ProxyChain *lpChain = NULL, bool nameFromSni = false);

	int Receive(void* buffer, int size, int flags = 0) override;
	void OnReceive(int nErrorCode);
	void OnSend(int nErrorCode);
	void OnConnect(int nErrorCode);
	void OnClose(int nErrorCode);

	void OnTimer();

	int  TransferSend();
	int  GetValidDataLen();

	int  TestSocketStatus(long lEvent);

	BOOL AddProxyLayer(LPProxyInfo lpProxyInfo, const ProxyChain *lpChain = NULL);
	void RemoveAllLayers();
	BOOL HasPendingSecureRead() const;

	void SetPartner(CPRCTcpPeer *pPartner);
	//void SendSocketEvent(long lEvent, int nErrorCode);
	//void PostSocketEvent(long lEvent, int nErrorCode);

	void ClearBuffer();
	void PropagateHalfClose();
	void TryFinishConnection();

	int OnLayerCallback(const CAsyncSocketExLayer *pLayer, int nType, int nCode, WPARAM wParam, LPARAM lParam);

	DWORD GetLastError();

private:

	BOOL m_bConnShutted;
	BOOL m_bReadClosed;
	BOOL m_bWriteShutdown;
	BOOL m_bForwardingReady;
	BOOL m_bFullyClosing;
	em_TMTimeOut m_SocketStatus;
	CTimeoutMonitor m_TimeoutMonitor[TM_COUNT];

	char m_recvbuf[MAXTCPBUFSIZE+1];
	UINT64 m_DataLenRecvd;
	UINT64 m_DataLenSent;

	int m_recvbufpos;
	int m_sentpos;

	DWORD m_dwLastError;

	ProxyPacketInfo m_ppi;

	CPRCTcpPeer *m_pPartner;

	CAsyncProxySocketLayer *m_pProxyLayer;
	CAsyncSecureSocketLayer *m_pSecureLayer;
	// Allocated only for a chained connection; it owns every layer of the
	// chain, and m_pProxyLayer then points at its last hop.
	CProxyChainLayers *m_pChain;
	BOOL m_chainFailureLogged;
	CTcpProxyTask *m_pNotify;
	CProxyDataHandle *m_pProxyDataHandle;

};

