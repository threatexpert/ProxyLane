/************************************************************************/
/*                                                                      */
/*                                                                      */
/************************************************************************/

#include "stdafx.h"
#include "PRCTcpPeer.h"
#include "ProxyTaskMgr.h"
#include "ProxyLog.h"
#include "ProxyReceptionCentre.h"
#include "ProxyDataHandle.h"
#include "ProxyTransportPolicy.h"
#include "MitmBridge.h"

CPRCTcpPeer::CPRCTcpPeer(CTcpProxyTask *pNotify)
{
	m_pProxyLayer = NULL;
	m_pSecureLayer = NULL;
	m_pChain = NULL;
	m_chainFailureLogged = FALSE;
	m_pNotify = pNotify;
	m_pProxyDataHandle = (CProxyDataHandle*)pNotify->m_pTaskmgr->m_pPRC->GetPDHInstance();
	m_ppi.lpC = &pNotify->m_PRCClient;
	m_ppi.lpPI = &pNotify->m_ProxyInfo;

	m_dwLastError = 0;
	m_recvbufpos = 0;
	m_sentpos = 0;
	m_DataLenSent = 0;
	m_DataLenRecvd = 0;
	m_SocketStatus = TM_0;
	m_bConnShutted = 0;
	m_bReadClosed = FALSE;
	m_bWriteShutdown = FALSE;
	m_bForwardingReady = FALSE;
	m_bFullyClosing = FALSE;

	m_TimeoutMonitor[TM_CONN].SetTimeoutVal(15*1000);
	m_TimeoutMonitor[TM_SEND].SetTimeoutVal(30*1000);
	m_TimeoutMonitor[TM_RECV].SetTimeoutVal(30*1000);
}

CPRCTcpPeer::~CPRCTcpPeer(void)
{
	// SetTaskInfo can delete a partially initialized peer without EndTask.
	// Close while the derived RemoveAllLayers override is still active so all
	// proxy/TLS layers are released, including a partially constructed chain.
	Close();
}

DWORD CPRCTcpPeer::GetLastError()
{
	return m_dwLastError;
}

void CPRCTcpPeer::SetPartner(CPRCTcpPeer *pPartner)
{
	m_pPartner = pPartner;
}

BOOL CPRCTcpPeer::ConnectProxy(LPPRCClient lpPRCClient, LPProxyInfo lpProxyInfo,
	IProxyLog::ConnectionStage& stage, const ProxyChain *lpChain, bool nameFromSni)
{

	stage = IProxyLog::STAGE_TRANSPORT;
	//设置代理
	if(!AddProxyLayer(lpProxyInfo, lpChain))
		return FALSE;


	// Upstream connections use the original Winsock entry points to avoid
	// intercepting the proxy transport itself. Never mark address bytes.
	m_pProxyLayer->BypassHook(TRUE);

	BOOL bConnect = FALSE;
	const _SockAddr& destination = lpPRCClient->GetProxyDestination();
	const bool connectByName = TlsSniSniffer::ConnectByName(*lpPRCClient, *lpProxyInfo, nameFromSni);

	// ConnectRawByName resolves IPv4 with WSAAsyncGetHostByName. The fake
	// address is only an identity token and must not choose the socket family.
	int transportFamily = lpProxyInfo &&
		lpProxyInfo->GetProxyType() == PROXYTYPE_NOPROXY &&
		!connectByName && destination.IsIPv6() ? AF_INET6 : AF_INET;
	stage = IProxyLog::STAGE_SOCKET;
	if (!CAsyncSocketEx::Create(0, SOCK_STREAM,
		FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE, NULL, FALSE,
		transportFamily))
		return FALSE;
	if (!CAsyncSocketEx::AsyncSelect(FD_READ | FD_WRITE | FD_CONNECT | FD_CLOSE))
		return FALSE;

	stage = IProxyLog::STAGE_CONNECT;
	//Is domain name valid?
	if(connectByName)
		bConnect = CAsyncSocketEx::Connect(lpPRCClient->szDomainName, lpPRCClient->dstAddr.GetPort());
	else
		bConnect = CAsyncSocketEx::Connect(&destination, destination.Size());

	if(!bConnect)
	{
		if(WSAGetLastError() != WSAEWOULDBLOCK)
			return FALSE;
	}

	m_SocketStatus = TM_CONN;
	m_TimeoutMonitor[TM_CONN].Update();

	m_pPartner->m_TimeoutMonitor[TM_SEND].Disable();
	m_pPartner->m_TimeoutMonitor[TM_RECV].Disable();

	return TRUE;
}

BOOL CPRCTcpPeer::AddProxyLayer(LPProxyInfo lpProxyInfo, const ProxyChain *lpChain)
{
	if ((lpChain && lpChain->size() > 1) || (lpProxyInfo && lpProxyInfo->GetProxyType() == PROXYTYPE_SSH))
	{
		m_pChain = new CProxyChainLayers;
		const ProxyInfo* hops = lpChain && lpChain->size() > 1 ? lpChain->data() : lpProxyInfo;
		const int count = lpChain && lpChain->size() > 1 ? (int)lpChain->size() : 1;
		if (!m_pChain->Add(*this, hops, count))
			return FALSE;
		if (m_pChain->HasSsh()) m_TimeoutMonitor[TM_CONN].SetTimeoutVal(60000);
		m_pProxyLayer = m_pChain->Top();
		m_pSecureLayer = NULL;
		return TRUE;
	}

	const bool useSecureTransport = ProxyTransportPolicy::UsesGoncTlsPsk(lpProxyInfo);
	if (useSecureTransport &&
		(!ProxyTransportPolicy::SupportsGoncTlsPsk(
			lpProxyInfo->GetProxyType()) ||
		 !lpProxyInfo->strTransportPsk.szbuf[0]))
	{
		WSASetLastError(WSAEINVAL);
		return FALSE;
	}

	CAsyncProxySocketLayer *pNewLayer = new CAsyncProxySocketLayer;
	if(pNewLayer == NULL)
	{
		WSASetLastError(WSAENOBUFS);
		return FALSE;
	}

	int nProxyType;

	if(!lpProxyInfo)
		nProxyType = PROXYTYPE_NOPROXY;
	else 
		nProxyType = lpProxyInfo->GetProxyType();
	
	switch(nProxyType)
	{
	case PROXYTYPE_NOPROXY:
		pNewLayer->SetProxy(nProxyType);
		break;

	case PROXYTYPE_HTTP10:
	case PROXYTYPE_HTTP11:
	case PROXYTYPE_SOCKS5:
		pNewLayer->SetProxy(nProxyType, (CStringA)lpProxyInfo->strProxyHost, lpProxyInfo->nProxyPort, (CStringA)lpProxyInfo->strProxyUser, (CStringA)lpProxyInfo->strProxyPass);
		break;

	default:
		pNewLayer->SetProxy(nProxyType, (CStringA)lpProxyInfo->strProxyHost, lpProxyInfo->nProxyPort);
		break;
	}

	m_pProxyLayer = pNewLayer;
	if (!AddLayer(m_pProxyLayer))
		return FALSE;
	if (useSecureTransport)
	{
		m_pSecureLayer = new CAsyncSecureSocketLayer;
		if (!m_pSecureLayer)
		{
			WSASetLastError(WSAENOBUFS);
			return FALSE;
		}
		if (!m_pSecureLayer->Configure(lpProxyInfo->strTransportPsk.szbuf,
				lpProxyInfo->strProxyHost.szbuf) ||
			!AddLayer(m_pSecureLayer))
			return FALSE;
	}
	return TRUE;
}

void CPRCTcpPeer::RemoveAllLayers()
{
	CAsyncSocketEx::RemoveAllLayers();
	if (m_pChain)
	{
		// The chain owns every layer, including the one m_pProxyLayer names.
		m_pChain->Free();
		delete m_pChain;
		m_pChain = NULL;
		m_pProxyLayer = NULL;
		m_pSecureLayer = NULL;
		return;
	}
	delete m_pProxyLayer;
	delete m_pSecureLayer;
	m_pProxyLayer = NULL;
	m_pSecureLayer = NULL;
}

BOOL CPRCTcpPeer::HasPendingSecureRead() const
{
	if (m_pChain)
		return m_pChain->HasPendingSecureRead();
	return m_pSecureLayer && m_pSecureLayer->HasPendingRead();
}

//void CPRCTcpPeer::PostSocketEvent(long lEvent, int nErrorCode)
//{
//	LPARAM lParam = MAKELPARAM(lEvent, nErrorCode);
//	::PostMessage(GetHelperWindowHandle(), m_SocketData.nSocketIndex + WM_SOCKETEX_NOTIFY, m_SocketData.hSocket, lParam);
//}
//
//void CPRCTcpPeer::SendSocketEvent(long lEvent, int nErrorCode)
//{
//	LPARAM lParam = MAKELPARAM(lEvent, nErrorCode);
//	::SendMessage(GetHelperWindowHandle(), m_SocketData.nSocketIndex + WM_SOCKETEX_NOTIFY, m_SocketData.hSocket, lParam);
//}

// Both normal forwarding and the monitoring bridge read through this method.
int CPRCTcpPeer::Receive(void* buffer, int size, int flags)
{
	if (m_prefix.Pending()) return m_prefix.Replay(buffer, size, flags);
	return CAsyncSocketEx::Receive(buffer, size, flags);
}

int CPRCTcpPeer::TestSocketStatus(long lEvent)
{
	if ((lEvent & FD_READ) && m_prefix.Pending()) return 1;
	if (m_pChain && m_pChain->HasSsh())
		return ((lEvent & FD_READ) && HasPendingSecureRead()) || ((lEvent & FD_WRITE) && m_bForwardingReady);
	DWORD timepassed = 0;
	fd_set FdRead, FdWrite;
	struct timeval TimeOut;

	TimeOut.tv_sec  = 0;
	TimeOut.tv_usec = 0;

	SOCKET s = GetSocketHandle();

	FD_ZERO(&FdRead);
	FD_SET(s,&FdRead);

	FD_ZERO(&FdWrite);
	FD_SET(s,&FdWrite);

	return select(s+1,
		(lEvent&FD_READ)?&FdRead:NULL,
		(lEvent&FD_WRITE)?&FdWrite:NULL,
		NULL,
		&TimeOut);
}

int CPRCTcpPeer::GetValidDataLen()
{
	return m_recvbufpos - m_sentpos;
}

void CPRCTcpPeer::ClearBuffer()
{
	m_recvbuf[0] = '\0';
	m_recvbufpos = 0;
	m_sentpos = 0;
}

void CPRCTcpPeer::OnReceive(int nErrorCode)
{
	if (m_pNotify->HandleSniffReceive(this, nErrorCode)) return;
	// A queued FD_READ may outlive sniffing. OnConnect resumes reads and
	// checks the saved prefix even if Winsock's receive queue is now empty.
	if (!m_pProxyLayer && (!m_pPartner || !m_pPartner->m_bForwardingReady)) return;
	if (m_pNotify->m_pMitm) { m_pNotify->m_pMitm->OnRead(this, nErrorCode); return; }
	const int MAX_EVENT_READ_BYTES = MAXTCPBUFSIZE * 16;
	if(nErrorCode != 0)
	{
		return;
	}

	int nRecvd = 0;
	BOOL bOK = TRUE;

	if(m_pProxyLayer)
		ATLTRACE("%d.Server::OnReceive() ", GetSocketHandle());
	else
		ATLTRACE("%d.Client::OnReceive() ", GetSocketHandle());

	m_SocketStatus = TM_RECV;
	m_TimeoutMonitor[TM_RECV].Update();

	if(m_recvbufpos > 0)
	{
		//等待OnSend将所有数据转发出去再接收
		ATLTRACE("buffer not empty.\r\n");
		return;
	}

	while(m_recvbufpos < MAXTCPBUFSIZE &&
		(nRecvd < MAX_EVENT_READ_BYTES || m_bReadClosed))
	//do
	{
		int nRetVal = Receive(m_recvbuf+m_recvbufpos, MAXTCPBUFSIZE-m_recvbufpos);
		if(nRetVal == SOCKET_ERROR)
		{
			nErrorCode = WSAGetLastError();
			if(nErrorCode == WSAEWOULDBLOCK)
			{
				ATLTRACE("nRecvd = %d, m_recvbufpos = %d\r\n", nRecvd, m_recvbufpos);
				break;
			}
			bOK = FALSE;
			break;
		}else if(nRetVal == 0)
		{
			if (m_pNotify->m_pProtocol) m_pNotify->m_pProtocol->Eof(m_pProxyLayer ? 1 : 0);
			m_bConnShutted = TRUE;
			m_bReadClosed = TRUE;
			AsyncSelect(FD_WRITE | FD_CLOSE);
			ATLTRACE("%d.Receive == 0; preserving opposite direction.\r\n",
				GetSocketHandle());
			break;
		}

		if (m_pNotify->m_pProtocol) m_pNotify->m_pProtocol->Data(m_pProxyLayer ? 1 : 0, m_recvbuf + m_recvbufpos, nRetVal);
		nRecvd += nRetVal;
		m_recvbufpos += nRetVal;
		m_DataLenRecvd += nRetVal;
		m_recvbuf[m_recvbufpos] = '\0';

		m_ppi.errcode = 0;
		m_ppi.datafrom = m_pProxyLayer?1:0;
		m_ppi.pData = m_recvbuf;
		m_ppi.datalen = m_recvbufpos;
		m_pProxyDataHandle->OnEachPacket(&m_ppi);

		ATLASSERT(m_sentpos == 0);
		int nValidLen = m_recvbufpos;
		nRetVal = TransferSend();
		if(nRetVal < 0)
		{
			//error
			ATLTRACE("TransferSend < 0.\r\n");
			bOK = FALSE;
			break;
		}else if(nRetVal < nValidLen)
		{
			//data not completely transferred, break receiving, the next OnReceive event will be triggered when OnSend event occurred on side of Partner,
			ATLTRACE("TransferSend < nValidLen. nLeft = %d\r\n", nValidLen-nRetVal);
			break;
		}
		//data have been completely transferred. continue receiving?
		ATLTRACE("nValidLen = %d, TransferSend = %d\r\n", nValidLen, nRetVal);
		// Drain data that was already readable when this event arrived. Limiting
		// each pass prevents a busy TCP stream from monopolizing the PRC/UI
		// thread; TriggerEvent below continues the drain on the next message.
		int readable = TestSocketStatus(FD_READ);
		if (readable < 0)
		{
			bOK = FALSE;
			break;
		}
		if (readable == 0)
			break;
	}
	//while(FALSE);

	if(!bOK)
	{
		//???
		ClearBuffer();
		TriggerEvent(FD_CLOSE, nErrorCode);
		return;
	}
	if (!m_bReadClosed && nRecvd >= MAX_EVENT_READ_BYTES &&
		TestSocketStatus(FD_READ) > 0)
		TriggerEvent(FD_READ);
	PropagateHalfClose();
	TryFinishConnection();

}

//returns -1 if error occurs, otherwise, the value are total number of bytes sent
int CPRCTcpPeer::TransferSend()
{
	//将已经接收到m_recvbuf的数据都发给Partner
	int nBytesLeft = m_recvbufpos - m_sentpos;
	int nBytesSent = 0;

	ATLASSERT(nBytesLeft >= 0);

	int nErrorCode = 0;
	BOOL bOK = TRUE;

	m_pPartner->m_SocketStatus = TM_SEND;
	m_pPartner->m_TimeoutMonitor[TM_SEND].Update();

	while(nBytesLeft > 0)
	{
		int nRetVal = m_pPartner->Send(m_recvbuf+m_sentpos+nBytesSent, nBytesLeft);

		if(nRetVal == SOCKET_ERROR)
		{
			nErrorCode = WSAGetLastError();
			if(nErrorCode == WSAEWOULDBLOCK)
				break;
			bOK = FALSE;
			break;
		}

		nBytesSent += nRetVal;
		nBytesLeft -= nRetVal;
		m_DataLenSent += nRetVal;
		// Count only the portion accepted by the destination, once per hop.
		m_pNotify->m_pTaskmgr->m_pPRC->RecordTraffic(
			m_pProxyLayer != NULL, nRetVal);
	}

	//if(nBytesLeft > 0 && nBytesSent)
	//{
	//	memmove(m_recvbuf, m_recvbuf+nBytesSent, nBytesLeft);
	//}
	//m_recvbufpos = nBytesLeft;
	//m_recvbuf[m_recvbufpos] = '\0';

	//如果没全部转发完则标志已经发送的下标
	if (nBytesLeft > 0)
	{
		m_sentpos += nBytesSent;
	}else
	{
		//全部转发完， 下标都清0
		m_sentpos = 0;
		m_recvbufpos = 0;
	}

	if(bOK == FALSE)
	{
		//???
		return -1;
	}

	return nBytesSent;
}

void CPRCTcpPeer::OnSend(int nErrorCode)
{
	if (m_pNotify->m_pMitm)
	{
		if (nErrorCode) OnClose(nErrorCode);
		else m_pNotify->m_pMitm->OnWritable();
		return;
	}
	if(nErrorCode != 0)
	{
		return;
	}

	m_SocketStatus = TM_SEND;
	m_TimeoutMonitor[TM_SEND].Update();

	if(m_pProxyLayer)
		ATLTRACE("%d.Server::OnSend()\r\n", GetSocketHandle());
	else
		ATLTRACE("%d.Client::OnSend()\r\n", GetSocketHandle());

	//当前套接字可写， 则将Partner的m_recvbuf中的有效数据转发出去
	int nRetVal;
	int validlen = m_pPartner->GetValidDataLen();
	if(validlen > 0)
	{
		//将Partner的数据转发至本套接字
		nRetVal = m_pPartner->TransferSend();
		if(nRetVal < 0)
		{
			ClearBuffer();
			m_pPartner->ClearBuffer();

			TriggerEvent(FD_CLOSE);
			return;
		}else if(nRetVal < validlen)
		{
			//Partner的m_recvbuf中的数据还没能完全转发出去, 等待下次OnSend
			ATLTRACE("CPRCTcpPeer.OnSend(), nRetVal < validlen\r\n");
		}else
		{
			//数据全部转发出去了， 判断Partner那边的套接字的FD_READ状态，小于0为连接异常，0为正常但无数据可读，1为有数据可读
			nRetVal = m_pPartner->TestSocketStatus(FD_READ);
			if(nRetVal < 0)
			{
				//Partner的连接已经异常
				ClearBuffer();
				m_pPartner->ClearBuffer();

				TriggerEvent(FD_CLOSE);
			}else if(nRetVal > 0 || m_pPartner->HasPendingSecureRead())
			{
				m_pPartner->TriggerEvent(FD_READ);
				ATLTRACE("CPRCTcpPeer.OnSend(), m_pPartner->TriggerEvent(FD_READ)\r\n");
			}else
			{
				//no data arrived
				//do nothing
				ATLTRACE("CPRCTcpPeer.OnSend(), no data arrived\r\n");
			}
		}

		ATLTRACE("CPRCTcpPeer.OnSend(). validlen = %d, nSent = %d\r\n", validlen, nRetVal);
	}else
	{

	}
	m_pPartner->PropagateHalfClose();
	m_pPartner->TryFinishConnection();

}

void CPRCTcpPeer::OnConnect(int nErrorCode)
{
    if (nErrorCode && !m_bForwardingReady && m_pNotify->RetryDohAddress(this, nErrorCode)) return;
    if (m_pNotify->m_pMitm) m_pNotify->m_pMitm->Connected(nErrorCode);
    if (m_pNotify->m_pProtocol) m_pNotify->m_pProtocol->Connected(nErrorCode);
	m_ppi.errcode = nErrorCode;
	m_ppi.datafrom = 1;
	m_ppi.pData = NULL;
	m_ppi.datalen = 0;
	m_pProxyDataHandle->OnConnect(&m_ppi);

	if(nErrorCode != 0)
	{
		OnClose(nErrorCode);
		return;
	}

	ATLTRACE("CPRCTcpPeer.OnConnect()\r\n");
	m_bForwardingReady = TRUE;
	//代理已经建立，修改Client关注的event
	m_pPartner->AsyncSelect(FD_READ | FD_WRITE | FD_CLOSE);
	if (m_pNotify->m_pMitm)
	{
		m_pNotify->m_pMitm->OnWritable();
		TriggerEvent(FD_READ);
		m_pPartner->TriggerEvent(FD_READ);
		return;
	}
	// The application may have written and half-closed while the proxy
	// handshake was still in progress. Flush that buffered payload before
	// propagating its FIN to the newly established upstream connection.
	if (m_pPartner->GetValidDataLen() > 0)
		TriggerEvent(FD_WRITE);
	if(m_pPartner->TestSocketStatus(FD_WRITE) > 0)
		m_pPartner->TriggerEvent(FD_WRITE);
	if(m_pPartner->TestSocketStatus(FD_READ) > 0)
		m_pPartner->TriggerEvent(FD_READ);

	m_pPartner->m_TimeoutMonitor[TM_SEND].Enable();
	m_pPartner->m_TimeoutMonitor[TM_SEND].Update();
	m_pPartner->m_TimeoutMonitor[TM_RECV].Enable();
	m_pPartner->m_TimeoutMonitor[TM_RECV].Update();
	m_pPartner->PropagateHalfClose();

}

void CPRCTcpPeer::OnClose(int nErrorCode)
{
    if (m_pNotify->HandleSniffClose(this, nErrorCode)) return;
    if (!m_bForwardingReady && m_pNotify->RetryDohAddress(this, nErrorCode)) return;
	if (m_pNotify->m_pMitm && nErrorCode == 0)
	{
		m_pNotify->m_pMitm->OnRead(this, 0);
		return;
	}
	m_bConnShutted = TRUE;
	if( nErrorCode == 0 )
	{
		if(GetValidDataLen() > 0)
		{
			ATLTRACE("%d.OnClose() -> GetValidDataLen() > 0", GetSocketHandle());
			return;
		}
		if (m_bReadClosed)
		{
			PropagateHalfClose();
			TryFinishConnection();
			return;
		}

		// FD_CLOSE is a prompt to drain recv(), not proof that EOF has already
		// been consumed. In particular, loopback and concurrent senders can make
		// FIONREAD momentarily zero while more bytes precede the FIN. Only a
		// Receive() result of zero is authoritative for half-close propagation.
		AsyncSelect(FD_READ | FD_WRITE | FD_CLOSE);
		TriggerEvent(FD_READ);
		return;
	}

	ATLTRACE("OnClose! All.sent: %I64d/%I64d, recvd: %I64d/%I64d \r\n", m_DataLenSent, m_pPartner->m_DataLenSent, m_DataLenRecvd, m_pPartner->m_DataLenRecvd);
	// Metadata only: keep the existing socket shutdown/drain behavior.
	const unsigned side = m_pProxyLayer ? 1 : 0;
	if (m_pNotify->m_pProtocol) m_pNotify->m_pProtocol->TransportClosed(side, nErrorCode);
	if (m_pNotify->m_pMitm) m_pNotify->m_pMitm->TransportClosed(side, nErrorCode);

	m_ppi.errcode = nErrorCode;
	m_ppi.datafrom = m_pProxyLayer?1:0;;
	m_ppi.pData = "";
	m_ppi.datalen = 0;
	m_pProxyDataHandle->OnClose(&m_ppi);

	//
	m_SocketStatus = TM_CLOSE;
	AsyncSelect(0);
	CAsyncSocketEx::Close();
	m_dwLastError = nErrorCode;

	if(m_pPartner->GetSocketHandle() != INVALID_SOCKET)
	{
		//m_pPartner->m_SocketStatus = TM_SHUT;
		//m_pPartner->m_TimeoutMonitor[TM_SHUT].Update();
		//m_pPartner->ShutDown(SD_BOTH);
		m_pPartner->AsyncSelect(0);
		m_pPartner->Close();
	}
	m_pNotify->OnPeerClosed(this);
}

void CPRCTcpPeer::PropagateHalfClose()
{
	if (!m_bReadClosed || GetValidDataLen() != 0 || !m_pPartner ||
		m_pPartner->GetSocketHandle() == INVALID_SOCKET ||
		m_pPartner->m_bWriteShutdown ||
		(m_pPartner->m_pProxyLayer && !m_pPartner->m_bForwardingReady))
		return;
	DWORD pendingBytes = 0;
	if (IOCtl(FIONREAD, &pendingBytes) && pendingBytes > 0)
	{
		TriggerEvent(FD_READ);
		return;
	}

	m_pPartner->ShutDown(SD_SEND);
	m_pPartner->m_bWriteShutdown = TRUE;
}

void CPRCTcpPeer::TryFinishConnection()
{
	if (m_bFullyClosing || !m_pPartner || !m_bReadClosed ||
		!m_pPartner->m_bReadClosed || GetValidDataLen() != 0 ||
		m_pPartner->GetValidDataLen() != 0)
		return;

	m_bFullyClosing = TRUE;
	m_pPartner->m_bFullyClosing = TRUE;
	AsyncSelect(0);
	m_pPartner->AsyncSelect(0);
	CAsyncSocketEx::Close();
	m_pPartner->CAsyncSocketEx::Close();
	m_SocketStatus = TM_CLOSE;
	m_pPartner->m_SocketStatus = TM_CLOSE;
	m_pNotify->OnPeerClosed(this);
}

void CPRCTcpPeer::OnTimer()
{
	if (m_pNotify->m_pMitm && (m_bForwardingReady || !m_pProxyLayer))
	{
		m_pNotify->m_pMitm->OnWritable();
		return;
	}

	switch(m_SocketStatus)
	{
	case TM_CONN:
		{
			if(m_TimeoutMonitor[TM_CONN].IsTimeout())
			{
				LogProxyFailure(m_pNotify->m_pTaskmgr->m_pPRC, m_ppi.lpC,
					TRUE, WSAETIMEDOUT, NULL);
				ClearBuffer();
				TriggerEvent(FD_CLOSE, WSAETIMEDOUT);
				return;
			}
		}
	    break;
	case TM_SEND:
	case TM_RECV:
		{
			if(m_TimeoutMonitor[TM_SEND].IsTimeout() && m_TimeoutMonitor[TM_RECV].IsTimeout())
			{
				//timeout
				//m_dwLastError = nErrorCode;
				//TriggerEvent(FD_CLOSE);
				return;
			}

		}
		break;
	case TM_SHUT:
		{
			if(m_TimeoutMonitor[TM_SHUT].IsTimeout())
			{
				ClearBuffer();
				TriggerEvent(FD_CLOSE, WSAETIMEDOUT);
				return;
			}

		}
		break;

	default:
		break;
	}
}

int CPRCTcpPeer::OnLayerCallback(const CAsyncSocketExLayer *pLayer, int nType, int nCode, WPARAM wParam, LPARAM lParam)
{
/*
//Error codes
PROXYERROR_NOERROR 0
PROXYERROR_NOCONN 1 //Can't connect to proxy server, use GetLastError for more information
PROXYERROR_REQUESTFAILED 2 //Request failed, can't send data
PROXYERROR_AUTHREQUIRED 3 //Authentication required
PROXYERROR_AUTHTYPEUNKNOWN 4 //Authtype unknown or not supported
PROXYERROR_AUTHFAILED 5  //Authentication failed
PROXYERROR_AUTHNOLOGON 6
PROXYERROR_CANTRESOLVEHOST 7
*/
	UNREFERENCED_PARAMETER(wParam);
	ASSERT( pLayer );
	if (nType == LAYERCALLBACK_STATECHANGE)
	{
		m_pProxyDataHandle->OnLayerCallback(&m_ppi, nType, nCode, wParam, lParam);
		return 1;
	}
	else if (nType == LAYERCALLBACK_LAYERSPECIFIC)
	{
		const int hop = m_pChain ? m_pChain->HopOf(pLayer) : -1;
		if (hop >= 0)
		{
			// Only the first failing hop is logged: the layers above it merely
			// report that their tunnel never opened.
			if ((nCode == PROXYERROR_NOCONN || nCode == PROXYERROR_REQUESTFAILED ||
				nCode == PROXYERROR_AUTHFAILED || nCode == PROXYERROR_AUTHREQUIRED ||
				nCode == PROXYERROR_AUTHTYPEUNKNOWN || nCode == PROXYERROR_AUTHNOLOGON ||
                nCode == PROXYERROR_SSH_UNAVAILABLE || nCode == PROXYERROR_SSH_HOSTKEY_UNKNOWN ||
                nCode == PROXYERROR_SSH_HOSTKEY_CHANGED || nCode == PROXYERROR_SSH_KEY_AUTHFAILED || nCode == PROXYERROR_SSH_KEY_FILE) &&
				!m_chainFailureLogged)
			{
				m_chainFailureLogged = TRUE;
				CStringA detail;
				const ProxyInfo& failed = m_pChain->Hop(hop);
				detail.Format("hop %d of %d (%s:%d)", hop + 1, m_pChain->Count(),
					failed.strProxyHost.szbuf, failed.nProxyPort);
                if (nCode == PROXYERROR_SSH_HOSTKEY_UNKNOWN) detail += ": SSH host key is untrusted; test the profile to verify it";
                else if (nCode == PROXYERROR_SSH_KEY_FILE) detail += ": SSH private key file unavailable or invalid";
                else if (nCode == PROXYERROR_SSH_KEY_AUTHFAILED) detail += ": SSH private key authentication failed";
                else if (nCode == PROXYERROR_SSH_HOSTKEY_CHANGED) detail += ": SSH host key changed; connection rejected";
                else if (nCode == PROXYERROR_SSH_UNAVAILABLE) detail += ": SSH backend requires Windows 10+ native x64/ARM64 and the matching ProxyLaneSsh DLL";
				else if ((nCode == PROXYERROR_REQUESTFAILED || (nCode == PROXYERROR_NOCONN && m_pChain->HasSsh())) && lParam)
					detail += CStringA(": ") + CStringA((LPCSTR)lParam, (int)strnlen_s((LPCSTR)lParam, 200));
				else if (nCode != PROXYERROR_NOCONN && nCode != PROXYERROR_REQUESTFAILED)
					detail += ": authentication failed";
				LogProxyFailure(m_pNotify->m_pTaskmgr->m_pPRC, m_ppi.lpC,
					nCode == PROXYERROR_NOCONN, (int)wParam, detail);
			}
		}
		else if (pLayer == m_pProxyLayer)
		{
			switch (nCode)
			{
			case PROXYERROR_NOCONN:
				LogProxyFailure(m_pNotify->m_pTaskmgr->m_pPRC, m_ppi.lpC,
					TRUE, (int)wParam, NULL);
				break;
				/* fall through */
			case PROXYERROR_REQUESTFAILED:
				LogProxyFailure(m_pNotify->m_pTaskmgr->m_pPRC, m_ppi.lpC,
					FALSE, (int)wParam, (LPCSTR)lParam);
				break;
			case PROXYERROR_AUTHREQUIRED:
				PrintText(_T("Proxy Error: Authentication required.\r\n"));
				break;
			case PROXYERROR_AUTHTYPEUNKNOWN:
				PrintText(_T("Proxy Error: Authentication type unknown or not supported.\r\n"));
				break;
			case PROXYERROR_SSH_KEY_AUTHFAILED:
			case PROXYERROR_AUTHFAILED:
				PrintText(_T("Proxy Error: Authentication failed.\r\n"));
				break;

			default:
				break;
			}
		}
	}
	m_pProxyDataHandle->OnLayerCallback(&m_ppi, nType, nCode, wParam, lParam);
	return 1;
}
