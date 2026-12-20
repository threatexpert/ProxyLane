#pragma once

#include "Page1.h"
#include "Page2.h"
#include "Page3.h"
#include "Page4.h"
#include "Page5.h"
#include "TrafficRateSampler.h"

#define WM_PROXY_STATUS_CHANGED (WM_APP + 102)
#define WM_MAIN_TAB_FINALIZE_LAYOUT (WM_APP + 103)

class CMainTab;
extern CMainTab* g_MainTab;

class CMainTab : public CWnd
{
	DECLARE_DYNAMIC(CMainTab)

public:
	enum PageIndex
	{
		PAGE_APPLICATIONS = 0,
		PAGE_PROXY,
		PAGE_LOG,
		PAGE_MONITOR,
		PAGE_ABOUT,
		PAGE_COUNT
	};

	CMainTab();
	virtual ~CMainTab();

	BOOL CreateTabCtrl(CWnd* parent);
	void PositionWnd();
	void FinalizeLayout(BOOL updateNow = TRUE);
	void SelectPage(int pageIndex);
	void SetPageAttention(int pageIndex, BOOL attention);
	void ShowTransientStatus(LPCTSTR text, CStatusLabel::Tone tone);
	void HideTransientStatus();
	void SetRunningProfile(LPCTSTR profileName, BOOL running);
	void RefreshSidebarStatus();
	void OpenGuardSettings();
	BOOL IsProxyRunning() const { return m_proxyRunning; }
	CString GetRunningProfileName() const { return m_runningProfileName; }
	CString GetRunningRecentProfileId() const { return m_runningRecentProfileId; }

	CPage1* GetPage1() { return &m_page1; }
	CPage2* GetPage2() { return &m_page2; }
	CPage3* GetPage3() { return &m_page3; }
	CPage4* GetPage4() { return &m_page4; }
	CPage5* GetPage5() { return &m_page5; }

	void AddLogText(int uFlag, LPCTSTR text);
	void CopyText();
	void ClearText();

protected:
	int HitTestNavigation(CPoint point) const;
	CRect NavigationItemRect(int index) const;
	int NavigationWidth() const;
	void UpdateTrafficRates(BOOL reset);

	int m_currentPage;
	int m_hoverPage;
	int m_attentionPage;
	BOOL m_proxyRunning;
	CString m_runningProfileName;
	CString m_runningRecentProfileId;
	CTrafficRateSampler m_trafficSampler;
	CPage1 m_page1;
	CPage2 m_page2;
	CPage3 m_page3;
	CPage4 m_page4;
	CPage5 m_page5;
	CDialog* m_pages[PAGE_COUNT];
	CFont m_navigationFont;
	CFont m_brandFont;
	HICON m_brandIcon;
    bool m_guardSupported = false;
    CStatusLabel m_guardStatus;
    bool m_guardWasEnabled = false, m_guardBackendSeen = false, m_helperDeclined = false;
    void UpdateGuardStatus();
    afx_msg LRESULT OnGuardStartup(WPARAM, LPARAM);
	CStatusLabel m_sidebarStatus;
	CStatusLabel m_transientStatus;

	afx_msg void OnPaint();
	afx_msg BOOL OnEraseBkgnd(CDC* dc);
	afx_msg void OnSize(UINT type, int cx, int cy);
	afx_msg void OnLButtonDown(UINT flags, CPoint point);
	afx_msg BOOL OnSetCursor(CWnd* window, UINT hitTest, UINT message);
	afx_msg void OnMouseMove(UINT flags, CPoint point);
	afx_msg void OnTimer(UINT_PTR eventId);
	afx_msg LRESULT OnMouseLeave(WPARAM, LPARAM);
	afx_msg LRESULT OnFinalizeLayout(WPARAM, LPARAM);

	DECLARE_MESSAGE_MAP()
};
