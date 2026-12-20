#include "stdafx.h"
#include "ProxyLane.h"
#include "Page5.h"
#include "LogonStartup.h"
#include "LaunchShortcut.h"
#include "AppVersion.h"
#include "Localization.h"
#include "ConfigStorage.h"
#include "ConfigImport.h"
#include "DirectGuard.h"
#include "AdminHelper.h"
#include "../ProxyLaneHook/ElevatedLaunchProtocol.h"
#include "MainTab.h"
#include "Page1.h"
#include "UpdateRelease.h"
#include <wininet.h>
#pragma comment(lib, "wininet.lib")

IMPLEMENT_DYNAMIC(CPage5, CModernDialog)

namespace
{
	enum { LogonProfileId = 0x2533, LogonPathId, LogonDetailId, LogonTitleId, LogonSubtitleId,
        AdminHelperTitleId, AdminHelperDetailId, AdminHelperCheckId, AdminHelperActionId,
        GuardTitleId, GuardDetailId,
        StorageDividerId, StartupDividerId, AdminHelperDividerId, GuardDividerId, NpcapDividerId };
    enum { NpcapTitleId = 0x2561, NpcapStatusId = 0x2563, NpcapAuthorizeId, NpcapWebsiteId };

	LPCTSTR kProjectUrl = _T("https://github.com/threatexpert/ProxyLane");
}

CPage5::CPage5(CWnd* parent)
	: CModernDialog(CPage5::IDD, parent)
	, m_aboutIcon(NULL)
{
}

CPage5::~CPage5()
{
	if (m_npcapProxy) ReleaseGlobalProxyInstance();
	if (m_aboutIcon) ::DestroyIcon(m_aboutIcon);
}

void CPage5::DoDataExchange(CDataExchange* dataExchange)
{
	CModernDialog::DoDataExchange(dataExchange);
	DDX_Control(dataExchange, IDC_LOGON_STARTUP, m_logonCheck);
	DDX_Control(dataExchange, IDC_COMBO_LANGUAGE, m_languageCombo);
	DDX_Control(dataExchange, IDC_STATIC_OPEN_SOURCE_GROUP, m_openSourceCard);
}

BOOL CPage5::OnInitDialog()
{
	CModernDialog::OnInitDialog();

	const CString version = AppVersion::DisplayVersion();
	CString displayVersion = version.IsEmpty() ? Localization::Get(_T("common.unknown")) : version;
	CString versionText = Localization::Format(_T("page5.version_value"),
		static_cast<LPCTSTR>(displayVersion));
	SetDlgItemText(IDC_STATIC_ABOUT_VERSION, versionText);

	m_languageCombo.AddString(Localization::Get(_T("language.auto")));
	m_languageCombo.AddString(Localization::Get(_T("language.zh-CN")));
	m_languageCombo.AddString(Localization::Get(_T("language.en-US")));
	CString preferred = Localization::PreferredLanguage();
	int selection = preferred.CompareNoCase(_T("zh-CN")) == 0 ? 1
		: preferred.CompareNoCase(_T("en-US")) == 0 ? 2 : 0;
	m_languageCombo.SetCurSel(selection);

	CWnd* projectLink = GetDlgItem(IDC_LINK_PROJECT);
	if (projectLink && m_projectTooltip.Create(this, TTS_ALWAYSTIP | TTS_NOPREFIX))
	{
		m_projectTooltip.AddTool(projectLink, kProjectUrl);
		m_projectTooltip.SetMaxTipWidth(UiTheme::ScaleForWindow(m_hWnd, 360));
		m_projectTooltip.Activate(TRUE);
	}
	// Load the icon at its display size instead of stretching the 32px one.
	m_aboutIcon = static_cast<HICON>(::LoadImage(AfxGetResourceHandle(), MAKEINTRESOURCE(IDR_MAINFRAME),
		IMAGE_ICON, UiTheme::ScaleForWindow(m_hWnd, 40), UiTheme::ScaleForWindow(m_hWnd, 40), LR_DEFAULTCOLOR));
	if (m_aboutIcon)
		static_cast<CStatic*>(GetDlgItem(IDC_ABOUT_ICON))->SetIcon(m_aboutIcon);
 UiTheme::CreateUiFont(m_smallFont, m_hWnd, 8, FW_NORMAL);
 UiTheme::CreateUiFont(m_boldFont, m_hWnd, 10, FW_BOLD);
 if (CWnd* name = GetDlgItem(IDC_ABOUT_NAME)) name->SetFont(&m_boldFont, FALSE);
 m_openSourceCard.SetWindowText(L"");
 const bool portable = ConfigStorage::Path().CompareNoCase(ConfigStorage::PortablePath()) == 0;
 const wchar_t* keys[] = { L"settings.open_folder", portable ? L"settings.use_user" : L"settings.use_portable", L"settings.import", L"settings.export", L"settings.check_update", L"guard.manage" };
 for (int i = 0; i < 6; ++i) {
  m_settingsButtons[i].Create(Localization::Get(keys[i]), WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, 0x2500 + i);
  m_settingsButtons[i].SetFont(&m_uiFont);
 }
 // Row-based cards follow lijing6006/ProxyLane PR #3.
 const DWORD child = WS_CHILD | WS_VISIBLE;
 m_configCard.Create(Localization::Get(L"settings.config_title"), child | BS_GROUPBOX, CRect(), this, 0x2530);
 m_preferencesCard.Create(Localization::Get(L"settings.preferences"), child | BS_GROUPBOX, CRect(), this, 0x2531);
 m_configCard.SetFont(&m_uiFont); m_preferencesCard.SetFont(&m_uiFont);
 CString mode = Localization::Get(ConfigStorage::Path().CompareNoCase(ConfigStorage::PortablePath()) == 0 ? L"settings.portable_short" : L"settings.user_short");
 m_storageMode.Create(Localization::Get(L"settings.location") + L" · " + mode, child | SS_NOPREFIX, CRect(), this, 0x2521);
 m_storagePath.Create(ConfigStorage::Path(), child | SS_NOPREFIX | SS_PATHELLIPSIS, CRect(), this, 0x2522);
 for (int i = 0; i < _countof(m_rowDividers); ++i)
  m_rowDividers[i].Create(L"", child | SS_OWNERDRAW, CRect(), this, StorageDividerId + i);
 m_adminHelperTitle.Create(Localization::Get(L"admin_helper.title"), child | SS_NOPREFIX, CRect(), this, AdminHelperTitleId);
 m_adminHelperDetail.Create(Localization::Get(L"admin_helper.description"), child | SS_NOPREFIX, CRect(), this, AdminHelperDetailId);
 m_adminHelperTitle.SetFont(&m_uiFont); m_adminHelperDetail.SetFont(&m_smallFont);
 m_adminHelperCheck.Create(L"", child | WS_TABSTOP | BS_AUTOCHECKBOX, CRect(), this, AdminHelperCheckId);
 m_adminHelperCheck.SetFont(&m_uiFont);
 m_adminHelperAction.Create(Localization::Get(L"admin_helper.authorize"), WS_CHILD | WS_TABSTOP | BS_OWNERDRAW, CRect(), this, AdminHelperActionId);
 m_adminHelperAction.SetFont(&m_uiFont);
 m_guardTitle.Create(Localization::Get(L"guard.title"), child | SS_NOPREFIX, CRect(), this, GuardTitleId);
 m_guardDetail.Create(Localization::Get(L"guard.description"), child | SS_NOPREFIX, CRect(), this, GuardDetailId);
 m_guardTitle.SetFont(&m_uiFont); m_guardDetail.SetFont(&m_smallFont);
 m_npcapTitle.Create(Localization::Get(L"npcap.title"), child | SS_NOPREFIX, CRect(), this, NpcapTitleId);
 m_npcapStatus.Create(L"", child | SS_NOTIFY | SS_NOPREFIX, CRect(), this, NpcapStatusId);
 m_npcapTitle.SetFont(&m_uiFont);
 m_npcapStatus.SetFont(&m_smallFont);
 const DWORD actionStyle = WS_CHILD | WS_TABSTOP | BS_OWNERDRAW;
 m_npcapAuthorize.Create(Localization::Get(L"npcap.authorize"), actionStyle, CRect(), this, NpcapAuthorizeId);
 m_npcapWebsite.Create(Localization::Get(L"npcap.website"), actionStyle, CRect(), this, NpcapWebsiteId);
 for (CWnd* button : { &m_npcapAuthorize, &m_npcapWebsite }) button->SetFont(&m_uiFont);
 const CString logonTitle = Localization::Get(L"logon.title");
 m_logonCheck.SetWindowText(logonTitle);
 m_logonTitle.Create(logonTitle, child | SS_NOPREFIX, CRect(), this, LogonTitleId);
 m_logonSubtitle.Create(Localization::Get(L"logon.subtitle"), child | SS_NOPREFIX, CRect(), this, LogonSubtitleId);
 m_logonTitle.SetFont(&m_uiFont);
 m_logonSubtitle.SetFont(&m_smallFont);
 m_logonProfile.Create(L"", child | SS_NOPREFIX | SS_ENDELLIPSIS | SS_NOTIFY, CRect(), this, LogonProfileId);
 m_logonPath.Create(L"", child | SS_NOPREFIX | SS_PATHELLIPSIS | SS_NOTIFY, CRect(), this, LogonPathId);
 m_logonDetail.Create(L"", child | SS_NOPREFIX, CRect(), this, LogonDetailId);
 m_logonCheck.SetFont(&m_uiFont);
 m_logonProfile.SetFont(&m_smallFont);
 m_logonPath.SetFont(&m_smallFont);
 m_logonDetail.SetFont(&m_smallFont);
 if (m_projectTooltip.GetSafeHwnd()) {
  m_projectTooltip.AddTool(&m_npcapStatus, L" ");
  m_projectTooltip.AddTool(&m_logonCheck, L" ");
  m_projectTooltip.AddTool(&m_logonProfile, L" ");
  m_projectTooltip.AddTool(&m_logonPath, L" ");
 }
 m_updateInfo.Create(L"", child | LWS_RIGHT, CRect(), this, 0x2524);
 m_updateInfo.SetFont(&m_uiFont);
 m_transferTitle.Create(Localization::Get(L"settings.transfer"), child | SS_NOPREFIX, CRect(), this, 0x2526);
 m_transferInfo.Create(Localization::Get(L"settings.transfer_detail"), child | SS_NOPREFIX, CRect(), this, 0x2527);
 m_downloadLabel.Create(Localization::Get(L"page5.download_site"), child | SS_NOPREFIX, CRect(), this, 0x2528);
 m_downloadLabel.SetFont(&m_uiFont);
 m_downloadLink.Create(L"<a href=\"https://10000.download/\">10000.download</a>", child | WS_TABSTOP, CRect(), this, 0x2529);
 m_downloadLink.SetFont(&m_uiFont);
 if (m_projectTooltip.GetSafeHwnd()) m_projectTooltip.AddTool(&m_downloadLink, UpdateRelease::SiteUrl);
 for (UINT id : { 0x2521, 0x2522, 0x2526, 0x2527 }) GetDlgItem(id)->SetFont(id == 0x2522 || id == 0x2527 ? &m_smallFont : &m_uiFont);
 if (m_projectTooltip.GetSafeHwnd()) m_projectTooltip.AddTool(&m_storagePath, ConfigStorage::Path());
 m_storagePath.ModifyStyle(0, SS_NOTIFY);
 // Frames paint below their sibling controls and never enter the tab order.
 m_configCard.SetWindowPos(&wndBottom, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
 m_preferencesCard.SetWindowPos(&wndBottom, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
 // CCardFrame paints only its border/title; the page owns its background.
 // WS_CLIPCHILDREN excludes the entire card rectangle from background erase,
 // leaving pixels from the previously visible page inside the cards.
 ModifyStyle(WS_CLIPCHILDREN, WS_VSCROLL);
 m_npcapProxy = GetGlobalProxyInstance();
 RefreshAdminHelper();
 RefreshNpcap();
	return TRUE;
}

BOOL CPage5::PreTranslateMessage(MSG* message)
{
	if (m_projectTooltip.GetSafeHwnd())
		m_projectTooltip.RelayEvent(message);

	return CModernDialog::PreTranslateMessage(message);
}

BEGIN_MESSAGE_MAP(CPage5, CModernDialog)
 ON_BN_CLICKED(AdminHelperCheckId, &CPage5::OnAdminHelperClick)
 ON_BN_CLICKED(AdminHelperActionId, &CPage5::OnAdminHelperAuthorize)
 ON_BN_CLICKED(NpcapAuthorizeId, &CPage5::OnNpcapAuthorize)
 ON_BN_CLICKED(NpcapWebsiteId, &CPage5::OnNpcapWebsite)
 ON_BN_CLICKED(IDC_LOGON_STARTUP, &CPage5::OnLogonClick)
 ON_WM_VSCROLL()
 ON_WM_MOUSEWHEEL()
 ON_WM_TIMER()
 ON_WM_CTLCOLOR()
 ON_WM_DRAWITEM()
 ON_CONTROL_RANGE(BN_CLICKED, 0x2500, 0x2505, &CPage5::OnSettingsAction)
	ON_WM_SIZE()
	ON_NOTIFY(NM_CLICK, IDC_LINK_PROJECT, &CPage5::OnProjectLink)
	ON_NOTIFY(NM_RETURN, IDC_LINK_PROJECT, &CPage5::OnProjectLink)
 ON_NOTIFY(NM_CLICK, 0x2529, &CPage5::OnDownloadLink)
 ON_NOTIFY(NM_RETURN, 0x2529, &CPage5::OnDownloadLink)
 ON_NOTIFY(NM_CLICK, 0x2524, &CPage5::OnUpdateLink)
 ON_NOTIFY(NM_RETURN, 0x2524, &CPage5::OnUpdateLink)
	ON_CBN_SELCHANGE(IDC_COMBO_LANGUAGE, &CPage5::OnLanguageChanged)
END_MESSAGE_MAP()

void CPage5::RefreshLogonStartup()
{
    if (!m_logonCheck.GetSafeHwnd()) return;
    LogonStartup::Entry entry;
    const LONG status = LogonStartup::Read(entry);
    const CString running = g_MainTab->GetRunningProfileName();
    m_logonCheck.SetCheck(entry.present ? BST_CHECKED : BST_UNCHECKED);
    m_logonCheck.EnableWindow(entry.present || (status == ERROR_SUCCESS && !running.IsEmpty()));

    const CString profile = entry.profile.IsEmpty() ? CString() : Localization::Format(L"logon.profile", (LPCTSTR)entry.profile);
    CString detail;
    if (status != ERROR_SUCCESS) {
        detail = Localization::Format(L"logon.read_error", (LPCTSTR)ConfigStorage::ErrorText(status));
    } else if (entry.present) {
        if (entry.executable.CompareNoCase(LaunchShortcut::ExecutablePath()))
            detail = Localization::Get(L"logon.other_path") + L"\r\n";
        const DWORD attributes = GetFileAttributes(entry.executable);
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            detail += ConfigStorage::ErrorText(error) + L"\r\n";
        } else if (attributes & FILE_ATTRIBUTE_DIRECTORY) {
            detail += Localization::Get(L"logon.invalid_path") + L"\r\n";
        } else {
            const CString problem = LogonStartup::ProfileProblem(ConfigStorage::PathForExecutable(entry.executable), entry.profile);
            if (!problem.IsEmpty()) detail += problem + L"\r\n";
        }
    } else if (running.IsEmpty()) {
        detail = Localization::Get(L"logon.need_profile");
    }
    detail.TrimRight();
    m_logonProfile.SetWindowText(profile);
    m_logonPath.SetWindowText(profile.IsEmpty() || entry.executable.IsEmpty() ? entry.executable : L"·  " + entry.executable);
    if (m_projectTooltip.GetSafeHwnd()) {
        CString tip = detail;
        if (entry.present) tip = Localization::Get(L"logon.update");
        else if (status == ERROR_SUCCESS && !running.IsEmpty())
            tip = Localization::Format(L"logon.will_use", (LPCTSTR)running);
        m_projectTooltip.UpdateTipText(tip, &m_logonCheck);
        m_projectTooltip.UpdateTipText(profile, &m_logonProfile);
        m_projectTooltip.UpdateTipText(entry.executable, &m_logonPath);
    }
    m_logonDetail.SetWindowText(detail);
    LayoutAboutPage();
}

void CPage5::RefreshAdminHelper()
{
    if (!m_adminHelperCheck.GetSafeHwnd()) return;
    const bool supported = DirectGuard::Supported();
    const bool alreadyElevated = ProxyLaneIsCurrentProcessElevated() != FALSE;
    const DirectGuard::Status guard = DirectGuard::Read();
    const bool userEnabled = AdminHelper::UserEnabled();
    const bool effectiveEnabled = alreadyElevated || (supported && (userEnabled || guard.enabled));
    const bool lockedByGuard = supported && !alreadyElevated && guard.enabled;

    m_adminHelperCheck.SetCheck(effectiveEnabled ? BST_CHECKED : BST_UNCHECKED);
    m_adminHelperCheck.EnableWindow(supported && !alreadyElevated && !lockedByGuard);

    LPCTSTR detailKey = L"admin_helper.description";
    bool showAuthorize = false;
    if (!supported) {
        detailKey = L"admin_helper.unsupported";
    } else if (alreadyElevated) {
        detailKey = L"admin_helper.already_elevated";
    } else if (effectiveEnabled && guard.running && !AdminHelper::Available()) {
        detailKey = L"admin_helper.unavailable";
    } else if (lockedByGuard) {
        if (guard.running) {
            detailKey = L"admin_helper.locked_running";
        } else if (guard.declined) {
            detailKey = L"admin_helper.declined";
            showAuthorize = true;
        } else {
            detailKey = L"admin_helper.locked_by_guard";
            showAuthorize = true;
        }
    } else if (userEnabled) {
        if (guard.running) {
            detailKey = L"admin_helper.running";
        } else if (guard.declined) {
            detailKey = L"admin_helper.declined";
            showAuthorize = true;
        } else {
            detailKey = L"admin_helper.pending";
            showAuthorize = true;
        }
    }

    m_adminHelperDetail.SetWindowText(Localization::Get(detailKey));
    m_adminHelperAction.ShowWindow(showAuthorize ? SW_SHOWNA : SW_HIDE);
    LayoutAboutPage();
}

void CPage5::OnAdminHelperClick()
{
    if (!DirectGuard::Supported() || ProxyLaneIsCurrentProcessElevated()) {
        RefreshAdminHelper();
        return;
    }
    const DirectGuard::Status guard = DirectGuard::Read();
    if (guard.enabled) {
        RefreshAdminHelper();
        return;
    }
    const bool enable = m_adminHelperCheck.GetCheck() == BST_CHECKED;
    if (!AdminHelper::SetUserEnabled(enable)) {
        const DWORD err = GetLastError();
        RefreshAdminHelper();
        ReportStorageError(err);
        return;
    }
    if (enable) {
        DirectGuard::Open(GetSafeHwnd(), true, true);
    } else {
        AdminHelper::DisconnectClient();
    }
    RefreshAdminHelper();
    RefreshNpcap();
}

void CPage5::OnAdminHelperAuthorize()
{
    DirectGuard::Open(GetSafeHwnd(), true, true);
    RefreshAdminHelper();
    RefreshNpcap();
}

// The settings page owns this reference before the first profile starts
// and across stop/start. g_GlobalProxy only exists while a profile runs.
void CPage5::SetNpcapRelay(INpcapUdpRelay* relay)
{
    if (m_npcapProxy) m_npcapProxy->SetNpcapRelay(relay);
}

void CPage5::RefreshNpcap(NpcapAction action)
{
    if (!m_npcapStatus.GetSafeHwnd() || m_checkingNpcap) return;
    // An interactive authorization can reactivate the main window during this call.
    m_checkingNpcap = true;
    char detail[512] = {};
    const NpcapStatus status = m_npcapProxy ? m_npcapProxy->ConfigureNpcap(action, detail, sizeof(detail)) : NpcapStatus::Failed;
    m_checkingNpcap = false;
    // The proxy page warns beside its UDP switch until Npcap is ready.
    if (g_MainTab && g_MainTab->GetPage1()->GetSafeHwnd())
        g_MainTab->GetPage1()->SetUdpNpcapWarning(status != NpcapStatus::Ready);
    LPCTSTR key = L"npcap.failed";
    switch (status) {
    case NpcapStatus::RelayUnavailable: key = L"npcap.reconnecting"; break;
    case NpcapStatus::Unsupported: key = L"npcap.unsupported"; break;
    case NpcapStatus::Missing: key = L"npcap.missing"; break;
    case NpcapStatus::Ready:
        key = (m_npcapProxy && m_npcapProxy->IsNpcapUsingRelay()) ? L"npcap.ready_helper" : L"npcap.ready";
        break;
    case NpcapStatus::NeedsAuthorization: key = L"npcap.permission"; break;
    case NpcapStatus::Denied: key = L"npcap.denied"; break;
    case NpcapStatus::Cancelled: key = L"npcap.cancelled"; break;
    case NpcapStatus::Installed:
    case NpcapStatus::Failed: break;
    }
    CString subtitle = Localization::Get(key);
    CString error(detail);
    error.Trim();
    m_npcapErrorText.Empty();
    if (!error.IsEmpty()) {
        m_npcapErrorText = subtitle + L" " + error;
        subtitle = m_npcapErrorText;
        subtitle.Replace(L"\r\n", L" ");
        subtitle.Replace(L'\r', L' ');
        subtitle.Replace(L'\n', L' ');
        subtitle.Replace(L'\t', L' ');
    }
    m_npcapStatus.ModifyStyle(SS_ELLIPSISMASK, error.IsEmpty() ? 0 : SS_ENDELLIPSIS);
    m_npcapStatus.SetWindowText(subtitle);
    const bool needsAuthorization = status == NpcapStatus::NeedsAuthorization || status == NpcapStatus::Denied || status == NpcapStatus::Cancelled;
    m_npcapAuthorize.ShowWindow(needsAuthorization ? SW_SHOWNA : SW_HIDE);
    m_npcapWebsite.ShowWindow(status == NpcapStatus::Missing ? SW_SHOWNA : SW_HIDE);
    LayoutAboutPage();
}

void CPage5::OnNpcapAuthorize()
{
    RefreshNpcap(NpcapAction::AuthorizeAndEnable);
}

void CPage5::OnNpcapWebsite()
{
    ShellExecute(m_hWnd, L"open", L"https://npcap.com/#download", nullptr, nullptr, SW_SHOWNORMAL);
}

void CPage5::OnLogonClick()
{
    const bool enable = m_logonCheck.GetCheck() == BST_CHECKED;
    LogonStartup::Entry entry;
    LONG status = LogonStartup::Read(entry);
    if (enable && status == ERROR_SUCCESS && !entry.present) {
        const CString profile = g_MainTab->GetRunningProfileName();
        if (!profile.IsEmpty()) status = LogonStartup::Enable(LaunchShortcut::ExecutablePath(), profile);
    } else if (!enable && entry.present) {
        status = LogonStartup::Disable();
    }
    RefreshLogonStartup();
    if (status != ERROR_SUCCESS) {
        const CString reason = status == ERROR_FILENAME_EXCED_RANGE ? Localization::Get(L"logon.too_long") : ConfigStorage::ErrorText(status);
        MessageBox(reason, Localization::Get(L"logon.title"), MB_ICONERROR);
    }
}

void CPage5::OnLanguageChanged()
{
	static LPCTSTR values[] = { _T("auto"), _T("zh-CN"), _T("en-US") };
	int selection = m_languageCombo.GetCurSel();
	if (selection < 0 || selection >= _countof(values))
		return;
	if (!Localization::SetPreferredLanguage(values[selection])) {
		DWORD error = GetLastError();
		CString previous = Localization::PreferredLanguage();
		m_languageCombo.SetCurSel(previous == L"zh-CN" ? 1 : previous == L"en-US" ? 2 : 0);
		ReportStorageError(error); return;
	}
	MessageBox(Localization::Get(_T("language.restart_message")),
		Localization::Get(_T("language.restart_title")), MB_ICONINFORMATION);
}

void CPage5::OnProjectLink(NMHDR* notifyHeader, LRESULT* result)
{
	LPCTSTR url = kProjectUrl;
	if (notifyHeader)
	{
		const NMLINK* link = reinterpret_cast<const NMLINK*>(notifyHeader);
		if (link->item.szUrl[0] != _T('\0'))
			url = link->item.szUrl;
	}

	ShellExecute(m_hWnd, _T("open"), url, NULL, NULL, SW_SHOWNORMAL);
	if (result)
		*result = 0;
}

void CPage5::OnDownloadLink(NMHDR*, LRESULT* result)
{
 ShellExecute(m_hWnd, L"open", UpdateRelease::SiteUrl, NULL, NULL, SW_SHOWNORMAL);
 if (result) *result = 0;
}

void CPage5::OnUpdateLink(NMHDR*, LRESULT* result)
{
 if (m_updateFound)
  ShellExecute(m_hWnd, L"open", UpdateRelease::DownloadUrl, NULL, NULL, SW_SHOWNORMAL);
 if (result) *result = 0;
}

void CPage5::OnDrawItem(int id, LPDRAWITEMSTRUCT item)
{
 if (id >= StorageDividerId && id <= NpcapDividerId) {
  CDC::FromHandle(item->hDC)->FillSolidRect(&item->rcItem, UiTheme::Border());
  return;
 }
 CModernDialog::OnDrawItem(id, item);
}

HBRUSH CPage5::OnCtlColor(CDC* dc, CWnd* wnd, UINT ctlColor)
{
 HBRUSH brush = CModernDialog::OnCtlColor(dc, wnd, ctlColor);
 if (wnd && wnd->GetSafeHwnd() == m_updateInfo.GetSafeHwnd())
  dc->SetTextColor(m_updateFound ? RGB(21, 128, 61) : m_updateFailed ? UiTheme::Danger() : UiTheme::TextSecondary());
 return brush;
}

void CPage5::SetUpdateStatus(const CString& text, bool found, bool failed)
{
 m_updateFound = found;
 m_updateFailed = failed;
 CString markup(text);
 markup.Replace(L"&", L"&amp;");
 markup.Replace(L"<", L"&lt;");
 markup.Replace(L">", L"&gt;");
 if (found) markup = L"<a href=\"" + CString(UpdateRelease::DownloadUrl) + L"\">" + markup + L"</a>";
 m_updateInfo.SetWindowText(markup);
 m_updateInfo.ModifyStyle(found ? 0 : WS_TABSTOP, found ? WS_TABSTOP : 0);
 if (found) {
  // Let the native hyperlink retain keyboard/accessibility behavior and use our text color.
  LITEM item = {};
  item.mask = LIF_ITEMINDEX | LIF_STATE;
  item.stateMask = item.state = LIS_DEFAULTCOLORS;
  m_updateInfo.SendMessage(LM_SETITEM, 0, reinterpret_cast<LPARAM>(&item));
 }
 LayoutAboutPage();
}

BOOL CPage5::UsesSecondaryText(UINT controlId) const
{
	if (controlId == AdminHelperDetailId || controlId == GuardDetailId || controlId == 0x2522 || controlId == 0x2524 || controlId == 0x2527 || controlId == 0x2528) return TRUE;
	switch (controlId)
	{
	case LogonPathId:
	case NpcapStatusId:
	case LogonSubtitleId:
	case LogonDetailId:
	case IDC_STATIC_ABOUT_VERSION:
	case IDC_STATIC_ABOUT_TAGLINE:
	case IDC_STATIC_PROJECT_LABEL:
	case IDC_ABOUT_COPYRIGHT:
		return TRUE;
	}
	return CModernDialog::UsesSecondaryText(controlId);
}

void CPage5::OnSize(UINT type, int cx, int cy)
{
	CModernDialog::OnSize(type, cx, cy);
	LayoutAboutPage();
}

void CPage5::LayoutAboutPage()
{
 if (!GetSafeHwnd() || !m_transferInfo.GetSafeHwnd() || m_layout) return;
 CRect client; GetClientRect(&client);
 if (client.Width() <= 0 || client.Height() <= 0) return;
 m_layout = true;
 // As on the profile page, move all overlapping card/row siblings before
 // repainting. Never enable redraw on a hidden page: it would make it visible.
 const BOOL freezeRedraw = IsWindowVisible();
 if (freezeRedraw) SetRedraw(FALSE);
 auto S = [this](int v) { return UiTheme::ScaleForWindow(m_hWnd, v); };
 auto place = [&](UINT id, int x, int y, int w, int h) {
  if (CWnd* c = GetDlgItem(id)) c->SetWindowPos(NULL, x, y - m_scroll, max(0,w), max(0,h), SWP_NOZORDER | SWP_NOACTIVATE);
 };
 const int x = S(8), pad = S(16), width = max(0, client.Width() - x * 2);
 const int inner = max(0, width - pad * 2), right = x + width - pad;
 const int gap = S(8), buttonH = S(UiTheme::ControlHeightDip), titleH = S(34);
 place(IDC_STATIC_PAGE_TITLE, x, S(4), width, S(36));
 place(IDC_STATIC_PAGE_SUBTITLE, x, S(38), width, S(18));
 int y = S(62), cardTop = y;
 y += titleH;
 auto buttonWidth = [&](int index) {
  CString label; m_settingsButtons[index].GetWindowText(label);
  CClientDC dc(this); CFont* old = dc.SelectObject(&m_uiFont);
  int w = max(S(92), dc.GetTextExtent(label).cx + S(24)); dc.SelectObject(old); return w;
 };
 auto textHeight = [&](UINT id, int available, CFont* font = nullptr) {
  CString text; GetDlgItemText(id, text);
  if (text.IsEmpty()) return 0;
  CClientDC dc(this); CFont* old = dc.SelectObject(font ? font : &m_smallFont);
  CRect bounds(0, 0, max(1, available), 0);
  dc.DrawText(text, bounds, DT_LEFT | DT_WORDBREAK | DT_NOPREFIX | DT_CALCRECT);
  dc.SelectObject(old); return max(S(18), bounds.Height());
 };
 // The same left-label/right-action rows as the PR; narrow windows wrap actions.
 auto row = [&](UINT title, UINT detail, int first, int second, bool path) {
  const int firstW = buttonWidth(first), secondW = buttonWidth(second);
  const int actions = firstW + gap + secondW;
  const bool stacked = inner - actions - S(10) < S(210);
  const int labelW = stacked ? inner : inner - actions - S(10);
  const int descriptionH = path ? S(18) : textHeight(detail, labelW);
  const int rowH = max(S(44), S(24) + descriptionH + S(4));
  place(title, x + pad, y + S(4), labelW, S(20));
  place(detail, x + pad, y + S(24), labelW, descriptionH);
  const int actionY = stacked ? y + rowH + S(4) : y + (rowH - buttonH) / 2;
  place(0x2500 + second, right - secondW, actionY, secondW, buttonH);
  place(0x2500 + first, right - actions, actionY, firstW, buttonH);
  y += rowH + (stacked ? buttonH + S(8) : 0) + S(4);
 };
 auto divider = [&](UINT id) {
  y += gap;
  place(id, x + pad, y, inner, 1);
  y += 1 + gap;
 };
 row(0x2521, 0x2522, 0, 1, true);
 divider(StorageDividerId);
 row(0x2526, 0x2527, 2, 3, false);
 y += S(8);
 place(0x2530, x, cardTop, width, y - cardTop);
 y += S(10); cardTop = y; y += titleH;
 const int toggleWidth = S(32), labelWidth = max(1, inner - toggleWidth - gap);
 const int subtitleHeight = textHeight(LogonSubtitleId, labelWidth);
 const int rowHeight = S(22) + subtitleHeight;
 place(LogonTitleId, x + pad, y, labelWidth, S(22));
 place(LogonSubtitleId, x + pad, y + S(22), labelWidth, subtitleHeight);
 place(IDC_LOGON_STARTUP, right - toggleWidth, y, toggleWidth, rowHeight);
 y += rowHeight + S(3);
 CString profile;
 m_logonProfile.GetWindowText(profile);
 const bool hasPath = m_logonPath.GetWindowTextLength() > 0;
 CClientDC dc(this);
 CFont* previous = dc.SelectObject(&m_smallFont);
 const int profileWidth = min(hasPath ? inner / 2 : inner, dc.GetTextExtent(profile).cx + (profile.IsEmpty() ? 0 : S(2)));
 dc.SelectObject(previous);
 const int pathOffset = profileWidth + (profileWidth && hasPath ? gap : 0);
 const int summaryHeight = profileWidth || hasPath ? S(20) : 0;
 place(LogonProfileId, x + pad, y, profileWidth, summaryHeight);
 place(LogonPathId, x + pad + pathOffset, y, inner - pathOffset, summaryHeight);
 y += summaryHeight;
 const int statusHeight = textHeight(LogonDetailId, inner);
 place(LogonDetailId, x + pad, y, inner, statusHeight);
 y += statusHeight;
 divider(StartupDividerId);
 int helperActionW = 0;
 if (m_adminHelperAction.GetStyle() & WS_VISIBLE) {
  CFont* oldFont = dc.SelectObject(&m_uiFont);
  CString authLabel;
  m_adminHelperAction.GetWindowText(authLabel);
  helperActionW = min(inner, dc.GetTextExtent(authLabel).cx + S(24));
  dc.SelectObject(oldFont);
 }
 const int helperRightW = toggleWidth + (helperActionW ? (gap + helperActionW) : 0);
 const int helperLabelW = max(1, inner - helperRightW - gap);
 const int helperDetailH = textHeight(AdminHelperDetailId, helperLabelW);
 const int helperRowH = max(helperActionW ? buttonH : 0, S(22) + helperDetailH);
 place(AdminHelperTitleId, x + pad, y, helperLabelW, S(22));
 place(AdminHelperDetailId, x + pad, y + S(22), helperLabelW, helperDetailH);
 place(AdminHelperCheckId, right - toggleWidth, y, toggleWidth, helperRowH);
 if (helperActionW) {
  place(AdminHelperActionId, right - toggleWidth - gap - helperActionW, y + (helperRowH - buttonH) / 2, helperActionW, buttonH);
 }
 y += helperRowH;
 divider(AdminHelperDividerId);
 const int guardButtonW = min(inner, buttonWidth(5));
 const int guardLabelW = max(1, inner - guardButtonW - gap);
 const int guardH = max(buttonH, S(22) + textHeight(GuardDetailId, guardLabelW));
 place(GuardTitleId, x + pad, y, guardLabelW, S(22));
 place(GuardDetailId, x + pad, y + S(22), guardLabelW, guardH - S(22));
 place(0x2505, right - guardButtonW, y + (guardH - buttonH) / 2, guardButtonW, buttonH);
 y += guardH;
 divider(GuardDividerId);
 int actionW = 0;
 if ((m_npcapWebsite.GetStyle() | m_npcapAuthorize.GetStyle()) & WS_VISIBLE) {
  CFont* oldFont = dc.SelectObject(&m_uiFont);
  CString website, authorize;
  m_npcapWebsite.GetWindowText(website);
  m_npcapAuthorize.GetWindowText(authorize);
  actionW = min(inner, max(dc.GetTextExtent(website).cx, dc.GetTextExtent(authorize).cx) + S(28));
  dc.SelectObject(oldFont);
 }
 const int npcapTextW = actionW ? max(1, inner - actionW - gap) : inner;
 const int npcapTitleH = max(S(22), textHeight(NpcapTitleId, npcapTextW, &m_uiFont));
 int npcapStatusH;
 LPCTSTR overflowTip = L"";
 if (m_npcapErrorText.IsEmpty()) {
  npcapStatusH = textHeight(NpcapStatusId, npcapTextW);
 } else {
  CFont* oldFont = dc.SelectObject(&m_smallFont);
  const CSize size = dc.GetTextExtent(m_npcapErrorText);
  dc.SelectObject(oldFont);
  npcapStatusH = max(S(18), size.cy);
  if (size.cx > npcapTextW || m_npcapErrorText.FindOneOf(L"\r\n\t") >= 0)
   overflowTip = m_npcapErrorText;
 }
 if (m_projectTooltip.GetSafeHwnd())
  m_projectTooltip.UpdateTipText(overflowTip, &m_npcapStatus);
 const int npcapRowH = max(npcapTitleH + npcapStatusH, actionW ? buttonH : 0);
 place(NpcapTitleId, x + pad, y, npcapTextW, npcapTitleH);
 place(NpcapStatusId, x + pad, y + npcapTitleH, npcapTextW, npcapStatusH);
 if (actionW) {
  for (UINT id : { NpcapWebsiteId, NpcapAuthorizeId })
   place(id, right - actionW, y + (npcapRowH - buttonH) / 2, actionW, buttonH);
 }
 y += npcapRowH;
 divider(NpcapDividerId);
 place(IDC_STATIC_LANGUAGE_LABEL, x + pad, y + S(12), inner - S(190), S(20));
 place(IDC_COMBO_LANGUAGE, right - S(172), y + S(7), S(172), S(200));
 m_languageCombo.SetItemHeight(-1, S(UiTheme::ComboSelectionHeightDip));
 y += S(52); place(0x2531, x, cardTop, width, y - cardTop);
 y += S(10); cardTop = y;
 const int checkW = buttonWidth(4), textX = x + pad + S(50);
 place(IDC_ABOUT_ICON, x + pad, y + S(12), S(40), S(40));
 place(IDC_ABOUT_NAME, textX, y + S(10), inner - S(50) - checkW - gap, S(22));
 place(IDC_STATIC_ABOUT_VERSION, textX, y + S(32), inner - S(50) - checkW - gap, S(20));
 place(0x2504, right - checkW, y + S(16), checkW, buttonH);
 GetDlgItem(IDC_STATIC_ABOUT_TAGLINE)->ShowWindow(SW_HIDE);
 y += S(60);
 CString updateText; m_updateInfo.GetWindowText(updateText);
 const int updateH = updateText.IsEmpty() ? 0 : max(S(20), (int)m_updateInfo.SendMessage(LM_GETIDEALHEIGHT, max(1, inner), 0));
 m_updateInfo.ShowWindow(updateH ? SW_SHOWNA : SW_HIDE);
 if (updateH) { place(0x2524, x + pad, y, inner, updateH); y += updateH + S(4); }
 CClientDC linkDc(this); CFont* oldLinkFont = linkDc.SelectObject(&m_uiFont);
 CString projectLabel; GetDlgItemText(IDC_STATIC_PROJECT_LABEL, projectLabel);
 const int labelW = max(linkDc.GetTextExtent(projectLabel).cx, linkDc.GetTextExtent(Localization::Get(L"page5.download_site")).cx) + S(12);
 linkDc.SelectObject(oldLinkFont);
 place(IDC_STATIC_PROJECT_LABEL, x + pad, y + S(2), labelW, S(20));
 place(IDC_LINK_PROJECT, x + pad + labelW, y, inner - labelW, S(22)); y += S(24);
 place(0x2528, x + pad, y + S(2), labelW, S(20));
 place(0x2529, x + pad + labelW, y, inner - labelW, S(22)); y += S(24);
 place(IDC_ABOUT_COPYRIGHT, x + pad, y, inner, S(20)); y += S(28);
 GetDlgItem(IDC_STATIC_OPEN_SOURCE_GROUP)->ShowWindow(SW_SHOWNA);
 place(IDC_STATIC_OPEN_SOURCE_GROUP, x, cardTop, width, y - cardTop);
 y += S(8);
 const int next = min(m_scroll, max(0, y - client.Height()));
 SCROLLINFO info = { sizeof(info), SIF_RANGE | SIF_PAGE | SIF_POS, 0, y - 1, (UINT)max(0,client.Height()), next };
 SetScrollInfo(SB_VERT, &info, TRUE);
 CRect after; GetClientRect(&after);
 bool again = next != m_scroll || after.Width() != client.Width(); m_scroll = next;
 if (freezeRedraw) SetRedraw(TRUE);
 m_layout = false;
 if (again) LayoutAboutPage();
 else RedrawWindow(NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME);
}
void CPage5::OnVScroll(UINT code, UINT, CScrollBar*)
{
 SCROLLINFO info = {sizeof(info), SIF_ALL}; GetScrollInfo(SB_VERT, &info);
 int pos = m_scroll, step = UiTheme::ScaleForWindow(m_hWnd, 30);
 switch (code) {
 case SB_LINEUP: pos -= step; break; case SB_LINEDOWN: pos += step; break;
 case SB_PAGEUP: pos -= info.nPage; break; case SB_PAGEDOWN: pos += info.nPage; break;
 case SB_THUMBTRACK: case SB_THUMBPOSITION: pos = info.nTrackPos; break;
 case SB_TOP: pos = 0; break; case SB_BOTTOM: pos = info.nMax; break;
 }
 m_scroll = max(0, min(pos, info.nMax - (int)info.nPage + 1)); LayoutAboutPage();
}
BOOL CPage5::OnMouseWheel(UINT, short delta, CPoint)
{
 m_scroll = max(0, m_scroll - MulDiv(delta, UiTheme::ScaleForWindow(m_hWnd, 60), WHEEL_DELTA));
 LayoutAboutPage(); return TRUE;
}
void CPage5::ReportStorageError(DWORD error, const CString& path)
{
 CString reason = ConfigStorage::ErrorText(error);
 MessageBox(Localization::Format(L"storage.save_failed", (LPCTSTR)reason, (LPCTSTR)(path.IsEmpty() ? ConfigStorage::Path() : path)),
  Localization::Get(L"settings.data"), MB_ICONERROR);
}
namespace
{
 struct InternetHandle {
  HINTERNET h; explicit InternetHandle(HINTERNET value) : h(value) {}
  ~InternetHandle() { if (h) InternetCloseHandle(h); }
 };
 bool FetchRelease(CString& tag)
 {
  InternetHandle session(InternetOpen(L"ProxyLane update check", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0));
  if (!session.h) return false;
  DWORD timeout = 20000; // Allow the site's 15-second upstream lookup to complete.
  InternetSetOption(session.h, INTERNET_OPTION_CONNECT_TIMEOUT, &timeout, sizeof(timeout));
  InternetSetOption(session.h, INTERNET_OPTION_SEND_TIMEOUT, &timeout, sizeof(timeout));
  InternetSetOption(session.h, INTERNET_OPTION_RECEIVE_TIMEOUT, &timeout, sizeof(timeout));
  InternetHandle request(InternetOpenUrl(session.h, UpdateRelease::ApiUrl,
   L"Accept: application/json\r\n", (DWORD)-1, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI |
   INTERNET_FLAG_NO_AUTO_REDIRECT | INTERNET_FLAG_NO_COOKIES | INTERNET_FLAG_NO_AUTH, 0));
  if (!request.h) return false;
  DWORD status = 0, size = sizeof(status);
  if (!HttpQueryInfo(request.h, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &status, &size, NULL) || status != 200) return false;
  std::string body; char buffer[4096]; DWORD count = 0;
  do {
   if (!InternetReadFile(request.h, buffer, sizeof(buffer), &count)) return false;
   body.append(buffer, count); if (body.size() > UpdateRelease::MaxResponseBytes) return false;
  } while (count);
  std::string text;
  if (!UpdateRelease::Parse(body, text)) return false;
  tag = CString(text.c_str()); return true;
 }
}
void CPage5::OnSettingsAction(UINT id)
{
 CPage1* page = g_MainTab ? g_MainTab->GetPage1() : NULL;
 if (!page) return;
 switch (id - 0x2500) {
 case 5: g_MainTab->OpenGuardSettings(); break;
 case 0: ShellExecute(m_hWnd, L"open", ConfigStorage::Directory(ConfigStorage::Path()), NULL, NULL, SW_SHOWNORMAL); break;
 case 1: SwitchStorage(); break;
 case 2: page->OnImportAllConfig(); break;
 case 3: {
  if (page->HasUnsavedProfileChanges()) {
   int answer = MessageBox(Localization::Get(L"settings.export_draft"), Localization::Get(L"settings.export"), MB_YESNOCANCEL | MB_ICONQUESTION);
   if (answer == IDCANCEL || (answer == IDYES && !page->SavePendingProfile())) break;
  }
  CFileDialog picker(FALSE, L"ini", L"ProxyLane.ini", OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR, L"INI files (*.ini)|*.ini||", this);
  if (picker.DoModal() != IDOK) break;
  ConfigStorage::Lock lock(ConfigStorage::Path());
  if (!lock.Valid() || !ConfigStorage::Update(picker.GetPathName(), [](const CString& staged) { return CopyFile(ConfigStorage::Path(), staged, FALSE) != FALSE; })) ReportStorageError(GetLastError(), picker.GetPathName());
  break;
 }
 case 4: {
  if (m_updateQuery.Busy()) break;
  if (m_updateQuery.Request([](CString& tag) { return FetchRelease(tag); })) {
   m_settingsButtons[4].EnableWindow(FALSE);
   SetUpdateStatus(Localization::Get(L"settings.checking"));
   SetTimer(0x2506, 100, NULL);
  } else SetUpdateStatus(Localization::Get(L"settings.update_failed"), false, true);
  break;
 }
 }
}
void CPage5::OnTimer(UINT_PTR id)
{
 if (id != 0x2506) { CModernDialog::OnTimer(id); return; }
 auto result = m_updateQuery.Take(); if (!result && m_updateQuery.Busy()) return;
 KillTimer(id); m_settingsButtons[4].EnableWindow(TRUE);
 UpdateRelease::VersionParts latest, current;
 if (!result || !result->succeeded || !UpdateRelease::Version((LPCSTR)CStringA(result->value), latest) || !UpdateRelease::Version((LPCSTR)CStringA(AppVersion::DisplayVersion()), current)) {
  SetUpdateStatus(Localization::Get(L"settings.update_failed"), false, true); return;
 }
 const bool found = latest > current;
 SetUpdateStatus(found ? Localization::Format(L"settings.update_found", (LPCWSTR)result->value) : Localization::Get(L"settings.up_to_date"), found);
}
void CPage5::SwitchStorage()
{
 CPage1* page = g_MainTab->GetPage1();
 if (theApp.HasPendingConfigImport() || !page->CanImportAllConfig()) return;
 bool portable = ConfigStorage::Path().CompareNoCase(ConfigStorage::PortablePath()) == 0;
 CString target = portable ? ConfigStorage::UserPath() : ConfigStorage::PortablePath();
 if (target.IsEmpty()) { ReportStorageError(ERROR_PATH_NOT_FOUND); return; }
 CString title = Localization::Get(portable ? L"settings.use_user" : L"settings.use_portable");
 CString summary = Localization::Format(L"settings.switch_confirm", (LPCTSTR)target);
 if (MessageBox(summary, title, MB_OKCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2) != IDOK) return;
 if (page->HasUnsavedProfileChanges() && !page->ConfirmDiscardUnsavedChanges()) return;
 std::unique_ptr<ConfigImport::Pending> pending(new ConfigImport::Pending);
 CString error;
 if (!pending->PrepareStorageSwitch(!portable, error) || !pending->ArmRestart(error)) {
  MessageBox(error, title, MB_ICONERROR); return;
 }
 theApp.ScheduleConfigImport(std::move(pending));
 GetTopLevelParent()->SendMessage(WM_CONFIG_IMPORT_RESTART);
}
