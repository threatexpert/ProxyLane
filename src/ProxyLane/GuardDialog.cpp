#include "stdafx.h"
#include "GuardPolicy.h"
#include "GuardGroup.h"
#include "ModernUI.h"
#include "Localization.h"
#include "resource.h"
#include <afxdialogex.h>
#include <afxdlgs.h>
#include <sddl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <thread>
#include <tuple>

namespace Guard
{
namespace
{
Text Content(CWnd &w, int id)
{
    CString s;
    w.GetDlgItemText(id, s);
    s.Trim();
    return Text(s);
}
void ShowError(CWnd &w, const Error &e)
{
    w.MessageBox(e.message.c_str(), L"ProxyLane", MB_ICONWARNING);
}
struct Job
{
    std::thread thread;
    std::atomic<bool> stop{false}, done{false};
    Text error;
    ~Job()
    {
        Cancel();
    }
    void Cancel()
    {
        stop = true;
        if (thread.joinable())
            thread.join();
        done = false;
    }
    void Start(std::function<void()> fn)
    {
        Cancel();
        stop = false;
        error.clear();
        thread = std::thread([this, fn] {
            HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
            try
            {
                Check(hr);
                fn();
            }
            catch (const Error &e)
            {
                error = e.message;
            }
            catch (...)
            {
                error = L"Protection operation failed";
            }
            if (SUCCEEDED(hr))
                CoUninitialize();
            done = true;
        });
    }
    bool Finished()
    {
        if (!done)
            return false;
        thread.join();
        done = false;
        return true;
    }
    bool Active()
    {
        return thread.joinable();
    }
};
struct Dialog : CModernDialog
{
    HANDLE owner;
    std::map<int, CModernButton> buttons;
    CCardFrame listFrame;
    Dialog(UINT id, HANDLE owner, CWnd *parent = nullptr) : CModernDialog(id, parent), owner(owner)
    {
    }
    void ApplyControlMetrics()
    {
        const int height = UiTheme::ScaleForWindow(m_hWnd, UiTheme::ControlHeightDip);
        auto setHeight = [&](CWnd *control) {
            if (!control) return;
            CRect rect;
            control->GetWindowRect(rect);
            control->SetWindowPos(nullptr, 0, 0, rect.Width(), height, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        };
        for (auto &button : buttons)
            setHeight(&button.second);
        for (int id : {IDC_GUARD_WATCH, IDC_GUARD_RECURSIVE, IDC_GUARD_PATH, IDC_GUARD_GROUP, IDC_GUARD_SEARCH})
            setHeight(GetDlgItem(id));
    }
    void LayoutPathFilters()
    {
        CRect search;
        GetDlgItem(IDC_GUARD_SEARCH)->GetWindowRect(search);
        ScreenToClient(search);
        for (int id : {IDC_GUARD_SCOPE, IDC_GUARD_FILTER})
        {
            CWnd *combo = GetDlgItem(id);
            CRect rect;
            combo->GetWindowRect(rect);
            // Resizing a native dropdown resets its field height. Size the popup first, then move the field.
            combo->SetWindowPos(nullptr, 0, 0, rect.Width(), UiTheme::ScaleForWindow(m_hWnd, 180),
                                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
            combo->SendMessage(CB_SETITEMHEIGHT, static_cast<WPARAM>(-1),
                               UiTheme::ScaleForWindow(m_hWnd, UiTheme::ComboSelectionHeightDip));
            combo->GetWindowRect(rect);
            ScreenToClient(rect);
            combo->SetWindowPos(nullptr, rect.left, search.top + (search.Height() - rect.Height()) / 2, 0, 0,
                                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }
    BOOL OnInitDialog() override
    {
        CModernDialog::OnInitDialog();
        for (int id : {IDC_GUARD_ADD, IDC_GUARD_EDIT, IDC_GUARD_REMOVE, IDC_GUARD_RENAME,
                       IDC_GUARD_DETAILS, IDC_GUARD_EXAMPLES, IDC_GUARD_PATH_MODE, IDC_GUARD_SAVE, IDC_GUARD_EXE, IDC_GUARD_FOLDER,
                       IDC_GUARD_CANCEL_WORK, IDC_GUARD_PREVIEW, IDC_GUARD_RECHECK, IDC_GUARD_CLEAN, IDOK, IDCANCEL})
        {
            if (!GetDlgItem(id))
                continue;
            auto &button = buttons[id];
            button.SubclassDlgItem(id, this);
            if (id == IDC_GUARD_SAVE || (id == IDOK && m_templateId != IDD_GUARD_PATHS))
                button.SetVisualStyle(CModernButton::STYLE_PRIMARY);
        }
        if (GetDlgItem(IDC_GUARD_LIST_FRAME))
        {
            listFrame.SubclassDlgItem(IDC_GUARD_LIST_FRAME, this);
            listFrame.SetWindowPos(&wndBottom, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE);
        }
        ApplyControlMetrics();
        SetDefID(m_templateId == IDD_GUARD_MANAGER ? IDC_GUARD_SAVE : IDOK);
        SetTimer(1, 400, nullptr);
        return TRUE;
    }
    BOOL UsesSecondaryText(UINT id) const override
    {
        return id == IDC_GUARD_HINT || id == IDC_GUARD_STATUS;
    }
    void StyleList(CListCtrl &list)
    {
        list.SetExtendedStyle(LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_INFOTIP);
        list.SetBkColor(UiTheme::PageBackground());
        list.SetTextBkColor(UiTheme::PageBackground());
        list.SetTextColor(UiTheme::TextPrimary());
    }
    void Label(int id, LPCWSTR zh, LPCWSTR en)
    {
        SetDlgItemText(id, T(zh, en));
    }
    virtual void Tick()
    {
    }
    LRESULT WindowProc(UINT msg, WPARAM w, LPARAM l) override
    {
        if (msg == WM_DPICHANGED && !buttons.empty())
        {
            LRESULT result = CModernDialog::WindowProc(msg, w, l);
            ApplyControlMetrics();
            if (m_templateId == IDD_GUARD_PATHS) LayoutPathFilters();
            return result;
        }
        if (msg == WM_TIMER && w == 1)
        {
            if (WaitForSingleObject(owner, 0) == WAIT_OBJECT_0)
            {
                if (IsWindowEnabled())
                    EndDialog(IDCANCEL);
                return 0;
            }
            try
            {
                Tick();
            }
            catch (const Error &e)
            {
                SetDlgItemText(IDC_GUARD_STATUS, e.message.c_str());
            }
            return 0;
        }
        return CModernDialog::WindowProc(msg, w, l);
    }
};
struct Editor : Dialog
{
    Rule r;
    std::vector<Rule> inputRules;
    bool multiple = false;
    Text stateFolder;
    bool rename;
    Job preview;
    int closeAfterPreview = 0;
    std::vector<Text> scannedPaths, displayedPaths;
    size_t skipped = 0, errors = 0;
    bool previewCurrent = false;
    CListCtrl previewList;
    CToolTipCtrl pathTip;
    int hoverRow = -1;
    Editor(HANDLE o, CWnd *p, const Rule &r, const Text &root, bool rename = false)
        : Dialog(rename ? IDD_GUARD_GROUP_EDIT : IDD_GUARD_EDITOR, o, p), r(r), stateFolder(StateFolder(root)), rename(rename)
    {
    }
    ~Editor()
    {
        preview.Cancel();
    }
    std::vector<Rule> Input()
    {
        Rule base;
        base.group = Content(*this, IDC_GUARD_GROUP);
        base.recursive = IsDlgButtonChecked(IDC_GUARD_RECURSIVE) == BST_CHECKED;
        if (!multiple)
        {
            base.path = Content(*this, IDC_GUARD_PATH);
            base.Prepare();
            return {base};
        }

        CString contents;
        GetDlgItemText(IDC_GUARD_PATH_LINES, contents);
        Text lines(contents.GetString());
        std::vector<Rule> rules;
        std::map<Text, Paths, Less> seen;
        size_t start = 0;
        for (unsigned number = 1; start < lines.size(); ++number)
        {
            size_t end = lines.find_first_of(L"\r\n", start);
            CString path(lines.substr(start, end == Text::npos ? end : end - start).c_str());
            path.Trim();
            int space = path.FindOneOf(L" \t");
            CString prefix = space < 0 ? CString() : path.Left(space);
            if (prefix == L"组" || prefix.CompareNoCase(L"Group") == 0)
            {
                CString group = path.Mid(space + 1);
                group.Trim();
                base.group = group.GetString();
            }
            else if (!path.IsEmpty())
            {
                Rule rule = base;
                if (path.GetLength() >= 2 && path[0] == L'"' && path[path.GetLength() - 1] == L'"')
                    path = path.Mid(1, path.GetLength() - 2);
                rule.path = path.GetString();
                try { rule.Prepare(); }
                catch (const Error &e)
                {
                    auto *field = GetDlgItem(IDC_GUARD_PATH_LINES);
                    field->SetFocus();
                    field->SendMessage(EM_SETSEL, start, end == Text::npos ? lines.size() : end);
                    CString message;
                    message.Format(T(L"第 %u 行：%s", L"Line %u: %s"), number, e.message.c_str());
                    throw Error{message.GetString()};
                }
                if (seen[rule.group].insert(rule.expandedPath).second)
                    rules.push_back(std::move(rule));
            }
            if (end == Text::npos) break;
            start = end + 1;
            if (lines[end] == L'\r' && start < lines.size() && lines[start] == L'\n') ++start;
        }
        if (rules.empty())
            throw Error{T(L"请每行输入一条程序路径或匹配模式。", L"Enter one program path or pattern per line.")};
        return rules;
    }
    void ShiftControls(std::initializer_list<int> ids, int delta)
    {
        for (int id : ids)
        {
            auto *control = GetDlgItem(id);
            CRect rect;
            control->GetWindowRect(rect);
            ScreenToClient(rect);
            control->SetWindowPos(nullptr, rect.left, rect.top + delta, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
        CRect window;
        GetWindowRect(window);
        window.bottom += delta;
        MONITORINFO monitor = {sizeof(monitor)};
        if (GetMonitorInfo(MonitorFromWindow(m_hWnd, MONITOR_DEFAULTTONEAREST), &monitor) && window.bottom > monitor.rcWork.bottom)
            window.OffsetRect(0, (std::max)(monitor.rcWork.top - window.top, monitor.rcWork.bottom - window.bottom));
        MoveWindow(window);
    }
    void ToggleMode()
    {
        auto *single = GetDlgItem(IDC_GUARD_PATH);
        auto *lines = GetDlgItem(IDC_GUARD_PATH_LINES);
        CRect singleRect, multiRect;
        single->GetWindowRect(singleRect);
        lines->GetWindowRect(multiRect);
        multiple = !multiple;
        RuleChanged();
        if (multiple && !lines->GetWindowTextLength())
            SetDlgItemText(IDC_GUARD_PATH_LINES, Content(*this, IDC_GUARD_PATH).c_str());
        ShiftControls({IDC_GUARD_EXE, IDC_GUARD_FOLDER, IDC_GUARD_RECURSIVE, IDC_GUARD_EXAMPLES,
                       IDC_GUARD_GROUP_LABEL, IDC_GUARD_GROUP, IDC_GUARD_PREVIEW, IDC_GUARD_STATUS,
                       IDC_GUARD_LIST_FRAME, IDC_GUARD_LIST, IDOK, IDCANCEL},
                      (multiple ? 1 : -1) * (multiRect.Height() - singleRect.Height()));
        single->ShowWindow(multiple ? SW_HIDE : SW_SHOW);
        lines->ShowWindow(multiple ? SW_SHOW : SW_HIDE);
        SetDlgItemText(IDC_GUARD_PATH_LABEL, multiple ? T(L"每行一条路径", L"One per line") : T(L"程序路径", L"Program path"));
        SetDlgItemText(IDC_GUARD_PATH_MODE, multiple ? T(L"切换为单条", L"Single path") : T(L"切换为多条", L"Multiple paths"));
        SetDlgItemText(IDC_GUARD_STATUS, multiple
            ? T(L"每行一条路径。可粘贴“组 GPT”这样的分组行。", L"One path per line. Use a heading such as “Group GPT” to change groups.")
            : T(L"示例：%LOCALAPPDATA%\\OpenAI\\*.exe", L"Example: %LOCALAPPDATA%\\OpenAI\\*.exe"));
        (multiple ? lines : single)->SetFocus();
    }
    void FillExamples()
    {
        static const struct { LPCWSTR group, path; } examples[] = {
            {L"AGY", LR"(%LOCALAPPDATA%\agy\*.exe)"},
            {L"AGY", LR"(%LOCALAPPDATA%\antigravity*\*.exe)"},
            {L"AGY", LR"(%LOCALAPPDATA%\Programs\antigravity\*.exe)"},
            {L"GPT", LR"(%ProgramFiles%\WindowsApps\OpenAI.Codex*\*.exe)"},
            {L"GPT", LR"(%LOCALAPPDATA%\OpenAI\*.exe)"},
            {L"GPT", LR"(%USERPROFILE%\.codex\.sandbox-bin\*.exe)"},
            {L"GPT", LR"(%USERPROFILE%\.codex\plugins\*.exe)"},
            {L"Claude", LR"(%LOCALAPPDATA%\Packages\AnthropicPBC.*\*.exe)"},
            {L"Claude", LR"(%ProgramFiles%\WindowsApps\AnthropicPBC.*\*.exe)"}
        };
        Text contents, group;
        for (const auto &example : examples)
        {
            if (group != example.group)
            {
                group = example.group;
                if (!contents.empty()) contents += L"\r\n";
                contents += T(L"组 ", L"Group ") + group + L"\r\n";
            }
            contents += example.path;
            contents += L"\r\n";
        }
        if (!multiple) ToggleMode();
        RuleChanged();
        auto *lines = static_cast<CEdit *>(GetDlgItem(IDC_GUARD_PATH_LINES));
        lines->SetWindowText(contents.c_str());
        lines->SetSel(0, 0);
        lines->SetFocus();
        GetDlgItem(IDC_GUARD_EXAMPLES)->EnableWindow(FALSE);
    }
    void Picked(const Text &path)
    {
        if (!multiple) { SetDlgItemText(IDC_GUARD_PATH, path.c_str()); return; }
        auto *lines = static_cast<CEdit *>(GetDlgItem(IDC_GUARD_PATH_LINES));
        int length = lines->GetWindowTextLength();
        lines->SetSel(length, length);
        lines->ReplaceSel(((length ? L"\r\n" : L"") + path).c_str(), TRUE);
    }
    BOOL OnInitDialog() override
    {
        Dialog::OnInitDialog();
        SetWindowText(rename ? T(L"设置分组", L"Set group") : T(L"程序路径规则", L"Program path rule"));
        Label(IDOK, L"确定", L"OK");
        Label(IDCANCEL, L"取消", L"Cancel");
        Label(IDC_GUARD_GROUP_LABEL, L"分组（可选）", L"Group (optional)");
        if (!rename)
            CheckDlgButton(IDC_GUARD_RECURSIVE, r.recursive ? BST_CHECKED : BST_UNCHECKED);
        SetDlgItemText(IDC_GUARD_GROUP, r.group.c_str());
        if (!rename)
        {
            previewList.SubclassDlgItem(IDC_GUARD_LIST, this);
            StyleList(previewList);
            previewList.SetExtendedStyle(previewList.GetExtendedStyle() & ~LVS_EX_INFOTIP);
            if (pathTip.Create(this, TTS_ALWAYSTIP | TTS_NOPREFIX))
            {
                pathTip.AddTool(&previewList, LPSTR_TEXTCALLBACK);
                pathTip.SetMaxTipWidth(UiTheme::ScaleForWindow(m_hWnd, 640));
                pathTip.Activate(FALSE);
            }
            CRect bounds;
            previewList.GetClientRect(bounds);
            int width = bounds.Width() - GetSystemMetrics(SM_CXVSCROLL);
            int nameWidth = width / 4;
            previewList.InsertColumn(0, T(L"程序文件", L"File name"), LVCFMT_LEFT, nameWidth);
            previewList.InsertColumn(1, T(L"完整路径", L"Full path"), LVCFMT_LEFT, width - nameWidth);
            Label(IDC_GUARD_PATH_LABEL, L"程序路径", L"Program path");
            Label(IDC_GUARD_EXE, L"选择文件…", L"Browse file…");
            Label(IDC_GUARD_FOLDER, L"选择目录…", L"Browse folder…");
            Label(IDC_GUARD_RECURSIVE, L"包含子目录", L"Include subdirectories");
            Label(IDC_GUARD_PREVIEW, L"预览匹配", L"Preview");
            Label(IDC_GUARD_EXAMPLES, L"填入示例规则", L"Fill in examples");
            Label(IDC_GUARD_PATH_MODE, L"切换为多条", L"Multiple paths");
            GetDlgItem(IDC_GUARD_PATH_MODE)->ShowWindow(r.path.empty() ? SW_SHOW : SW_HIDE);
            GetDlgItem(IDC_GUARD_PATH_LINES)->SendMessage(EM_SETLIMITTEXT, 0);
            GetDlgItem(IDC_GUARD_EXAMPLES)->ShowWindow(r.path.empty() ? SW_SHOW : SW_HIDE);
            SetDlgItemText(IDC_GUARD_PATH, r.path.c_str());
            SetDlgItemText(IDC_GUARD_STATUS, T(L"示例：%LOCALAPPDATA%\\OpenAI\\*.exe", L"Example: %LOCALAPPDATA%\\OpenAI\\*.exe"));
        }
        return TRUE;
    }
    void OnOK() override
    {
        try
        {
            if (rename)
            {
                r.group = Content(*this, IDC_GUARD_GROUP);
            }
            else
                inputRules = Input();
            if (preview.Active()) { closeAfterPreview = IDOK; preview.stop = true; }
            else CDialog::OnOK();
        }
        catch (const Error &e)
        {
            ShowError(*this, e);
        }
    }
    void OnCancel() override
    {
        if (preview.Active()) { closeAfterPreview = IDCANCEL; preview.stop = true; }
        else CDialog::OnCancel();
    }
    void ExpandPreview()
    {
        if (previewList.GetStyle() & WS_VISIBLE) return;
        CRect frame, button;
        listFrame.GetWindowRect(frame);
        GetDlgItem(IDC_GUARD_PREVIEW)->GetWindowRect(button);
        const int extra = frame.Height() + frame.top - button.bottom;
        ShiftControls({IDOK, IDCANCEL}, extra);
        listFrame.ShowWindow(SW_SHOWNA);
        previewList.ShowWindow(SW_SHOWNA);
    }
    void HoverRow(int row)
    {
        if (row == hoverRow || !pathTip.GetSafeHwnd()) return;
        pathTip.Activate(FALSE);
        hoverRow = row;
        if (row >= 0) pathTip.Activate(TRUE);
    }
    BOOL PreTranslateMessage(MSG *message) override
    {
        if (pathTip.GetSafeHwnd())
        {
            if (message->message == WM_MOUSEMOVE)
            {
                int row = -1;
                if (message->hwnd == previewList.GetSafeHwnd())
                {
                    LVHITTESTINFO hit = {};
                    hit.pt = CPoint(static_cast<short>(LOWORD(message->lParam)), static_cast<short>(HIWORD(message->lParam)));
                    row = previewList.SubItemHitTest(&hit);
                }
                HoverRow(row);
            }
            else if (message->message == WM_MOUSEWHEEL || message->message == WM_MOUSEHWHEEL ||
                     message->message == WM_LBUTTONDOWN || message->message == WM_KEYDOWN)
                HoverRow(-1);
            pathTip.RelayEvent(message);
        }
        return Dialog::PreTranslateMessage(message);
    }
    void ClearPreviewRows()
    {
        HoverRow(-1);
        previewList.SetItemState(-1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        previewList.SetItemCountEx(0);
        displayedPaths.clear();
    }
    void RuleChanged()
    {
        if (!previewCurrent) return;
        previewCurrent = false;
        ClearPreviewRows();
        if (preview.Active())
        {
            preview.stop = true;
            GetDlgItem(IDC_GUARD_PREVIEW)->EnableWindow(FALSE);
        }
        SetDlgItemText(IDC_GUARD_STATUS, T(L"规则已更改，点击“预览匹配”查看结果。", L"Rule changed. Preview again to see matches."));
    }
    void Preview()
    {
        if (preview.Active()) { preview.stop = true; return; }
        auto rules = Input();
        ExpandPreview();
        ClearPreviewRows();
        previewCurrent = true;
        Label(IDC_GUARD_PREVIEW, L"取消预览", L"Cancel preview");
        GetDlgItem(IDC_GUARD_FOLDER)->EnableWindow(FALSE);
        GetDlgItem(IDC_GUARD_EXE)->EnableWindow(FALSE);
        preview.Start([this, rules = std::move(rules)] {
            scannedPaths.clear();
            skipped = errors = 0;
            Paths seen;
            Visitor visit{[this] { return preview.stop.load(); }, [](const Text &) {},
                [&](const Text &p) {
                    if (!seen.insert(p).second) return;
                    if (Self(p)) ++skipped;
                    else scannedPaths.push_back(p);
                },
                [this](const Text &, DWORD) { ++errors; }};
            for (const auto &rule : rules)
            {
                if (preview.stop) break;
                Scan(rule, stateFolder, visit);
            }
        });
        SetDlgItemText(IDC_GUARD_STATUS, T(L"正在预览…", L"Checking paths…"));
    }
    void Tick() override
    {
        if (preview.Finished())
        {
            if (closeAfterPreview) { EndDialog(closeAfterPreview); return; }
            Label(IDC_GUARD_PREVIEW, L"预览匹配", L"Preview");
            GetDlgItem(IDC_GUARD_FOLDER)->EnableWindow(TRUE);
            GetDlgItem(IDC_GUARD_EXE)->EnableWindow(TRUE);
            GetDlgItem(IDC_GUARD_PREVIEW)->EnableWindow(TRUE);
            if (!previewCurrent || preview.stop || !preview.error.empty())
                scannedPaths.clear();
            if (!previewCurrent) return;
            if (preview.stop) { SetDlgItemText(IDC_GUARD_STATUS, T(L"已取消预览", L"Preview cancelled")); return; }
            displayedPaths.swap(scannedPaths);
            previewList.SetItemCountEx(static_cast<int>(displayedPaths.size()));
            CString s;
            s.Format(T(L"匹配 %u · 跳过自身 %u · 无法读取 %u", L"Matches %u · PL excluded %u · Unreadable %u"),
                     (UINT)displayedPaths.size(), (UINT)skipped, (UINT)errors);
            SetDlgItemText(IDC_GUARD_STATUS, preview.error.empty() ? s.GetString() : preview.error.c_str());
        }
    }
    BOOL OnNotify(WPARAM w, LPARAM l, LRESULT *result) override
    {
        auto header = reinterpret_cast<NMHDR *>(l);
        if (header->hwndFrom == pathTip.GetSafeHwnd() && header->code == TTN_NEEDTEXT)
        {
            auto tip = reinterpret_cast<NMTTDISPINFO *>(l);
            if (hoverRow >= 0 && size_t(hoverRow) < displayedPaths.size())
                tip->lpszText = const_cast<LPWSTR>(displayedPaths[hoverRow].c_str());
            *result = 0;
            return TRUE;
        }
        if (header->idFrom == IDC_GUARD_LIST && header->code == LVN_GETDISPINFO)
        {
            auto &item = reinterpret_cast<NMLVDISPINFO *>(l)->item;
            if ((item.mask & LVIF_TEXT) && item.iItem >= 0 && size_t(item.iItem) < displayedPaths.size())
            {
                const Text &path = displayedPaths[item.iItem];
                size_t start = item.iSubItem == 0 ? path.find_last_of(L"\\/") + 1 : 0;
                lstrcpynW(item.pszText, path.c_str() + start, item.cchTextMax);
            }
            *result = 0;
            return TRUE;
        }
        return Dialog::OnNotify(w, l, result);
    }
    BOOL OnCommand(WPARAM w, LPARAM l) override
    {
        try
        {
            switch (LOWORD(w))
            {
            case IDC_GUARD_PATH_MODE:
                if (!rename && r.path.empty()) ToggleMode();
                return TRUE;
            case IDC_GUARD_EXAMPLES:
                if (!rename && r.path.empty() && GetDlgItem(IDC_GUARD_EXAMPLES)->IsWindowEnabled())
                    FillExamples();
                return TRUE;
            case IDC_GUARD_GROUP:
            case IDC_GUARD_PATH:
            case IDC_GUARD_PATH_LINES:
            case IDC_GUARD_RECURSIVE: {
                // Reflect the click first so the shared toggle reports its new state.
                BOOL handled = Dialog::OnCommand(w, l);
                if (!rename && r.path.empty() && (HIWORD(w) == EN_CHANGE || HIWORD(w) == BN_CLICKED))
                    GetDlgItem(IDC_GUARD_EXAMPLES)->EnableWindow(Content(*this, IDC_GUARD_PATH).empty() &&
                        Content(*this, IDC_GUARD_PATH_LINES).empty() && Content(*this, IDC_GUARD_GROUP) == r.group &&
                        (IsDlgButtonChecked(IDC_GUARD_RECURSIVE) == BST_CHECKED) == r.recursive);
                if (((LOWORD(w) == IDC_GUARD_PATH || LOWORD(w) == IDC_GUARD_PATH_LINES) && HIWORD(w) == EN_CHANGE) ||
                    (LOWORD(w) == IDC_GUARD_RECURSIVE && HIWORD(w) == BN_CLICKED))
                    RuleChanged();
                return handled;
            }
            case IDC_GUARD_EXE: {
                CFileDialog f(TRUE, nullptr, nullptr, OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR, T(L"所有文件 (*.*)|*.*||", L"All files (*.*)|*.*||"), this);
                if (f.DoModal() == IDOK)
                {
                    Picked(Text(f.GetPathName()));
                }
                return TRUE;
            }
            case IDC_GUARD_FOLDER: {
                CFolderPickerDialog f(nullptr, OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR, this);
                if (f.DoModal() == IDOK)
                {
                    Picked(Join(Text(f.GetPathName()), L"*.exe"));
                }
                return TRUE;
            }
            case IDC_GUARD_PREVIEW:
                Preview();
                return TRUE;
            }
        }
        catch (const Error &e)
        {
            ShowError(*this, e);
            return TRUE;
        }
        return Dialog::OnCommand(w, l);
    }
};
LPCWSTR State(const Text &s)
{
    if (s == L"active")
        return T(L"规则已启用", L"Rule enabled");
    if (s == L"failed")
        return T(L"失败", L"Failed");
    if (s == L"self")
        return T(L"跳过 PL 自身", L"PL excluded");
    if (s == L"missing")
        return T(L"路径消失，待清理", L"Missing");
    if (s == L"offline")
        return T(L"卷离线", L"Volume offline");
    return T(L"处理中", L"Pending");
}
struct Details : Dialog
{
    Text root;
    std::vector<Rule> selected;
    Worker *worker;
    CSoftCombo scopeControl, filterControl;
    struct PathRow { Entry entry; Text groups; bool matchesSelection; };
    std::vector<PathRow> rows, fetched;
    std::vector<size_t> visible;
    Job job;
    Details(HANDLE o, CWnd *p, const Text &root, const std::vector<Rule> &rules, Worker *w)
        : Dialog(IDD_GUARD_PATHS, o, p), root(root), selected(rules), worker(w)
    {
    }
    ~Details()
    {
        job.Cancel();
    }
    void Fetch()
    {
        job.Start([this] {
            fetched.clear();
            auto ledger = ReadLedger(root, [this] { return job.stop.load(); });
            if (ledger.empty())
                return;
            const auto saved = Load(root, true);
            auto fw = StoreFirewall(saved);
            auto health = fw->Health();
            const auto snapshot = fw->Inspect(&saved);
            for (auto &pair : ledger)
            {
                if (job.stop)
                    return;
                auto e = pair.second;
                bool matches = std::any_of(selected.begin(), selected.end(), [&](const Rule &rule) {
                    return rule.Matches(e.path);
                });
                if (e.state == L"active")
                    try
                    {
                        if (!snapshot.verified.count(e.path))
                            fw->Verify(e.path);
                        if (!health.empty())
                            throw Error{health};
                    }
                    catch (const Error &err)
                    {
                        e.state = L"failed";
                        e.error = err.message;
                    }
                auto groups = saved.GroupsFor(e.path);
                fetched.push_back({std::move(e), std::move(groups), matches});
            }
        });
    }
    BOOL OnInitDialog() override
    {
        Dialog::OnInitDialog();
        SetWindowText(T(L"规则匹配的程序", L"Programs matched by rules"));
        Label(IDC_GUARD_SCOPE_LABEL, L"查看范围", L"Show");
        Label(IDC_GUARD_PATH_LABEL, L"搜索路径", L"Search paths");
        Label(IDC_GUARD_CLEAN, L"清理全部失效路径…", L"Clean missing paths…");
        Label(IDC_GUARD_RECHECK, L"重新核对", L"Recheck");
        Label(IDOK, L"关闭", L"Close");
        auto &list = *(CListCtrl *)GetDlgItem(IDC_GUARD_LIST);
        StyleList(list);
        CRect bounds;
        list.GetClientRect(bounds);
        const int width = bounds.Width() - GetSystemMetrics(SM_CXVSCROLL);
        list.InsertColumn(0, T(L"程序路径", L"Program path"), LVCFMT_LEFT, width * 44 / 100);
        list.InsertColumn(1, T(L"分组", L"Group"), LVCFMT_LEFT, width * 16 / 100);
        list.InsertColumn(2, T(L"保护状态", L"Protection status"), LVCFMT_LEFT, width * 18 / 100);
        list.InsertColumn(3, T(L"原因", L"Reason"), LVCFMT_LEFT, width * 22 / 100);
        scopeControl.SubclassDlgItem(IDC_GUARD_SCOPE, this);
        scopeControl.AddString(T(L"全部规则", L"All rules"));
        if (!selected.empty())
        {
            CString scope;
            scope.Format(T(L"选中的 %u 条规则", L"Selected rules (%u)"), (UINT)selected.size());
            scopeControl.AddString(scope);
            scopeControl.SetCurSel(1);
        }
        else
        {
            scopeControl.SetCurSel(0);
            scopeControl.EnableWindow(FALSE);
        }
        filterControl.SubclassDlgItem(IDC_GUARD_FILTER, this);
        for (auto s : {T(L"全部状态", L"All statuses"), State(L"failed"), State(L"self"), State(L"missing"), State(L"offline")})
            filterControl.AddString(s);
        filterControl.SetCurSel(0);
        LayoutPathFilters();
        if (!worker)
            GetDlgItem(IDC_GUARD_CLEAN)->ShowWindow(SW_HIDE);
        SetDlgItemText(IDC_GUARD_STATUS, T(L"正在核对…", L"Checking…"));
        Fetch();
        return TRUE;
    }
    void Filter()
    {
        if (!scopeControl.GetSafeHwnd() || !filterControl.GetSafeHwnd())
            return;
        bool selectedOnly = scopeControl.GetCurSel() == 1;
        int f = filterControl.GetCurSel();
        LPCWSTR states[] = {L"", L"failed", L"self", L"missing", L"offline"};
        CString text(Content(*this, IDC_GUARD_SEARCH).c_str());
        text.MakeLower();
        visible.clear();
        for (size_t i = 0; i < rows.size(); ++i)
        {
            if (selectedOnly && !rows[i].matchesSelection) continue;
            CString p(rows[i].entry.path.c_str());
            p.MakeLower();
            if ((f <= 0 || rows[i].entry.state == states[f]) && p.Find(text) >= 0)
                visible.push_back(i);
        }
        auto list = (CListCtrl *)GetDlgItem(IDC_GUARD_LIST);
        list->SetItemCountEx((int)visible.size());
        list->Invalidate();
        CString s;
        s.Format(T(L"%u 个路径", L"%u paths"), (UINT)visible.size());
        SetDlgItemText(IDC_GUARD_STATUS, s);
    }
    void Tick() override
    {
        if (job.Finished())
        {
            rows.swap(fetched);
            Filter();
            if (!job.error.empty())
                SetDlgItemText(IDC_GUARD_STATUS, job.error.c_str());
        }
    }
    BOOL OnNotify(WPARAM w, LPARAM l, LRESULT *result) override
    {
        NMHDR *n = (NMHDR *)l;
        if (n->idFrom == IDC_GUARD_LIST && n->code == LVN_GETDISPINFO)
        {
            auto &i = ((NMLVDISPINFO *)l)->item;
            if ((i.mask & LVIF_TEXT) && i.iItem >= 0 && size_t(i.iItem) < visible.size())
            {
                const auto &row = rows[visible[i.iItem]];
                LPCWSTR columns[] = {row.entry.path.c_str(),
                                     row.groups.empty() ? T(L"未分组", L"Ungrouped") : row.groups.c_str(),
                                     State(row.entry.state), row.entry.error.c_str()};
                if (i.iSubItem >= 0 && i.iSubItem < _countof(columns))
                    lstrcpynW(i.pszText, columns[i.iSubItem], i.cchTextMax);
            }
            *result = 0;
            return TRUE;
        }
        return Dialog::OnNotify(w, l, result);
    }
    BOOL OnCommand(WPARAM w, LPARAM l) override
    {
        if ((LOWORD(w) == IDC_GUARD_SEARCH && HIWORD(w) == EN_CHANGE) ||
            ((LOWORD(w) == IDC_GUARD_SCOPE || LOWORD(w) == IDC_GUARD_FILTER) && HIWORD(w) == CBN_SELCHANGE))
        {
            Filter();
            return TRUE;
        }
        if (LOWORD(w) == IDC_GUARD_RECHECK)
        {
            if (worker)
            {
                worker->Refresh();
                EndDialog(IDOK);
            }
            else
                Fetch();
            return TRUE;
        }
        if (LOWORD(w) == IDC_GUARD_CLEAN && worker)
        {
            if (MessageBox(
                    T(L"立即清理所有组中已确认消失的路径？", L"Clean confirmed missing paths across all groups now?"),
                    L"ProxyLane", MB_OKCANCEL) == IDOK)
            {
                worker->Refresh(true);
                EndDialog(IDOK);
            }
            return TRUE;
        }
        return Dialog::OnCommand(w, l);
    }
};
struct Manager : Dialog
{
    static constexpr UINT activateMessage = WM_APP + 147;
    HANDLE showWait = nullptr;
    static void CALLBACK ShowRequested(void *window, BOOLEAN)
    {
        ::PostMessageW(static_cast<HWND>(window), activateMessage, 0, 0);
    }
    void ActivateManager()
    {
        if (IsIconic()) ShowWindow(SW_RESTORE);
        else if (!IsWindowVisible()) ShowWindow(SW_SHOWNOACTIVATE);

        HWND target = m_hWnd;
        // A modal editor, picker or confirmation may currently own the input.
        while (!::IsWindowEnabled(target))
        {
            HWND popup = ::GetLastActivePopup(target);
            if (popup == target || !::IsWindowVisible(popup)) break;
            target = popup;
        }
        if (::IsIconic(target)) ::ShowWindow(target, SW_RESTORE);
        ::SetForegroundWindow(target);
    }
    LRESULT WindowProc(UINT msg, WPARAM w, LPARAM l) override
    {
        if (msg == activateMessage) { ActivateManager(); return 0; }
        if (msg == WM_DESTROY && showWait)
        {
            UnregisterWaitEx(showWait, INVALID_HANDLE_VALUE);
            showWait = nullptr;
        }
        return Dialog::WindowProc(msg, w, l);
    }
    Text root;
    Worker &worker;
    HANDLE show, profile;
    bool dirty = false;
    Config config, saving;
    using RuleKey = std::tuple<Text, Text, bool>;
    std::map<RuleKey, Text> savedResults;
    CStatusLabel monitorState, note;
    Job loadJob, inspectJob, saveJob;
    std::atomic<unsigned> additions{0};
    static constexpr unsigned bulkConfirmationThreshold = 50;
    bool broad = false;
    bool inspecting = false;
    ULONGLONG revision = ~0ULL;
    unsigned generation = 0, loadingGeneration = 0;
    std::vector<Text> loaded;
    Text firstError, loadedError;

    Manager(HANDLE o, const Text &root, Worker &worker, HANDLE show, HANDLE profile)
        : Dialog(IDD_GUARD_MANAGER, o), root(root), worker(worker), show(show), profile(profile),
          config(Load(root, true))
    {
        for (const auto &rule : config.rules)
            savedResults.emplace(Key(rule), L"…");
    }
    static RuleKey Key(const Rule &rule)
    {
        return {rule.path, rule.group, rule.recursive};
    }
    ~Manager()
    {
        inspectJob.Cancel();
        loadJob.Cancel();
        saveJob.Cancel();
    }
    CListCtrl &List()
    {
        return *static_cast<CListCtrl *>(GetDlgItem(IDC_GUARD_RULES));
    }
    std::vector<int> Selected()
    {
        std::vector<int> indices;
        for (int i = List().GetNextItem(-1, LVNI_SELECTED); i >= 0; i = List().GetNextItem(i, LVNI_SELECTED))
            indices.push_back(i);
        return indices;
    }
    void Actions()
    {
        auto count = List().GetSelectedCount();
        bool edit = !inspecting && !saveJob.Active();
        GetDlgItem(IDC_GUARD_ADD)->EnableWindow(edit);
        GetDlgItem(IDC_GUARD_EDIT)->EnableWindow(edit && count == 1);
        GetDlgItem(IDC_GUARD_REMOVE)->EnableWindow(edit && count > 0);
        GetDlgItem(IDC_GUARD_RENAME)->EnableWindow(edit && count > 0);
        GetDlgItem(IDC_GUARD_SAVE)->EnableWindow(edit);
        GetDlgItem(IDC_GUARD_WATCH)->EnableWindow(edit);
    }
    void Render(const std::vector<int> &selected)
    {
        ++generation;
        List().SetRedraw(FALSE);
        List().DeleteAllItems();
        for (size_t i = 0; i < config.rules.size(); ++i)
        {
            auto &r = config.rules[i];
            int row = List().InsertItem((int)i, r.path.c_str());
            List().SetItemText(row, 1, r.group.c_str());
            List().SetItemText(row, 2, r.recursive ? T(L"是", L"Yes") : T(L"否", L"No"));
            auto saved = savedResults.find(Key(r));
            List().SetItemText(row, 3, saved == savedResults.end() ? T(L"待保存并应用", L"Unsaved")
                                                                  : saved->second.c_str());
        }
        for (auto i : selected)
            if (i >= 0 && i < List().GetItemCount())
                List().SetItemState(i, LVIS_SELECTED, LVIS_SELECTED);
        if (!selected.empty())
            List().EnsureVisible(selected.front(), FALSE);
        List().SetRedraw(TRUE);
        List().Invalidate();
        revision = ~0ULL;
        Actions();
    }
    void AddRules(std::vector<Rule> &rules)
    {
        std::map<Text, std::map<Text, int, Less>, Less> index;
        for (int i = 0; i < static_cast<int>(config.rules.size()); ++i)
        {
            const Rule &existing = config.rules[i];
            index[existing.group].emplace(existing.expandedPath, i);
        }
        std::vector<int> selected;
        for (auto &rule : rules)
        {
            auto &paths = index[rule.group];
            auto row = paths.emplace(rule.expandedPath, static_cast<int>(config.rules.size()));
            int i = row.first->second;
            if (row.second)
            {
                config.rules.push_back(std::move(rule));
                dirty = true;
            }
            else if (rule.recursive && !config.rules[i].recursive)
            {
                config.rules[i].recursive = true;
                dirty = true;
            }
            selected.push_back(i);
        }
        Render(selected);
    }
    BOOL OnInitDialog() override
    {
        Dialog::OnInitDialog();
        SetWindowText(T(L"防应用直连保护 · ProxyLane", L"Direct connection protection · ProxyLane"));
        Label(IDC_GUARD_WATCH, L"代理运行时，实时监视匹配路径（支持通配符）中的新增文件，并自动添加防火墙规则",
              L"While the proxy runs, watch for new files and add firewall rules for matching paths (wildcards supported)");
        monitorState.SubclassDlgItem(IDC_GUARD_MONITOR_STATE, this);
        monitorState.SetInlineStyle(TRUE);
        note.SubclassDlgItem(IDC_GUARD_STATUS, this);
        note.SetInlineStyle(TRUE);
        Label(IDC_GUARD_CANCEL_WORK, L"取消操作", L"Cancel operation");
        GetDlgItem(IDC_GUARD_CANCEL_WORK)->ShowWindow(SW_HIDE);
        Label(IDC_GUARD_SAVE, L"保存并应用", L"Save and apply");
        Label(IDCANCEL, L"关闭", L"Close");
        Label(IDC_GUARD_ADD, L"添加…", L"Add…");
        Label(IDC_GUARD_EDIT, L"编辑…", L"Edit…");
        Label(IDC_GUARD_REMOVE, L"移除", L"Remove");
        Label(IDC_GUARD_RENAME, L"设置分组…", L"Set group…");
        Label(IDC_GUARD_DETAILS, L"查看规则匹配的程序…", L"View matched programs…");
        auto &list = List();
        StyleList(list);
        CRect bounds;
        list.GetClientRect(&bounds);
        int width = bounds.Width() - GetSystemMetrics(SM_CXVSCROLL);
        list.InsertColumn(0, T(L"程序路径 / 匹配模式", L"Program path / pattern"), LVCFMT_LEFT, width * 48 / 100);
        list.InsertColumn(1, T(L"分组", L"Group"), LVCFMT_LEFT, width * 14 / 100);
        list.InsertColumn(2, T(L"含子目录", L"Recursive"), LVCFMT_LEFT, width * 12 / 100);
        list.InsertColumn(3, T(L"应用结果", L"Result"), LVCFMT_LEFT, width * 26 / 100);
        CheckDlgButton(IDC_GUARD_WATCH, config.watch ? BST_CHECKED : BST_UNCHECKED);
        Render({});
        Tick();
        // Dispatch repeat clicks through the UI message queue, including nested modal loops.
        if (!RegisterWaitForSingleObject(&showWait, show, ShowRequested, m_hWnd, INFINITE, WT_EXECUTEDEFAULT))
            showWait = nullptr;
        PostMessage(activateMessage);
        return TRUE;
    }
    void LoadResults()
    {
        // The ledger describes saved rules only, even if a draft matches an existing path.
        std::vector<std::pair<size_t, Rule>> patterns;
        for (size_t i = 0; i < config.rules.size(); ++i)
            if (savedResults.count(Key(config.rules[i])))
                patterns.emplace_back(i, config.rules[i]);
        loadingGeneration = generation;
        loadJob.Start([this, patterns = std::move(patterns), count = config.rules.size()] {
            auto ledger = ReadLedger(root, [this] { return loadJob.stop.load(); });
            loadedError.clear();
            loaded.assign(count, L"");
            for (auto &pair : ledger)
                if (pair.second.state == L"failed")
                {
                    const size_t slash = pair.first.find_last_of(L"\\/");
                    loadedError = pair.first.substr(slash + 1) + L" — " + pair.second.error;
                    if (slash != Text::npos) loadedError += L"  ·  " + pair.first;
                    break;
                }
            for (const auto &pattern : patterns)
            {
                const auto i = pattern.first;
                const auto &rule = pattern.second;
                if (!rule.pathError.empty()) { loaded[i] = rule.pathError; continue; }
                unsigned active = 0, failures = 0;
                Text why, other;
                for (const auto &pair : ledger)
                {
                    if (loadJob.stop)
                        return;
                    if (!rule.Matches(pair.first))
                        continue;
                    auto &entry = pair.second;
                    if (entry.state == L"active")
                        ++active;
                    else if (entry.state == L"failed")
                    {
                        if (!failures)
                            why = entry.error;
                        ++failures;
                    }
                    else
                        other = State(entry.state);
                }
                if (failures)
                    loaded[i] = std::to_wstring(failures) + T(L" 项失败 · ", L" failed · ") + why;
                else if (active)
                    loaded[i] = std::to_wstring(active) + T(L" 项已保护", L" protected");
                else
                    loaded[i] = other.empty() ? T(L"未匹配到程序", L"No matching programs") : other;
            }
        });
    }
    void InspectSave()
    {
        saving = config;
        saving.watch = IsDlgButtonChecked(IDC_GUARD_WATCH) == BST_CHECKED;
        additions = 0;
        broad = false;
        inspecting = true;
        inspectJob.Start([this] {
            auto cancel = [this] { return inspectJob.stop.load(); };
            auto ledger = ReadLedger(root, cancel);
            Paths added;
            Visitor visitor{cancel, [](const Text &) {}, [&](const Text &path) {
                if (!ledger.count(path) && !Self(path) && added.insert(path).second) ++additions;
            }, [](const Text &, DWORD) {}};
            for (const auto &rule : saving.rules)
            {
                if (cancel()) return;
                if (rule.root.size() == 3 && (rule.recursive || rule.expandedPath.find_first_of(L"*?") != Text::npos))
                    broad = true;
                Scan(rule, StateFolder(root), visitor);
            }
        });
        Actions();
    }
    void FinishInspection()
    {
        if (!inspectJob.Finished()) return;
        bool commit = !inspectJob.stop && inspectJob.error.empty();
        if (!inspectJob.error.empty()) ShowError(*this, {inspectJob.error});
        if (commit && (broad || additions >= bulkConfirmationThreshold))
        {
            CString prompt;
            prompt.Format(T(L"%s预计新增 %u 条 Windows 防火墙出站规则，每个程序路径一条。继续应用？",
                            L"%sThis will add an estimated %u outbound Windows Firewall rules, one per program path. Continue?"),
                          broad ? T(L"匹配范围从磁盘根目录开始。\n", L"The pattern starts at the drive root.\n") : L"",
                          additions.load());
            commit = MessageBox(prompt, T(L"确认批量添加", L"Confirm firewall rules"),
                                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
        }
        inspecting = false;
        if (commit)
        {
            saveJob.Start([this] { Commit(root, saving); });
        }
        Actions();
    }
    void Tick() override
    {
        if (!showWait && WaitForSingleObject(show, 0) == WAIT_OBJECT_0)
            ActivateManager();
        FinishInspection();
        const auto summary = ReadSummary(root);
        if (saveJob.Finished())
        {
            if (saveJob.error.empty())
            {
                config = saving;
                ++generation; // Discard any results read before this save.
                std::map<RuleKey, Text> next;
                for (size_t i = 0; i < config.rules.size(); ++i)
                {
                    auto key = Key(config.rules[i]);
                    auto saved = savedResults.find(key);
                    auto result = saved == savedResults.end() ? T(L"正在应用…", L"Applying…") : saved->second.c_str();
                    next.emplace(std::move(key), result);
                    List().SetItemText((int)i, 3, result);
                }
                savedResults.swap(next);
                dirty = false;
                // Wait for the worker to publish results for the newly saved rules.
                revision = summary.revision;
                worker.Refresh();
            }
            else
                ShowError(*this, {saveJob.error});
            Actions();
        }
        if (loadJob.Finished())
        {
            if (loadJob.error.empty() && generation == loadingGeneration)
            {
                firstError = loadedError;
                for (size_t i = 0; i < loaded.size(); ++i)
                {
                    if (loaded[i].empty()) continue;
                    savedResults[Key(config.rules[i])] = loaded[i];
                    List().SetItemText((int)i, 3, loaded[i].c_str());
                }
            }
            else if (!loadJob.error.empty())
                firstError = loadJob.error;
        }
        auto rev = summary.revision;
        auto checking = summary.checking || worker.Applying();
        if (!loadJob.Active() && rev != revision && !checking)
        {
            revision = rev;
            LoadResults();
        }
        UpdateMonitorState(summary, checking);
        CString counts;
        counts.Format(T(L"已保护 %u 个程序", L"Protected programs: %u"), summary.active);
        if (summary.failed)
            counts.AppendFormat(T(L"  ·  %u 个失败", L"  ·  Failed: %u"), summary.failed);
        UpdateText(IDC_GUARD_PROGRAM_COUNT, counts);

        CString progress;
        auto cancelButton = GetDlgItem(IDC_GUARD_CANCEL_WORK);
        cancelButton->ShowWindow((inspectJob.Active() || checking) ? SW_SHOWNA : SW_HIDE);
        if (inspectJob.Active())
            progress.Format(T(L"正在统计，预计新增 %u 条规则", L"Scanning: %u new rules found"), additions.load());
        else if (saveJob.Active() || checking)
            progress.Format(T(L"正在应用，已核对 %u 个程序", L"Applying (checked %u)"), worker.Checked());
        else if (dirty)
            progress = T(L"有未保存的更改", L"Unsaved changes");
        UpdateText(IDC_GUARD_PROGRESS, progress);

        Text problem = summary.problem;
        if (summary.failed && !firstError.empty())
        {
            if (!problem.empty()) problem += L"  ·  ";
            problem += firstError;
        }
        if (!problem.empty())
            SetInline(note, problem.c_str(), CStatusLabel::TONE_WARNING);
        else
            SetInline(note, T(L"匹配的程序会被阻断直连公网（保留本机与私网地址）。停止代理后，已添加的防火墙规则仍然生效。",
                              L"Matched programs are blocked from connecting directly to public addresses (loopback and private networks remain allowed). Existing rules stay active when the proxy stops."),
                      CStatusLabel::TONE_NEUTRAL);
    }
    void UpdateText(int id, const CString &text)
    {
        CString previous;
        GetDlgItemText(id, previous);
        if (previous != text) SetDlgItemText(id, text);
    }
    static void SetInline(CStatusLabel &label, LPCWSTR text, CStatusLabel::Tone tone)
    {
        CString previous;
        label.GetWindowText(previous);
        if (previous != text || label.GetTone() != tone) label.SetStatus(text, tone);
    }
    void UpdateMonitorState(const Summary &summary, bool checking)
    {
        if (!config.watch)
            SetInline(monitorState, T(L"文件监视未开启", L"File monitoring is off"), CStatusLabel::TONE_NEUTRAL);
        else if (savedResults.empty())
            SetInline(monitorState, T(L"文件监视等待添加规则", L"File monitoring awaits rules"), CStatusLabel::TONE_NEUTRAL);
        else if (WaitForSingleObject(profile, 0) != WAIT_OBJECT_0)
            SetInline(monitorState, T(L"文件监视等待代理启动", L"File monitoring awaits proxy startup"), CStatusLabel::TONE_INFO);
        else if (worker.Monitoring())
            SetInline(monitorState, T(L"文件监视已开启", L"File monitoring is active"), CStatusLabel::TONE_SUCCESS);
        else if (!checking && summary.applied.compare(0, 7, L"paused:") == 0)
            SetInline(monitorState, T(L"文件监视已暂停", L"File monitoring is paused"), CStatusLabel::TONE_WARNING);
        else if (!checking && (summary.failed || !summary.problem.empty()))
            SetInline(monitorState, T(L"文件监视异常", L"File monitoring needs attention"), CStatusLabel::TONE_WARNING);
        else
            SetInline(monitorState, T(L"文件监视准备中", L"Preparing file monitoring"), CStatusLabel::TONE_INFO);
    }
    void OnCancel() override
    {
        if (inspecting) { inspectJob.stop = true; return; }
        if (saveJob.Active())
            return;
        if (dirty && MessageBox(T(L"放弃未保存的更改？", L"Discard unsaved changes?"), L"ProxyLane", MB_YESNO) != IDYES)
            return;
        CDialog::OnCancel();
    }
    void OnOK() override
    {
    }
    BOOL OnNotify(WPARAM w, LPARAM l, LRESULT *result) override
    {
        auto n = (NMHDR *)l;
        if (n->idFrom == IDC_GUARD_RULES)
        {
            if (n->code == LVN_ITEMCHANGED)
                Actions();
            if (n->code == NM_DBLCLK && List().GetSelectedCount() == 1)
                PostMessage(WM_COMMAND, IDC_GUARD_EDIT);
            if (n->code == LVN_KEYDOWN)
            {
                auto key = ((NMLVKEYDOWN *)l)->wVKey;
                if (key == 'A' && GetKeyState(VK_CONTROL) < 0)
                    PostMessage(WM_COMMAND, ID_EDIT_SELECT_ALL);
                if (key == VK_DELETE)
                    PostMessage(WM_COMMAND, IDC_GUARD_REMOVE);
            }
        }
        return Dialog::OnNotify(w, l, result);
    }
    BOOL OnCommand(WPARAM w, LPARAM l) override
    {
        if (HIWORD(w) != BN_CLICKED)
            return Dialog::OnCommand(w, l);
        int id = LOWORD(w);
        if (id == IDCANCEL || id == IDOK)
            return Dialog::OnCommand(w, l);
        if (!GetDlgItem(IDC_GUARD_RULES))
            return Dialog::OnCommand(w, l);
        if (id == ID_EDIT_SELECT_ALL)
        {
            List().SetItemState(-1, LVIS_SELECTED, LVIS_SELECTED);
            return TRUE;
        }
        auto selected = Selected();
        try
        {
            if (id == IDC_GUARD_DETAILS)
            {
                std::vector<Rule> filter;
                for (auto i : selected)
                    filter.push_back(config.rules[i]);
                Details(owner, this, root, filter, &worker).DoModal();
                return TRUE;
            }
            if (id == IDC_GUARD_CANCEL_WORK)
            {
                if (inspecting) inspectJob.stop = true;
                else worker.CancelApply();
                return TRUE;
            }
            if (inspecting || saveJob.Active())
                return TRUE;
            if (id == IDC_GUARD_SAVE)
            {
                InspectSave();
                return TRUE;
            }
            if (id == IDC_GUARD_WATCH)
            {
                Dialog::OnCommand(w, l); // Reflect the click to the shared toggle control.
                dirty = true;
                return TRUE;
            }
            if (id == IDC_GUARD_ADD || id == IDC_GUARD_EDIT || id == IDC_GUARD_RENAME)
            {
                if (id == IDC_GUARD_EDIT && selected.size() != 1)
                    return TRUE;
                if (id == IDC_GUARD_RENAME && selected.empty())
                    return TRUE;
                Rule r;
                r.recursive = id == IDC_GUARD_ADD;
                if (!selected.empty())
                    r.group = config.rules[selected.front()].group;
                if (id == IDC_GUARD_EDIT)
                    r = config.rules[selected.front()];
                Editor dialog(owner, this, r, root, id == IDC_GUARD_RENAME);
                if (dialog.DoModal() != IDOK)
                    return TRUE;
                if (id == IDC_GUARD_ADD)
                {
                    AddRules(dialog.inputRules);
                    return TRUE;
                }
                else if (id == IDC_GUARD_EDIT)
                    config.rules[selected.front()] = std::move(dialog.inputRules.front());
                else
                    for (auto i : selected)
                        config.rules[i].group = dialog.r.group;
            }
            else if (id == IDC_GUARD_REMOVE)
            {
                if (selected.empty())
                    return TRUE;
                CString question;
                question.Format(
                    T(L"移除选中的 %u 条规则？保存后会解除这些规则独有的保护。",
                      L"Remove %u selected rules? Saving will release paths protected only by these rules."),
                    (UINT)selected.size());
                if (MessageBox(question, L"ProxyLane", MB_OKCANCEL) != IDOK)
                    return TRUE;
                for (auto i = selected.rbegin(); i != selected.rend(); ++i)
                    config.rules.erase(config.rules.begin() + *i);
                selected.clear();
            }
            else
                return Dialog::OnCommand(w, l);
            dirty = true;
            Render(selected);
            return TRUE;
        }
        catch (const Error &e)
        {
            ShowError(*this, e);
            return TRUE;
        }
    }
};
} // namespace
void ShowManager(HANDLE owner, const Text &root, Worker &worker, HANDLE show, HANDLE profile)
{
    Manager(owner, root, worker, show, profile).DoModal();
}
void ServeGroup(const Group &group, const Text &root, OpenPolicy open,
    ExtraServiceFactory extraService, HANDLE owner, DWORD ownerPid, ULONGLONG ownerCreationTime)
{
    CHandle lifetime(group.Mutex(L"Backend", true)), ready(group.Event(L"Ready", true, true));
    HANDLE election[] = {lifetime, ready};
    DWORD elected = WaitForMultipleObjects(2, election, FALSE, INFINITE);
    if (elected == WAIT_OBJECT_0 + 1) return;
    if (elected != WAIT_OBJECT_0 && elected != WAIT_ABANDONED_0) Win(GetLastError());
    struct Release { HANDLE mutex; ~Release() { ReleaseMutex(mutex); } } release{lifetime};
    CHandle gate(group.Mutex(L"Membership")), changes(group.Event(L"Changed", false)), show(group.Event(L"Show", false));
    CHandle monitoring(group.Event(L"Monitoring", true, true));
    CHandle profile(CreateEventW(nullptr, TRUE, FALSE, nullptr)), done(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!profile || !done) Win(GetLastError());
    ResetEvent(monitoring);
    {
        GroupLock lock(gate);
        if (!group.Present(L"Clients")) return;
    }
    const Text markerClass = group.Name(L"Foreground");
    WNDCLASSW wc = {};
    wc.lpfnWndProc = ::DefWindowProcW;
    wc.hInstance = AfxGetInstanceHandle();
    wc.lpszClassName = markerClass.c_str();
    if (!AfxRegisterClass(&wc)) Win(GetLastError());
    CWnd marker;
    if (!marker.CreateEx(0, markerClass.c_str(), L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr))
        Win(GetLastError());
    InitializeStore(root);
    bool running = group.Present(L"Profiles");
    if (running) SetEvent(profile);
    Worker worker(root, profile, open, monitoring);
    std::unique_ptr<ExtraService> extra;
    if (extraService && owner && ownerPid && ownerCreationTime)
        extra = extraService(group, owner, ownerPid, ownerCreationTime, done);
    // The dialog has nested modal loops. Track the group's lifetime and profile
    // transitions independently so even an open editor cannot delay updates.
    const DWORD uiThread = GetCurrentThreadId();
    std::thread membership([&] {
        try
        {
            HANDLE waits[] = {done, changes};
            for (;;)
            {
                {
                    GroupLock lock(gate);
                    if (!group.Present(L"Clients"))
                    {
                        ResetEvent(ready);
                        break;
                    }
                    bool active = group.Present(L"Profiles");
                    if (active != running)
                    {
                        running = active;
                        if (active) SetEvent(profile);
                        else ResetEvent(profile);
                        worker.Refresh();
                    }
                    SetEvent(ready);
                }
                // Normal starts/stops signal changes. A killed PL loses its
                // kernel handles automatically without having to send a message.
                DWORD result = WaitForMultipleObjects(2, waits, FALSE, 1000);
                if (result == WAIT_OBJECT_0) break;
                if (result == WAIT_FAILED) Win(GetLastError());
            }
        }
        catch (const Error &) { ResetEvent(ready); }
        ResetEvent(profile);
        worker.Refresh();
        SetEvent(done);
        // Custom dialogs observe done on their own timers. A native confirmation
        // or file picker can disable those dialogs and run its own modal loop.
        EnumThreadWindows(uiThread, [](HWND window, LPARAM) -> BOOL {
            if (IsWindowEnabled(window) && GetWindow(window, GW_OWNER))
            {
                HWND no = GetDlgItem(window, IDNO);
                if (no) PostMessageW(window, WM_COMMAND, MAKEWPARAM(IDNO, BN_CLICKED), reinterpret_cast<LPARAM>(no));
                else PostMessageW(window, WM_CLOSE, 0, 0);
            }
            return TRUE;
        }, 0);
    });
    struct Join
    {
        HANDLE done, ready;
        std::thread &thread;
        ~Join() { SetEvent(done); thread.join(); ResetEvent(ready); }
    } join{done, ready, membership};
    HANDLE waits[] = {done, show};
    for (;;)
    {
        DWORD result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (result == WAIT_OBJECT_0) break;
        if (result != WAIT_OBJECT_0 + 1) Win(GetLastError());
        ShowManager(done, root, worker, show, profile);
    }
}
int Session(const Text &mode, DWORD pid, bool zh, const Text &root, ExtraServiceFactory extraService)
{
    chinese = zh;
    Localization::Initialize(zh ? L"zh-CN" : L"en-US");
    try
    {
        CHandle owner(OpenProcess(SYNCHRONIZE | 0x1000, FALSE, pid));
        if (!owner)
            Win(GetLastError());
        typedef BOOL(WINAPI * QueryImage)(HANDLE, DWORD, LPWSTR, PDWORD);
        auto query = reinterpret_cast<QueryImage>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "QueryFullProcessImageNameW"));
        WCHAR image[32768];
        DWORD size = _countof(image);
        if (!query || !query(owner, 0, image, &size) || !Equal(OwnImage(), image))
            return ERROR_INVALID_PARAMETER;
        INITCOMMONCONTROLSEX cc = {sizeof(cc), ICC_WIN95_CLASSES};
        InitCommonControlsEx(&cc);
        if (!AfxOleInit())
            return ERROR_DLL_INIT_FAILED;
        if (!IsUserAnAdmin())
            return ERROR_ACCESS_DENIED;
        Group group(owner, root);
        UseOwnerToken(owner);
        if (mode == L"edit")
        {
            CHandle show(group.Event(L"Show", false));
            SetEvent(show);
        }
        FILETIME ownerCreated = {}, ownerExited = {}, ownerKernel = {}, ownerUser = {};
        const ULONGLONG ownerCreationTime = GetProcessTimes(owner, &ownerCreated, &ownerExited, &ownerKernel, &ownerUser)
            ? ((static_cast<ULONGLONG>(ownerCreated.dwHighDateTime) << 32) | ownerCreated.dwLowDateTime)
            : 0;
        ServeGroup(group, root, {}, extraService, owner, pid, ownerCreationTime);
        return 0;
    }
    catch (const Error &e)
    {
        ::MessageBoxW(nullptr, e.message.c_str(), L"ProxyLane", MB_ICONWARNING);
        return 1;
    }
}
} // namespace Guard
