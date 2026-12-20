"""Exercise the real MFC dialogs against an isolated configuration directory and firewall fixture."""
import ctypes
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from contextlib import closing

import win32api
import win32process
import win32event
import win32gui

from ApplicationPreloadE2ETests import page_with
from ChainViewProbe import ChainView
from ExitWarningE2ETests import wait_for, windows
from HookRebindE2ETests import KERNEL
from ProfileSharingE2ETests import command


def dialog(pid, title):
    return wait_for(lambda: next((w for w in windows(pid) if title in win32gui.GetWindowText(w)), None), title)


def text(hwnd, control):
    item = win32gui.GetDlgItem(hwnd, control)
    buffer = ctypes.create_unicode_buffer(win32gui.SendMessage(item, 0x000E) + 1)
    ctypes.windll.user32.SendMessageW(ctypes.c_void_p(item), 0x000D, len(buffer), ctypes.byref(buffer))
    return buffer.value


def visible_tooltip(pid):
    tips = []
    def visit(hwnd, _):
        if (win32gui.GetClassName(hwnd) == "tooltips_class32" and win32gui.IsWindowVisible(hwnd)
                and win32process.GetWindowThreadProcessId(hwnd)[1] == pid):
            buffer = ctypes.create_unicode_buffer(4096)
            ctypes.windll.user32.SendMessageW(ctypes.c_void_p(hwnd), 0x000D, len(buffer), ctypes.byref(buffer))
            tips.append(buffer.value)
        return True
    win32gui.EnumWindows(visit, None)
    return tips


def check_groups(paths, group):
    with closing(ChainView(paths, {})) as accessible:
        assert all(f"Group: {group}" in accessible.description(i) for i in range(2))


def check_control_heights(window, *ids):
    dpi = ctypes.windll.user32.GetDpiForWindow(ctypes.c_void_p(window))
    expected = (30 * dpi + 48) // 96
    for control in ids:
        _, top, _, bottom = win32gui.GetWindowRect(win32gui.GetDlgItem(window, control))
        assert bottom - top == expected, (control, bottom - top, expected)


def check_manager(root):
    proc = subprocess.Popen([str(root / "tests/bin/x64/Release/DirectGuardTests.exe"), "--ui-fixture"],
                            env=dict(os.environ, PL_GUARD_UI_ROOT=str(root / "tests/bin/x64/Release")))
    try:
        form = dialog(proc.pid, "Direct connection protection")
        rules = win32gui.GetDlgItem(form, 5202)
        assert win32gui.GetClassName(rules) == "SysListView32"
        assert win32gui.SendMessage(rules, 0x1004) == 2  # LVM_GETITEMCOUNT
        def result_is(row, expected):
            with closing(ChainView(rules, {})) as accessible:
                return f"Result: {expected}" in accessible.description(row)

        def check_button(window, control):
            style = win32gui.GetWindowLong(win32gui.GetDlgItem(window, control), -16)
            assert style & 0xf == 0xb, "expected a shared owner-drawn button"

        check_control_heights(form, 5203, 5206, 5200, 5208, 2)
        check_button(form, 5206)
        check_button(form, 5200)
        assert "new files" in text(form, 5200) and "wildcards" in text(form, 5200)
        assert text(form, 5208) == "View matched programs…"
        command(form, 5208)
        details = dialog(proc.pid, "Programs matched by rules")
        scope = win32gui.GetDlgItem(details, 5209)
        check_control_heights(details, 5217, 5221, 5219, 1)
        search_rect = win32gui.GetWindowRect(win32gui.GetDlgItem(details, 5217))
        for control in (5209, 5220):
            combo = win32gui.GetDlgItem(details, control)
            dpi = ctypes.windll.user32.GetDpiForWindow(ctypes.c_void_p(combo))
            assert win32gui.SendMessage(combo, 0x0154, -1, 0) == (24 * dpi + 48) // 96
            rect = win32gui.GetWindowRect(combo)
            assert abs(rect[1] + rect[3] - search_rect[1] - search_rect[3]) <= 1
        assert win32gui.SendMessage(scope, 0x147) == 0  # CB_GETCURSEL
        wait_for(lambda: win32gui.SendMessage(win32gui.GetDlgItem(details, 5218), 0x1004) == 2, "all program paths")
        paths = win32gui.GetDlgItem(details, 5218)
        columns = win32gui.SendMessage(paths, 0x101f)
        assert win32gui.SendMessage(columns, 0x1200) == 4  # HDM_GETITEMCOUNT
        check_groups(paths, "Ungrouped")
        command(details, 1)
        header = win32gui.SendMessage(rules, 0x101f)  # LVM_GETHEADER
        bottom = win32gui.GetWindowRect(header)[3]
        top = win32gui.GetWindowRect(rules)[1]
        first_row = ((bottom - top + 5) << 16) | 12
        win32gui.PostMessage(rules, 0x201, 1, first_row)
        win32gui.PostMessage(rules, 0x202, 0, first_row)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1032) == 1, "selected rule")
        command(form, 5208)
        details = dialog(proc.pid, "Programs matched by rules")
        scope = win32gui.GetDlgItem(details, 5209)
        paths = win32gui.GetDlgItem(details, 5218)
        assert win32gui.SendMessage(scope, 0x147) == 1
        wait_for(lambda: win32gui.SendMessage(paths, 0x1004) == 1, "one selected rule's paths")
        win32gui.SendMessage(scope, 0x14E, 0)
        command(details, 5209, 1)
        wait_for(lambda: win32gui.SendMessage(paths, 0x1004) == 2, "switch from selected rule to all rules")
        command(details, 1)
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        check_control_heights(editor, 5211, 5214, 5213, 5201, 5234, 1, 2)
        check_button(editor, 5214)
        check_button(editor, 5213)
        recurse = win32gui.GetDlgItem(editor, 5213)
        assert win32gui.SendMessage(recurse, 0x00f0) == 1
        examples_button = win32gui.GetDlgItem(editor, 5233)
        assert win32gui.IsWindowEnabled(examples_button)
        win32gui.SendMessage(recurse, 0x00f5)
        assert not win32gui.IsWindowEnabled(examples_button)
        win32gui.SendMessage(recurse, 0x00f5)
        assert win32gui.IsWindowEnabled(examples_button)
        command(editor, 2)
        command(form, 5204)
        editor = dialog(proc.pid, "Program path rule")
        assert win32gui.SendMessage(win32gui.GetDlgItem(editor, 5213), 0x00f0) == 0, "keep saved recursion setting"
        command(editor, 2)

        def error_visible():
            status = text(form, 5210)
            return text(form, 5230) == "File monitoring is off" and "beta.exe" in status and "test add" in status

        wait_for(error_visible, "failed path and reason in the main window")
        fixture = re.search(r"PL-native-guard-(\{[0-9A-Fa-f-]{36}\})", text(form, 5210)).group(1)
        watch = win32gui.GetDlgItem(form, 5200)
        win32gui.SendMessage(watch, 0x00f5)  # BM_CLICK
        assert win32gui.SendMessage(watch, 0x00f0) == 1  # BM_GETCHECK
        wait_for(lambda: text(form, 5232) == "Unsaved changes", "draft monitoring change is pending")
        assert text(form, 5230) == "File monitoring is off"
        wait_for(lambda: result_is(0, "1 protected"), "changing monitoring preserves existing results")
        command(form, 0xE12A)  # ID_EDIT_SELECT_ALL
        wait_for(lambda: win32gui.SendMessage(rules, 0x1032) == 2, "multiple selected rows")
        assert not win32gui.IsWindowEnabled(win32gui.GetDlgItem(form, 5204))
        command(form, 5226)
        group = dialog(proc.pid, "Set group")
        win32gui.SendMessage(win32gui.GetDlgItem(group, 5201), 0x000C, 0, "Tools")  # WM_SETTEXT
        check_control_heights(group, 5201, 1, 2)
        check_button(group, 1)
        command(group, 1)
        wait_for(lambda: all(result_is(i, "Unsaved") for i in range(2)), "regrouped rules are drafts")
        command(form, 5206)
        wait_for(lambda: win32gui.IsWindowEnabled(win32gui.GetDlgItem(form, 5206)), "group save")
        store = root / "tests/bin/x64/Release" / ("PL-native-guard-" + fixture) / "ProxyLane.DirectGuard.xml"
        wait_for(lambda: text(form, 5230) == "File monitoring awaits proxy startup", "saved monitoring waits for a proxy")
        configuration = ET.parse(store).getroot()
        assert configuration.get("watch") == "true"
        assert [rule.get("group") for rule in configuration.findall("rule")] == ["Tools", "Tools"]
        command(form, 5208)
        details = dialog(proc.pid, "Programs matched by rules")
        scope = win32gui.GetDlgItem(details, 5209)
        assert win32gui.SendMessage(scope, 0x147) == 1
        win32gui.SendMessage(scope, 0x14E, 0)  # CB_SETCURSEL
        command(details, 5209, 1)  # CBN_SELCHANGE
        wait_for(lambda: win32gui.SendMessage(win32gui.GetDlgItem(details, 5218), 0x1004) == 2, "both selected paths")
        check_groups(win32gui.GetDlgItem(details, 5218), "Tools")
        check_button(details, 5221)
        command(details, 1)
        # A broad draft must not reach disk until the user agrees.
        bulk = store.parent / "batch"
        bulk.mkdir()
        for i in range(55):
            (bulk / f"file-{i}.exe").touch()
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        pattern = rf"%PL_GUARD_UI_ROOT%\{store.parent.name}\batch\\\*.exe"
        path_input = win32gui.GetDlgItem(editor, 5211)
        results = win32gui.GetDlgItem(editor, 5218)
        def rows():
            return win32gui.SendMessage(results, 0x1004)
        def set_pattern(value):
            win32gui.SendMessage(path_input, 0x000C, 0, value)
        def preview_count(n):
            command(editor, 5216)
            wait_for(lambda: f"Matches {n} ·" in text(editor, 5210) and rows() == n, "matching files in preview")
        def assert_file_names(expected):
            with closing(ChainView(results, {})) as accessible:
                assert sorted(accessible.cell(i, 1) for i in range(rows())) == sorted(p.name for p in expected)
        def hover_path(row, column, expected):
            with closing(ChainView(results, {})) as accessible:
                _, y, _, height = accessible.rect(row)
            x = 12 + (win32gui.SendMessage(results, 0x101D, 0) if column else 0)  # LVM_GETCOLUMNWIDTH
            # Leave the previous tooltip before entering the tested row. Windows
            # can otherwise dispatch the synthetic jump to the tooltip popup.
            button = win32gui.GetDlgItem(editor, 5216)
            win32api.SetCursorPos(win32gui.ClientToScreen(button, (3, 3)))
            wait_for(lambda: not visible_tooltip(proc.pid), "previous tooltip dismissed")
            point = win32gui.ClientToScreen(results, (x, y + height // 2))
            win32api.SetCursorPos(point)
            assert win32gui.WindowFromPoint(point) == results
            wait_for(lambda: str(expected) in visible_tooltip(proc.pid), "full path in the hovered row's tooltip")

        frame = win32gui.GetDlgItem(editor, 5227)
        assert not win32gui.IsWindowVisible(results) and not win32gui.IsWindowVisible(frame)
        compact = win32gui.GetWindowRect(editor)
        nested = bulk / "subfolder"
        nested.mkdir()
        (nested / "file-0.exe").touch()
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5213), 0x00f5)  # opt out for this rule
        (bulk / "worker.bin").touch()
        (bulk / "worker").touch()
        set_pattern(str(bulk / "worker*"))
        preview_count(2)
        assert_file_names([bulk / "worker", bulk / "worker.bin"])
        set_pattern(pattern)
        preview_count(55)
        assert_file_names(bulk.glob("*.exe"))
        assert win32gui.IsWindowVisible(frame) and win32gui.IsWindowVisible(results)
        expanded = win32gui.GetWindowRect(editor)
        assert expanded[3] - expanded[1] > compact[3] - compact[1]
        assert win32gui.GetWindowRect(results)[3] < win32gui.GetWindowRect(win32gui.GetDlgItem(editor, 1))[1]
        set_pattern(str(bulk / "file-0.exe"))
        assert rows() == 0 and "Rule changed" in text(editor, 5210)
        preview_count(1)
        assert_file_names([bulk / "file-0.exe"])
        recurse = win32gui.GetDlgItem(editor, 5213)
        win32gui.SendMessage(recurse, 0x00f5)  # BM_CLICK
        assert rows() == 0
        preview_count(2)
        assert_file_names([bulk / "file-0.exe", nested / "file-0.exe"])
        cursor = win32api.GetCursorPos()
        # A physical hover requires the test dialog to be above other desktop windows.
        keep_bounds = 0x0013  # SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE
        win32gui.SetWindowPos(editor, -1, 0, 0, 0, 0, keep_bounds)  # HWND_TOPMOST
        try:
            hover_path(0, 0, bulk / "file-0.exe")
            hover_path(1, 1, nested / "file-0.exe")
        finally:
            win32gui.SetWindowPos(editor, -2, 0, 0, 0, 0, keep_bounds)  # HWND_NOTOPMOST
            win32api.SetCursorPos(cursor)
        assert win32gui.GetWindowRect(editor) == expanded
        win32gui.SendMessage(recurse, 0x00f5)
        # Edit while a preview is pending. The old job must never repopulate the list.
        win32gui.SendMessage(editor, 0x111, 5216, 0)
        set_pattern(str(bulk / "absent.exe"))
        wait_for(lambda: win32gui.IsWindowEnabled(win32gui.GetDlgItem(editor, 5216)), "old preview cancelled")
        assert rows() == 0
        preview_count(0)
        set_pattern(pattern)
        preview_count(55)
        command(editor, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == 3, "bulk draft")
        win32gui.SendMessage(form, 0x111, 5206, 0)
        win32gui.SendMessage(form, 0x111, 5229, 0)
        wait_for(lambda: win32gui.IsWindowEnabled(win32gui.GetDlgItem(form, 5206)), "cancelled scan released editor")
        command(form, 5206)
        confirm = dialog(proc.pid, "Confirm firewall rules")
        assert len(ET.parse(store).getroot().findall("rule")) == 2
        command(confirm, 7)  # IDNO
        wait_for(lambda: win32gui.IsWindowEnabled(win32gui.GetDlgItem(form, 5206)), "declined bulk save")
        assert len(ET.parse(store).getroot().findall("rule")) == 2
        assert result_is(0, "1 protected") and result_is(1, "1 failed")
        assert result_is(2, "Unsaved"), "background refresh must not report no matches for a draft"
        command(form, 5206)
        confirm = dialog(proc.pid, "Confirm firewall rules")
        command(confirm, 6)  # IDYES
        wait_for(lambda: len(ET.parse(store).getroot().findall("rule")) == 3, "approved bulk save")
        assert ET.parse(store).getroot().findall("rule")[2].get("path") == pattern
        cancel = win32gui.GetDlgItem(form, 5229)
        wait_for(lambda: win32gui.IsWindowVisible(cancel) and "Applying" in text(form, 5232),
                 "cancel action while applying")
        command(form, 5229)
        wait_for(lambda: "Application cancelled" in text(form, 5210), "cancelled apply stays paused")
        command(form, 5206)
        def resumed():
            # Depending on cancellation timing, at least 50 additions can remain.
            for hwnd in windows(proc.pid):
                if win32gui.GetWindowText(hwnd) == "Confirm firewall rules":
                    command(hwnd, 6)
            return "Protected programs: 56" in text(form, 5231)
        wait_for(resumed, "explicit resume applies remaining rules")
        wait_for(lambda: result_is(2, "55 protected"), "draft result replaced after apply")
        command(form, 0xE12A)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1032) == 3, "select all three")
        command(form, 5205)
        confirm = wait_for(lambda: next((w for w in windows(proc.pid) if w != form and
                                win32gui.GetWindowText(w) == "ProxyLane"), None), "remove confirmation")
        command(confirm, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == 0, "bulk removal")
        command(form, 5206)
        wait_for(lambda: text(form, 5231) == "Protected programs: 0" and "test add" not in text(form, 5210), "failure cleared after removal")
        examples = [
            ("AGY", r"%LOCALAPPDATA%\agy\*.exe"),
            ("AGY", r"%LOCALAPPDATA%\antigravity*\*.exe"),
            ("AGY", r"%LOCALAPPDATA%\Programs\antigravity\*.exe"),
            ("GPT", r"%ProgramFiles%\WindowsApps\OpenAI.Codex*\*.exe"),
            ("GPT", r"%LOCALAPPDATA%\OpenAI\*.exe"),
            ("GPT", r"%USERPROFILE%\.codex\.sandbox-bin\*.exe"),
            ("GPT", r"%USERPROFILE%\.codex\plugins\*.exe"),
            ("Claude", r"%LOCALAPPDATA%\Packages\AnthropicPBC.*\*.exe"),
            ("Claude", r"%ProgramFiles%\WindowsApps\AnthropicPBC.*\*.exe"),
        ]
        roots = {"ProgramFiles": store.parent / "Programs", "LOCALAPPDATA": store.parent / "Local",
                 "USERPROFILE": store.parent}
        for _, pattern in examples:
            _, var, tail = pattern.split("%")
            target = Path(str(roots[var]) + tail.replace("*.exe", r"nested\bin\sample.exe").replace("*", "v1"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
        unrelated = roots["USERPROFILE"] / ".codex" / "other" / "sample.exe"
        unrelated.parent.mkdir()
        unrelated.touch()
        # An example added by the previous release upgrades in place when examples are added again.
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5213), 0x00f5)
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5211), 0x000C, 0, examples[0][1])
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5201), 0x000C, 0, examples[0][0])
        command(editor, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == 1, "old nonrecursive example")
        assert not ctypes.windll.user32.GetDlgItem(ctypes.c_void_p(form), 5233)
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        check_button(editor, 5233)
        path_input = win32gui.GetDlgItem(editor, 5211)
        win32gui.SendMessage(path_input, 0x000C, 0, "unfinished")
        assert not win32gui.IsWindowEnabled(win32gui.GetDlgItem(editor, 5233))
        win32gui.SendMessage(path_input, 0x000C, 0, "")
        command(editor, 5233)
        lines = win32gui.GetDlgItem(editor, 5235)
        assert win32gui.IsWindowVisible(lines)
        template = text(editor, 5235)
        expected_lines = []
        for group_name, path in examples:
            if f"Group {group_name}" not in expected_lines:
                expected_lines.append(f"Group {group_name}")
            expected_lines.append(path)
        assert [line for line in template.splitlines() if line] == expected_lines
        assert win32gui.SendMessage(rules, 0x1004) == 1
        command(editor, 5216)
        wait_for(lambda: f"Matches {len(examples)} ·" in text(editor, 5210), "preview editable examples")
        command(editor, 2)
        wait_for(lambda: not win32gui.IsWindow(editor), "cancel example draft")
        assert win32gui.SendMessage(rules, 0x1004) == 1

        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        command(editor, 5234)
        command(editor, 5233)
        assert text(editor, 5235) == template
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5235), 0x000C, 0, template.replace(examples[-1][1], ""))
        command(editor, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == len(examples) - 1, "confirm only edited paths")
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        command(editor, 5233)
        command(editor, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == len(examples), "confirm remaining example without duplicates")
        assert not ET.parse(store).getroot().findall("rule")
        command(form, 5206)
        wait_for(lambda: text(form, 5231) == f"Protected programs: {len(examples)}", "apply one match per example")
        saved = ET.parse(store).getroot().findall("rule")
        assert [(r.get("group"), r.get("path")) for r in saved] == examples
        assert all(r.get("recursive") == "true" for r in saved)

        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        check_button(editor, 5234)
        command(editor, 5234)
        lines = win32gui.GetDlgItem(editor, 5235)
        wait_for(lambda: win32gui.IsWindowVisible(lines), "multiline input")
        bulk = store.parent / "pasted"
        other = store.parent / "more-pasted"
        for target in (bulk / "sub" / "helper.bin", bulk / "sub" / "helper", other / "sub" / "tools.bin"):
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
        patterns = [str(bulk / "*.bin"), str(bulk / "helper*"), str(other / "*.bin")]
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5201), 0x000C, 0, "Pasted")
        win32gui.SendMessage(lines, 0x000C, 0, patterns[0] + "\r\n\r\nrelative-path")
        command(editor, 1)
        warning = wait_for(lambda: next((w for w in windows(proc.pid) if
                           win32gui.GetWindowText(w) == "ProxyLane"), None), "invalid batch line")
        messages = []
        win32gui.EnumChildWindows(warning, lambda w, _: messages.append(win32gui.GetWindowText(w)) or True, None)
        assert any("Line 3" in message for message in messages), messages
        dismiss = win32gui.FindWindowEx(warning, 0, "Button", None)
        win32gui.PostMessage(dismiss, 0x00f5, 0, 0)
        wait_for(lambda: not win32gui.IsWindow(warning), "line error dismissed")
        assert win32gui.SendMessage(rules, 0x1004) == len(examples)
        pasted = "\r\n".join([patterns[0], "", '"' + patterns[1] + '"', patterns[0], "组 More", patterns[2]])
        win32gui.SendMessage(lines, 0x000C, 0, pasted)
        command(editor, 5234)
        wait_for(lambda: not win32gui.IsWindowVisible(lines), "single path mode")
        command(editor, 5234)
        wait_for(lambda: win32gui.IsWindowVisible(lines), "back to multiline mode")
        assert text(editor, 5235) == pasted
        recurse = win32gui.GetDlgItem(editor, 5213)
        assert win32gui.SendMessage(recurse, 0x00f0) == 1, "batch defaults to including subdirectories"
        win32gui.SendMessage(recurse, 0x00f5)
        command(editor, 5216)
        wait_for(lambda: "Matches 0 ·" in text(editor, 5210), "batch preview without subdirectories")
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5213), 0x00f5)
        command(editor, 5216)
        wait_for(lambda: "Matches 3 ·" in text(editor, 5210), "recursive batch preview merges overlapping paths")
        command(editor, 1)
        wait_for(lambda: not win32gui.IsWindow(editor), "batch editor accepted valid paths")
        count = win32gui.SendMessage(rules, 0x1004)
        assert count == len(examples) + len(patterns), f"unexpected rule count {count}"
        assert len(ET.parse(store).getroot().findall("rule")) == len(examples)
        command(form, 5206)
        wait_for(lambda: text(form, 5231) == f"Protected programs: {count}", "saved batch protects nested programs")
        saved = ET.parse(store).getroot().findall("rule")[len(examples):]
        assert [r.get("path") for r in saved] == patterns
        assert [r.get("group") for r in saved] == ["Pasted", "Pasted", "More"]
        assert all(r.get("recursive") == "true" for r in saved)
        command(form, 5203)
        editor = dialog(proc.pid, "Program path rule")
        win32gui.SendMessage(win32gui.GetDlgItem(editor, 5211), 0x000C, 0, str(store.parent / "absent.exe"))
        command(editor, 1)
        wait_for(lambda: win32gui.SendMessage(rules, 0x1004) == count + 1, "new unmatched draft")
        assert result_is(count, "Unsaved")
        command(form, 5206)
        wait_for(lambda: result_is(count, "No matching programs"), "empty result only after applying")
        command(form, 2)
        assert proc.wait(timeout=10) == 0
    finally:
        if proc.poll() is None:
            for window in windows(proc.pid):
                win32gui.PostMessage(window, 0x0010, 0, 0)  # WM_CLOSE
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=10)


def check_entry(root):
    with tempfile.TemporaryDirectory(prefix="PL Guard UI ") as temp:
        folder = Path(temp)
        for name in ("ProxyLane64.exe", "ProxyLaneHook64.dll"):
            shutil.copy2(root / "bin" / name, folder / name)
        (folder / "portable.flag").touch()
        (folder / "ProxyLane.ini").write_text("[options]\nlanguage=en-US\n", encoding="utf-16")
        (folder / "ProxyLane.DirectGuard.xml").write_text(
            '<rules id="' + 'a' * 32 + '" watch="false"/>', encoding="utf-8")
        state = folder / "ProxyLane.DirectGuard.state" / os.environ["COMPUTERNAME"]
        state.mkdir(parents=True)
        (state / "status").write_text("1\n3\n0\n3\n0\n\n", encoding="utf-8")
        host = subprocess.Popen([str(folder / "ProxyLane64.exe")], cwd=folder)
        try:
            def settings_row():
                for window in windows(host.pid):
                    page = page_with(window, 0x2541)
                    if page:
                        left, _, right, _ = win32gui.GetWindowRect(win32gui.GetDlgItem(page, 0x2541))
                        if right > left:
                            return page
                return None

            page = wait_for(settings_row, "laid out guard settings row")
            sidebar = wait_for(lambda: page_with(win32gui.GetAncestor(page, 2), 0x1010), "guard sidebar created")
            wait_for(lambda: text(sidebar, 0x1010) == "Direct guard not configured", "initial guard status")
            status_link = win32gui.GetDlgItem(sidebar, 0x1010)
            button = win32gui.GetDlgItem(page, 0x2505)
            check_control_heights(page, 0x2505)
            label = win32gui.GetDlgItem(page, 0x253C)
            assert text(page, 0x2505) == "Configure…" and text(page, 0x253C) == "Direct connection protection"
            assert win32gui.GetWindowRect(label)[2] <= win32gui.GetWindowRect(button)[0]
            assert "ProxyLane.DirectGuard" in text(page, 0x253D)
            rect = lambda control: win32gui.GetWindowRect(win32gui.GetDlgItem(page, control))
            for above, divider, below in ((0x2522, 0x253E, 0x2526), (0x2535, 0x253F, 0x2538),
                                          (0x2539, 0x2540, 0x253C), (0x253D, 0x2541, 0x2561)):
                line = rect(divider)
                assert rect(above)[3] < line[1] < line[3] < rect(below)[1]
                assert line[0] == rect(below)[0] and line[2] >= rect(below)[2]
            # Supply the same rendezvous events as an already elevated session. No UAC in this test.
            fixture = root / "tests/bin/x64/Release/DirectGuardTests.exe"
            group = subprocess.check_output([str(fixture), "--group-name", str(folder)], text=True).strip()
            ready = win32event.CreateEvent(None, True, True, group + "Ready")
            show = win32event.OpenEvent(0x00100000, False, group + "Show")
            try:
                def click_status():
                    win32gui.PostMessage(status_link, 0x201, 1, (5 << 16) | 5)
                    win32gui.PostMessage(status_link, 0x202, 0, (5 << 16) | 5)
                    assert win32event.WaitForSingleObject(show, 3000) == win32event.WAIT_OBJECT_0

                click_status()
                store = folder / "ProxyLane.DirectGuard.xml"
                config = ET.parse(store)
                ET.SubElement(config.getroot(), "rule", path=str(folder / "future.exe"), group="", recursive="false")
                (state / "status").write_text("2\n0\n0\n0\n0\n\n", encoding="utf-8")
                config.write(store.with_suffix(".tmp"), encoding="utf-8")
                store.with_suffix(".tmp").replace(store)
                wait_for(lambda: text(sidebar, 0x1010) == "Direct guard configured",
                         "saved path rule counts even before its EXE exists")
                click_status()
                command(page, 0x2505)
                assert win32event.WaitForSingleObject(show, 3000) == win32event.WAIT_OBJECT_0
            finally:
                show.Close()
                ready.Close()
        finally:
            host.terminate()
            host.wait(timeout=10)


if __name__ == "__main__":
    if KERNEL.GetModuleHandleW("ProxyLaneHook64.dll"):
        assert ctypes.WinDLL("ProxyLaneHook64.dll").gp_UnhookWinsock()
    root = Path(__file__).resolve().parents[1]
    check_manager(root)
    check_entry(root)
    print("PASS MFC grouped example rules, rule list, bulk actions, error diagnosis, settings row and session reuse")
