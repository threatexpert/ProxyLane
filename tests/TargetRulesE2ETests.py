"""Target rules tab: never-matching rule warning and the private networks button.

Uses an isolated portable sample profile. No proxy is started.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import uuid

from MonitorLayoutE2ETests import u, k, CALLBACK, send, rect, screenshot as capture


def screenshot(hwnd, path):
    # Screenshots are for review only; Pillow is optional here.
    try:
        capture(hwnd, path)
    except ImportError:
        pass

PRIVATE_NETWORKS_ID = 0x2408
PRIVATE_NETWORKS = ['10.0.0.0/8:*', '172.16.0.0/12:*', '192.168.0.0/16:*', '169.254.0.0/16:*',
                    '[fc00::/7]:*', '[fe80::/10]:*']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary-directory', default='bin')
    parser.add_argument('--language', choices=['zh-CN', 'en-US'], default='en-US')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    work = root / 'build/qa' / ('target-rules-' + args.language + '-' + uuid.uuid4().hex[:8])
    work.mkdir(parents=True)
    source = (root / args.binary_directory).resolve()
    for name in ['ProxyLane64.exe', 'ProxyLaneHook64.dll', 'ProxyLaneHook32.dll',
                 'ProxyLaneMitm64.dll', 'ProxyLaneSecureTransport64.dll', 'ProxyLaneSsh64.dll']:
        shutil.copy2(source / name, work / name)
    config = (root / 'examples/ProxyLane.ini').read_text()
    config = config.replace('[options]', '[options]\nlanguage=' + args.language)
    config = config.replace('DecryptHTTPS=1', 'DecryptHTTPS=0').replace('DecryptQUIC=1', 'DecryptQUIC=0')
    config += ('\n[proxy_BadRule]\nType=SOCKS5\nHost=127.0.0.1\nPort=1080\n'
               'TargetFilter=*his-company.domain\nTargetFilterMode=0\n')
    (work / 'portable.flag').touch()
    (work / 'ProxyLane.ini').write_text(config)
    catalog = json.loads((root / 'src/ProxyLane/locales' / (args.language + '.json')).read_text(encoding='utf-8-sig'))
    header = (root / 'src/ProxyLane/resource.h').read_text()
    ids = {name: int(value, 0) for name, value in re.findall(
        r'^#define\s+(IDC_\w+)\s+(0x[0-9a-fA-F]+|\d+)\s*$', header, re.M)}
    u.GetParent.argtypes = [w.HWND]; u.GetParent.restype = w.HWND
    u.IsWindowEnabled.argtypes = [w.HWND]; u.IsWindowEnabled.restype = w.BOOL
    k.GetModuleHandleW.argtypes = [w.LPCWSTR]; k.GetModuleHandleW.restype = w.HMODULE
    module = k.GetModuleHandleW('ProxyLaneHook64.dll')
    if module:
        assert c.WinDLL('ProxyLaneHook64.dll', handle=module).gp_UnhookWinsock()
    u.SetProcessDPIAware()
    process = subprocess.Popen([str(work / 'ProxyLane64.exe')], cwd=work,
                               env=dict(os.environ, PROXYLANE_MITM='0', PROXYLANE_MITM_HOME=str(work / 'pki')))

    def wait(predicate, what='condition'):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            assert process.poll() is None, ('GUI exited', process.returncode)
            result = predicate()
            if result:
                return result
            time.sleep(.1)
        raise AssertionError('Timed out waiting for ' + what)

    def main_window():
        found = []
        @CALLBACK
        def collect(hwnd, _):
            pid = w.DWORD(); u.GetWindowThreadProcessId(hwnd, c.byref(pid))
            if pid.value == process.pid and u.IsWindowVisible(hwnd) and u.GetDlgItem(hwnd, 0x1006):
                found.append(hwnd)
            return True
        u.EnumWindows(collect, 0)
        return found[0] if len(found) == 1 else None

    try:
        window = wait(main_window, 'main window')
        nav = u.GetDlgItem(window, 0x1006)
        pages = []
        @CALLBACK
        def collect_page(hwnd, _):
            if u.GetDlgItem(hwnd, ids['IDC_CB_PROXYTYPE']) and u.GetDlgItem(hwnd, ids['IDC_EDIT_TARGETFILTER']):
                pages.append(hwnd)
            return True
        u.EnumChildWindows(nav, collect_page, 0)
        assert len(pages) == 1, pages
        page = pages[0]
        scale = u.GetDpiForWindow(nav) / 96
        x, y = round(50 * scale), round((78 + 44 + 20) * scale)  # PAGE_PROXY = 1
        send(nav, 0x201, 1, (y << 16) | x)
        send(nav, 0x202, 0, (y << 16) | x)
        wait(lambda: u.IsWindowVisible(page), 'proxy page')

        def control(ident):
            hwnd = u.GetDlgItem(page, ids[ident] if isinstance(ident, str) else ident)
            assert hwnd, ident
            return hwnd

        def text(ident):
            value = c.create_unicode_buffer(4096)
            send(control(ident), 0xD, len(value), c.addressof(value))  # WM_GETTEXT
            return value.value

        def rule_lines():
            return [line for line in text('IDC_EDIT_TARGETFILTER').split('\r\n') if line]

        def set_rules(*lines):
            buffer = c.create_unicode_buffer('\r\n'.join(lines))
            edit = control('IDC_EDIT_TARGETFILTER')
            send(edit, 0xC, 0, c.addressof(buffer))  # WM_SETTEXT
            # A multiline edit sends no EN_CHANGE for WM_SETTEXT; typing would.
            send(page, 0x111, ids['IDC_EDIT_TARGETFILTER'] | (0x300 << 16), edit)

        def hint_text():
            return text('IDC_STATIC_TARGETFILTER_HINT')

        def select_profile(name):
            combo = control('IDC_COMBO_CFGS')
            value = c.create_unicode_buffer(name)
            index = send(combo, 0x158, -1, c.addressof(value))  # CB_FINDSTRINGEXACT
            assert index >= 0, name
            send(combo, 0x14E, index)  # CB_SETCURSEL
            send(page, 0x111, ids['IDC_COMBO_CFGS'] | (1 << 16), combo)  # CBN_SELCHANGE

        send(control('IDC_RADIO_TAB_TARGET'), 0xF5)  # BM_CLICK
        button = control(PRIVATE_NETWORKS_ID)
        wait(lambda: u.IsWindowVisible(button), 'private networks button')
        assert text(PRIVATE_NETWORKS_ID) == catalog['page1.target_private_networks']

        # Button sits inside the card and overlaps neither the radios nor the rules box.
        def overlaps(a, b):
            return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]
        button_rect = rect(button, page)
        for other in ['IDC_RADIO_TARGETFILTER_BYPASS', 'IDC_RADIO_TARGETFILTER_PROXY',
                      'IDC_EDIT_TARGETFILTER', 'IDC_STATIC_TARGETFILTER_HINT']:
            assert not overlaps(button_rect, rect(control(other), page)), (other, button_rect)
        card = rect(control('IDC_STATIC_TARGETFILTER_GROUP'), page)
        assert card[0] <= button_rect[0] and button_rect[2] <= card[2], (card, button_rect)

        hint = catalog['page1.target_hint']
        expected = catalog['page1.target_rule_missing_port'].replace('%s', '*his-company.domain')
        save = control('IDC_BUTTON_SAVE_PROFILE')
        assert hint_text() == hint, hint_text()

        # Loading a profile refreshes the hint without any EN_CHANGE. Switch
        # before editing: unsaved edits would open a confirmation dialog.
        select_profile('BadRule')
        assert rule_lines() == ['*his-company.domain'], rule_lines()
        assert hint_text() == expected, hint_text()
        screenshot(page, work / 'target-warning.png')
        select_profile('Test')
        assert hint_text() == hint, hint_text()
        assert not u.IsWindowEnabled(save), 'Loaded profile starts clean'

        # The button marks the profile dirty by itself.
        send(button, 0xF5)
        assert u.IsWindowEnabled(save), 'Adding networks marks the profile dirty'
        assert rule_lines() == PRIVATE_NETWORKS, rule_lines()

        set_rules('*.example.org:443', '*his-company.domain')
        assert hint_text() == expected, hint_text()
        set_rules('*his-company.domain', 'fe80::1:443', '10.0.0.0/33:*')
        more = catalog['page1.target_rule_more'].replace('%d', '2')
        assert hint_text() == expected + more, hint_text()
        set_rules('# comment', '*his-company.domain:*', '*')
        assert hint_text() == hint, hint_text()

        set_rules('*.example.org:443', '192.168.0.0/16:*')
        send(button, 0xF5)
        lines = rule_lines()
        assert lines == ['*.example.org:443', '192.168.0.0/16:*'] + [
            line for line in PRIVATE_NETWORKS if line != '192.168.0.0/16:*'], lines
        send(button, 0xF5)  # Adding again changes nothing.
        assert rule_lines() == lines
        assert hint_text() == hint
        screenshot(page, work / 'target-private-networks.png')
        print('Target rules UI checks passed:', work)
    finally:
        if process.poll() is None:
            process.terminate(); process.wait(5)


if __name__ == '__main__':
    main()
