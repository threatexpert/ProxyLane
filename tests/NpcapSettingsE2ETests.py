"""Check automatic Npcap activation and settings-page actions in a disposable GUI."""
import argparse
import configparser
import ctypes
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

import win32gui

from ApplicationPreloadE2ETests import page_with
from ExitWarningE2ETests import USER, text, wait_for, window_rect, windows
from LogonStartupE2ETests import navigate

ROOT = Path(__file__).resolve().parents[1]
OLD_SWITCH = 0x2560
TITLE, STATUS, AUTHORIZE, WEBSITE = 0x2561, 0x2563, 0x2564, 0x2565
GUARD_DIVIDER, NPCAP_DIVIDER, LANGUAGE_COMBO = 0x2541, 0x2542, 1064
OLD_PREFERENCE = 'RestoreUdpReplySource'
PROXY_TYPE, HOOK_UDP, HOOK_CHILD, UDP_WARNING = 1001, 1013, 1016, 0x2407


def visible_style(window):
    return bool(USER.GetWindowLongW(window, -16) & 0x10000000)  # WS_VISIBLE


def check_udp_warning(main, settings, status, stale, check_status, expected):
    """The proxy page flags the UDP switch while Npcap is not ready; the flag opens settings."""
    navigate(main, 1)
    proxy = page_with(main, UDP_WARNING)
    assert proxy, 'proxy page with Npcap warning icon'
    # Layout briefly clears WS_VISIBLE while it freezes redraw for the posted WM_SIZE.
    wait_for(lambda: USER.IsWindowVisible(proxy), 'proxy page shown')
    udp, warning = USER.GetDlgItem(proxy, HOOK_UDP), USER.GetDlgItem(proxy, UDP_WARNING)
    assert USER.IsWindowEnabled(udp), 'a fresh profile can proxy UDP'
    if expected in ('ready', 'ready_helper'):
        assert not visible_style(warning), 'Npcap is ready; no UDP warning'
        return
    assert USER.IsWindowVisible(warning), 'Npcap is unavailable; UDP warning shown'
    switch, icon = window_rect(udp), window_rect(warning)
    assert switch[2] <= icon[0] <= switch[2] + 8 * USER.GetDpiForWindow(main) // 96, (switch, icon)
    assert abs((switch[1] + switch[3]) - (icon[1] + icon[3])) <= 1, 'icon centred on the switch row'
    child = window_rect(USER.GetDlgItem(proxy, HOOK_CHILD))
    assert child[1] >= switch[3] or child[0] > icon[2], 'next switch does not overlap the icon'

    # Switching to a protocol without UDP proxying disables the switch and drops the icon.
    combo = USER.GetDlgItem(proxy, PROXY_TYPE)
    socks = USER.SendMessageW(combo, 0x0147, 0, 0)  # CB_GETCURSEL
    http = USER.SendMessageW(combo, 0x0158, ctypes.c_size_t(-1).value,  # CB_FINDSTRINGEXACT
                             ctypes.addressof(ctypes.create_unicode_buffer('HTTP')))
    assert socks >= 0 and http >= 0, (socks, http)
    for index in (http, socks):
        USER.SendMessageW(combo, 0x014E, index, 0)  # CB_SETCURSEL
        USER.SendMessageW(proxy, 0x0111, (1 << 16) | PROXY_TYPE, combo)  # WM_COMMAND CBN_SELCHANGE
        assert visible_style(warning) == (index == socks), 'icon follows the UDP switch state'

    # Clicking the icon opens Settings & About, which re-runs detection.
    USER.SendMessageW(status, 0x000c, 0, ctypes.addressof(stale))
    USER.SendMessageW(warning, 0x00F5, 0, 0)  # BM_CLICK
    wait_for(lambda: USER.IsWindowVisible(settings), 'icon opens settings')
    assert not visible_style(proxy), 'proxy page hidden'
    check_status()


def check_settings(folder, expected):
    ini = folder / 'ProxyLane.ini'
    # The opt-in AdminOnly case starts a real helper once, without starting a profile.
    cases = [(None, 'zh-CN')] if expected == 'ready_helper' else [(None, 'zh-CN'), ('0', 'en-US'), ('1', 'zh-CN')]
    for previous, language in cases:
        strings = json.loads((ROOT / 'src/ProxyLane/locales' / f'{language}.json').read_text(encoding='utf-8'))
        status_text = strings[f'npcap.{expected}']
        if expected == 'missing' and language == 'zh-CN':
            assert status_text == '当前不支持，可能无法正确代理部分 UDP 客户端，建议安装 Npcap。'
        fixture = f'[options]\nlanguage={language}\n'
        if expected == 'ready_helper':
            fixture += 'AdminHelperEnabled=1\n'
        if previous is not None:
            fixture += f'[Settings]\n{OLD_PREFERENCE}={previous}\n'
        ini.write_text(fixture, encoding='utf-16')
        process = subprocess.Popen([str(folder / 'ProxyLane64.exe')], cwd=folder)
        try:
            main = wait_for(lambda: next((w for w in windows(process.pid) if page_with(w, STATUS)), None),
                            'settings window')
            page = page_with(main, STATUS)
            status = USER.GetDlgItem(page, STATUS)

            def check_status():
                shown = text(status)
                if expected in ('failed', 'denied'):
                    assert shown.startswith(status_text + ' ') and shown[len(status_text):].strip(), shown
                else:
                    assert shown == status_text, shown

            if expected == 'ready_helper':
                wait_for(lambda: text(status) == status_text, 'AdminOnly relay before first profile')
                assert text(USER.GetDlgItem(page, 0x2539)) == strings['admin_helper.running']
            else:
                wait_for(lambda: text(status), 'startup detection')
            check_status()
            assert text(USER.GetDlgItem(page, TITLE)) == strings['npcap.title']
            assert not USER.GetDlgItem(page, OLD_SWITCH)
            assert not USER.GetDlgItem(page, 0x2566), 'obsolete copy-error button'

            # Mark the previous result to distinguish a fresh refresh from stale text.
            stale = ctypes.create_unicode_buffer('stale')
            USER.SendMessageW(status, 0x000c, 0, ctypes.addressof(stale))
            navigate(main, 4)
            assert USER.IsWindowVisible(page)
            check_status()
            assert bool(USER.IsWindowVisible(USER.GetDlgItem(page, AUTHORIZE))) == (expected in ('permission', 'denied'))
            assert bool(USER.IsWindowVisible(USER.GetDlgItem(page, WEBSITE))) == (expected == 'missing')
            dpi = USER.GetDpiForWindow(main)
            for width in (900, 674 if language == 'en-US' else 640):
                win32gui.SetWindowPos(main, 0, 0, 0, round(width * dpi / 96), round(650 * dpi / 96), 0x16)
                divider = USER.GetDlgItem(page, NPCAP_DIVIDER)
                assert USER.IsWindowVisible(divider), 'Missing divider between Npcap and language'
                left, top, right, bottom = window_rect(divider)
                guard = window_rect(USER.GetDlgItem(page, GUARD_DIVIDER))
                assert (left, right, bottom - top) == (guard[0], guard[2], 1)
                assert window_rect(status)[3] < top < bottom < window_rect(USER.GetDlgItem(page, LANGUAGE_COMBO))[1]
                if expected in ('missing', 'permission', 'denied'):
                    title = window_rect(USER.GetDlgItem(page, TITLE))
                    hint = window_rect(status)
                    action = window_rect(USER.GetDlgItem(page, AUTHORIZE))
                    assert action == window_rect(USER.GetDlgItem(page, WEBSITE))
                    toggle = window_rect(USER.GetDlgItem(page, 0x2532))  # Sign-in startup
                    assert max(title[2], hint[2]) < action[0] and action[2] == toggle[2]
                    assert abs((action[1] + action[3]) - (title[1] + hint[3])) <= 1
            USER.SendMessageW(status, 0x000c, 0, ctypes.addressof(stale))
            USER.SendMessageW(main, 0x001c, 1, 0)  # WM_ACTIVATEAPP after returning from the installer
            check_status()
            check_udp_warning(main, page, status, stale, check_status, expected)

            config = configparser.ConfigParser(interpolation=None)
            config.read(ini, encoding='utf-16')
            assert config.get('Settings', OLD_PREFERENCE, fallback=None) == previous
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', type=Path, default=ROOT / 'bin')
    parser.add_argument('--expect', choices=['missing', 'ready', 'ready_helper', 'permission', 'failed', 'denied'],
                        required=True, help='ready_helper requires AdminOnly Npcap and prompts for UAC once')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='proxylane-npcap-settings-') as directory:
        folder = Path(directory)
        for name in ('ProxyLane64.exe', 'ProxyLaneHook64.dll'):
            shutil.copy2(args.bin / name, folder / name)
        (folder / 'portable.flag').touch()
        check_settings(folder, args.expect)
    print('PASS Npcap startup, settings refresh, UDP warning icon and legacy preferences:', args.expect)
