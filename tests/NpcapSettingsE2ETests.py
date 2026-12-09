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
GUARD_DIVIDER, NPCAP_DIVIDER, LANGUAGE_COMBO = 0x253C, 0x253D, 1064
OLD_PREFERENCE = 'RestoreUdpReplySource'


def check_settings(folder, expected):
    ini = folder / 'ProxyLane.ini'
    for previous, language in [(None, 'zh-CN'), ('0', 'en-US'), ('1', 'zh-CN')]:
        strings = json.loads((ROOT / 'src/ProxyLane/locales' / f'{language}.json').read_text(encoding='utf-8'))
        status_text = strings[f'npcap.{expected}']
        if expected == 'missing' and language == 'zh-CN':
            assert status_text == '当前不支持，可能无法正确代理部分 UDP 客户端，建议安装 Npcap。'
        fixture = f'[options]\nlanguage={language}\n'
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

            config = configparser.ConfigParser(interpolation=None)
            config.read(ini, encoding='utf-16')
            assert config.get('Settings', OLD_PREFERENCE, fallback=None) == previous
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', type=Path, default=ROOT / 'bin')
    parser.add_argument('--expect', choices=['missing', 'ready', 'permission', 'failed', 'denied'], required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='proxylane-npcap-settings-') as directory:
        folder = Path(directory)
        for name in ('ProxyLane64.exe', 'ProxyLaneHook64.dll'):
            shutil.copy2(args.bin / name, folder / name)
        (folder / 'portable.flag').touch()
        check_settings(folder, args.expect)
    print('PASS Npcap startup, settings refresh and legacy preferences:', args.expect)
