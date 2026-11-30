"""Exercise sign-in startup with a disposable portable copy.

--registration also exercises the real HKCU Run entry. It requires an unused
ProxyLane value and removes only the command registered by this test.
"""
import argparse
import configparser
import ctypes
from pathlib import Path
import shutil
import subprocess
import tempfile
import winreg

import psutil
import win32gui
import win32process

from ApplicationPreloadE2ETests import page_with
from ExitWarningE2ETests import USER, wait_for, windows, settings_page, text, window_rect
from ProfileSharingE2ETests import command
from HookRebindE2ETests import KERNEL

RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
PROFILE = '办公 "A"'
TRAY = 0x8000 + 100


def registration():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            return winreg.QueryValueEx(key, 'ProxyLane')[0]
    except FileNotFoundError:
        return None


def navigate(main, index):
    nav = USER.GetDlgItem(main, 0x1006)
    # Coordinates are in the navigation window's DPI space.
    dpi = USER.GetDpiForWindow(nav)
    y = (92 + 44 * index) * dpi // 96
    USER.SendMessageW(nav, 0x201, 1, (y << 16) | (32 * dpi // 96))


def open_from_tray_menu(main, pid):
    USER.PostMessageW(main, TRAY, 102, 0x205)  # WM_RBUTTONUP

    def find_menu():
        matches = []
        def visit(hwnd, _):
            if (win32process.GetWindowThreadProcessId(hwnd)[1] == pid
                    and win32gui.GetClassName(hwnd) == '#32768' and USER.IsWindowVisible(hwnd)):
                matches.append(hwnd)
            return True
        win32gui.EnumWindows(visit, None)
        return matches[0] if matches else None

    popup = wait_for(find_menu, 'owned tray menu')
    menu = USER.SendMessageW(popup, 0x1e1, 0, 0)  # MN_GETHMENU
    assert win32gui.GetMenuItemID(menu, 0) == 1
    USER.PostMessageW(main, 0x100, 0x28, 0)  # Down selects the first menu item.
    wait_for(lambda: win32gui.GetMenuState(menu, 0, 0x400) & 0x80, 'Open item highlighted')
    USER.PostMessageW(main, 0x100, 0x0d, 0)  # Enter activates it.
    wait_for(lambda: not USER.IsWindow(popup), 'Open command')


def run(exercise_registry):
    # Launch as Explorer would, even when the developer's shell is itself proxied.
    if KERNEL.GetModuleHandleW('ProxyLaneHook64.dll'):
        assert ctypes.WinDLL('ProxyLaneHook64.dll').gp_UnhookWinsock()
    binaries = Path(__file__).resolve().parents[1] / 'bin'
    if exercise_registry and registration() is not None:
        raise RuntimeError('The ProxyLane Run entry is already in use.')
    with tempfile.TemporaryDirectory(prefix='PL logon ') as tmp:
        folder = Path(tmp)
        exe = folder / 'ProxyLane64.exe'
        ini = folder / 'ProxyLane.ini'
        for name in ('ProxyLane.exe', 'ProxyLane64.exe', 'ProxyLaneHook32.dll', 'ProxyLaneHook64.dll'):
            shutil.copy2(binaries / name, folder / name)
        (folder / 'portable.flag').touch()
        fixture = ('[options]\nlanguage=en-US\nlastselected=B\n'
                   f'[proxy_{PROFILE}]\nType=NOPROXY\n[proxy_B]\nType=NOPROXY\n'
                   '[proxy_Broken]\nType=CHAIN\nHop1=Missing\n')
        ini.write_text(fixture, encoding='utf-16')
        process = None
        native = None
        command_line = None

        def launch(args=None):
            nonlocal process
            process = subprocess.Popen(args or [str(exe)], cwd=folder)
            return wait_for(lambda: next((w for w in windows(process.pid) if page_with(w, 0x2535)), None), 'initialized window')

        def stop():
            if native is not None and native.is_running():
                native.terminate()
                native.wait(10)
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(10)

        def check_last():
            data = configparser.ConfigParser(interpolation=None)
            data.read(ini, encoding='utf-16')
            assert data['options']['lastselected'] == 'B'

        try:
            if exercise_registry:
                main = launch()
                page = settings_page(main)
                navigate(main, 4)
                about = page_with(main, 0x2532)
                check = USER.GetDlgItem(about, 0x2532)
                title = USER.GetDlgItem(about, 0x2536)
                subtitle = USER.GetDlgItem(about, 0x2537)
                card = window_rect(USER.GetDlgItem(about, 0x2531))
                language = window_rect(USER.GetDlgItem(about, 1064))
                switch = window_rect(check)
                assert card[1] < window_rect(title)[1] < window_rect(subtitle)[1] < language[1] < card[3]
                assert window_rect(title)[0] == window_rect(subtitle)[0] < switch[0]
                assert switch[2] == language[2]
                assert text(title) == text(check) and text(subtitle)
                assert win32gui.GetWindowLong(check, -16) & 0xf == 0xb  # BS_OWNERDRAW
                assert not USER.IsWindowEnabled(check)
                assert 'Enable a proxy profile' in text(USER.GetDlgItem(about, 0x2535))
                name = ctypes.create_unicode_buffer(PROFILE)
                combo = USER.GetDlgItem(page, 1022)
                assert USER.SendMessageW(combo, 0x14d, -1, ctypes.addressof(name)) >= 0
                USER.SendMessageW(page, 0x111, 1022 | (1 << 16), combo)
                command(page, 1)
                wait_for(lambda: USER.IsWindowEnabled(check), 'enable startup control')
                assert not text(USER.GetDlgItem(about, 0x2535)), 'prospective profile belongs in the switch tooltip'
                assert registration() is None
                USER.SendMessageW(check, 0xf5, 0, 0)
                command_line = wait_for(registration, 'registered Run command')
                assert command_line.startswith(f'"{exe}" --logon-start --profile ')
                assert PROFILE in text(USER.GetDlgItem(about, 0x2533))
                assert str(exe) in text(USER.GetDlgItem(about, 0x2534))
                profile_rect = window_rect(USER.GetDlgItem(about, 0x2533))
                path_rect = window_rect(USER.GetDlgItem(about, 0x2534))
                assert profile_rect[1] == path_rect[1] and profile_rect[2] <= path_rect[0]
                assert not text(USER.GetDlgItem(about, 0x2535)), 'healthy registration needs no warning'
                command(page, 2)
                wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 1)), 'profile stopped')
                other_name = ctypes.create_unicode_buffer('B')
                assert USER.SendMessageW(combo, 0x14d, -1, ctypes.addressof(other_name)) >= 0
                USER.SendMessageW(page, 0x111, 1022 | (1 << 16), combo)
                command(page, 1)
                wait_for(lambda: USER.IsWindowEnabled(USER.GetDlgItem(page, 2)), 'profile B running')
                check_last()
                assert registration() == command_line
                stop()

            main = launch(command_line or [str(exe), '--logon-start', '--profile', PROFILE])
            page = settings_page(main)
            wait_for(lambda: text(USER.GetDlgItem(page, 1022)) == PROFILE and
                     USER.IsWindowEnabled(USER.GetDlgItem(page, 2)), 'registered profile running')
            assert text(USER.GetDlgItem(page, 1022)) == PROFILE
            assert not USER.IsWindowVisible(main)
            check_last()
            navigate(main, 4)
            USER.SendMessageW(main, TRAY, 102, 0x203)
            assert USER.IsWindowVisible(page_with(main, 1072)), 'first tray open must select Applications'
            navigate(main, 4)
            about = page_with(main, 0x2532)
            USER.ShowWindow(main, 0)
            USER.SendMessageW(main, TRAY, 102, 0x203)
            assert USER.IsWindowVisible(about), 'second tray open must preserve Settings'
            stop()

            if exercise_registry:
                # Another portable copy has its own INI. Validate the registered copy.
                other = folder / 'other'
                other.mkdir()
                for item in folder.iterdir():
                    if item.is_file() and item.suffix != '.ini':
                        shutil.copy2(item, other / item.name)
                (other / ini.name).write_text('[options]\nlanguage=en-US\n[proxy_B]\nType=NOPROXY\n', encoding='utf-16')
                main = launch([str(other / exe.name)])
                about = page_with(main, 0x2532)
                navigate(main, 4)
                detail = USER.GetDlgItem(about, 0x2535)
                assert 'different copy' in text(detail) and 'does not exist' not in text(detail)
                ini.write_text('[options]\nlanguage=en-US\nlastselected=B\n[proxy_B]\nType=NOPROXY\n', encoding='utf-16')
                navigate(main, 1)
                navigate(main, 4)
                assert 'does not exist' in text(detail)
                USER.SendMessageW(USER.GetDlgItem(about, 0x2532), 0xf5, 0, 0)
                assert registration() is None
                stop()
                ini.write_text(fixture, encoding='utf-16')

            for profile, reason in [('Deleted', 'does not exist'), ('Broken', 'chain'), ('', 'specify a profile')]:
                args = ['--profile', profile] if profile else []
                main = launch([str(exe), '--logon-start', *args])
                log = USER.GetDlgItem(page_with(main, 1043), 1000)
                wait_for(lambda: 'Sign-in startup failed' in text(log), 'startup failure')
                assert profile in text(log) and reason in text(log).lower()
                assert not USER.IsWindowVisible(main)
                assert not USER.IsWindowEnabled(USER.GetDlgItem(settings_page(main), 2))
                check_last()
                if profile == 'Deleted':
                    # Activate the submitted failure balloon. It must not consume first tray Open.
                    USER.SendMessageW(main, TRAY, 102, 0x405)
                    assert USER.IsWindowVisible(main), 'failure balloon was not submitted'
                    navigate(main, 4)
                    USER.ShowWindow(main, 0)
                    open_from_tray_menu(main, process.pid)
                    wait_for(lambda: USER.IsWindowVisible(page_with(main, 1072)), 'tray menu opened Applications')
                stop()

            # The 32-bit launcher must forward the registration to its native host.
            process = subprocess.Popen([str(folder / 'ProxyLane.exe'), '--logon-start', '--profile', PROFILE], cwd=folder)
            native = wait_for(lambda: next((p for p in psutil.Process(process.pid).children()
                                            if Path(p.exe()) == exe), None), 'native host')
            main = wait_for(lambda: next((w for w in windows(native.pid) if page_with(w, 0x2535)), None), 'native dialog')
            page = settings_page(main)
            wait_for(lambda: text(USER.GetDlgItem(page, 1022)) == PROFILE and
                     USER.IsWindowEnabled(USER.GetDlgItem(page, 2)), 'native profile running')
            assert not USER.IsWindowVisible(main)
            check_last()
            stop()
            print('PASS: registered profile, hidden startup, first tray open, failures and lastselected')
            if exercise_registry:
                print('PASS: enable/disable Run entry, quoted profile, portable paths and missing profile')
        finally:
            stop()
            if exercise_registry:
                current = registration()
                if current and isinstance(current, str) and current.startswith(f'"{exe}" --logon-start --profile '):
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as key:
                        winreg.DeleteValue(key, 'ProxyLane')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--registration', action='store_true')
    run(parser.parse_args().registration)
