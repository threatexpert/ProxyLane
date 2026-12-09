"""Manage a saved profile from a version that supported a retired proxy type."""
import argparse
import configparser
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from ExitWarningE2ETests import USER, settings_page, text, wait_for, windows
from ProfileSharingE2ETests import command, dismiss, field, modal, names, select


def run(binaries):
    with TemporaryDirectory(prefix='pl-unsupported-profile-') as temp:
        folder = Path(temp)
        for name in ('ProxyLane64.exe', 'ProxyLaneHook32.dll', 'ProxyLaneHook64.dll'):
            shutil.copy2(binaries / name, folder / name)
        (folder / 'portable.flag').touch()
        ini = folder / 'ProxyLane.ini'
        ini.write_text('[options]\nlanguage=en-US\nlastselected=Old\n'
                       '[proxy_Old]\nType=EXTENSION\nNodeURI=fixture://test\n'
                       '[proxy_Server]\nType=SOCKS5\nHost=127.0.0.1\nPort=1080\n'
                       '[proxy_Chain]\nType=CHAIN\nHop1=Old\nHop2=Server\n', encoding='utf-16')

        def saved():
            cfg = configparser.ConfigParser(interpolation=None)
            cfg.read(ini, encoding='utf-16')
            return cfg

        process = subprocess.Popen([folder / 'ProxyLane64.exe'], cwd=folder)
        try:
            main = wait_for(lambda: next((w for w in windows(process.pid) if settings_page(w)), None), 'main')
            page = settings_page(main)
            wait_for(lambda: names(page), 'profile list')
            assert 'Old' in names(page), 'retired profile missing from startup list'
            wait_for(lambda: field(page, 1022) == 'Old', 'restore last selected profile')
            select(page, 'Chain')
            command(page, 1)
            dialog = modal(process, main)
            assert '"Old" cannot be part of a chain' in text(USER.GetDlgItem(dialog, 0xffff))
            dismiss(dialog, 1)
            select(page, 'Server')
            select(page, 'Old')
            assert 'EXTENSION' in field(page, 1146)
            assert USER.SendMessageW(USER.GetDlgItem(page, 1001), 0x147, 0, 0) == -1

            for control in (1, 1008):  # Enable and Test connection
                command(page, control)
                dialog = modal(process, main)
                assert 'EXTENSION' in text(USER.GetDlgItem(dialog, 0xffff))
                dismiss(dialog, 1)
            assert saved()['proxy_Old']['NodeURI'] == 'fixture://test'

            command(page, 1023)
            dialog = modal(process, main)
            assert 'Chain' in text(USER.GetDlgItem(dialog, 0xffff))
            dismiss(dialog, 1)
            wait_for(lambda: 'proxy_Old' not in saved(), 'delete retired profile')
            assert {'proxy_Chain', 'proxy_Server'} <= set(saved().sections())
            print('PASS retired profile can be opened and deleted, and cannot be enabled')
        finally:
            process.terminate()
            process.wait(10)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--bin', type=Path, default=Path('bin'))
    run(parser.parse_args().bin.resolve())
