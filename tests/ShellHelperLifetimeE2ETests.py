"""Real product Shell hooks: parent/target exit, orphan helper, Squirrel and descendants.

Uses isolated binaries/configuration. A real Squirrel --updateSelf test copies the
updater into the test directory; it never replaces the installed Update.exe.
"""
import argparse
import ctypes as C
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import uuid

import psutil
from AppLauncherE2ETests import transact
from ShellLaunchE2ETests import wait_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin', type=Path, required=True)
    parser.add_argument('--squirrel', type=Path)
    parser.add_argument('--elevated', action='store_true', help='Exercise runas; requires user UAC approval')
    args = parser.parse_args()
    k = C.WinDLL('kernel32', use_last_error=True)
    k.GetModuleHandleW.argtypes = [C.c_wchar_p]; k.GetModuleHandleW.restype = C.c_void_p
    hook = 'ProxyLaneHook%d.dll' % (C.sizeof(C.c_void_p) * 8)
    if k.GetModuleHandleW(hook):
        assert C.WinDLL(hook).gp_UnhookWinsock()
    k.CreateEventW.argtypes = [C.c_void_p, C.c_int, C.c_int, C.c_wchar_p]; k.CreateEventW.restype = C.c_void_p
    k.SetEvent.argtypes = k.CloseHandle.argtypes = [C.c_void_p]
    k.OpenProcess.argtypes = [C.c_ulong, C.c_int, C.c_ulong]; k.OpenProcess.restype = C.c_void_p
    k.OpenThread.argtypes = k.OpenProcess.argtypes; k.OpenThread.restype = C.c_void_p
    k.ResumeThread.argtypes = [C.c_void_p]; k.ResumeThread.restype = C.c_ulong
    k.WaitForSingleObject.argtypes = [C.c_void_p, C.c_ulong]; k.WaitForSingleObject.restype = C.c_ulong
    k.GetExitCodeProcess.argtypes = [C.c_void_p, C.POINTER(C.c_ulong)]
    root = Path('build/qa/shell-parent-' + uuid.uuid4().hex[:8]).resolve()
    root.mkdir(parents=True)
    print('Artifacts:', root, flush=True)
    for name in ('ProxyLane.exe', 'ProxyLane64.exe', 'ProxyLaneHook32.dll', 'ProxyLaneHook64.dll'):
        shutil.copy2(args.bin / name, root / name)
    probes = {}
    for bits, platform in ((32, 'Win32'), (64, 'x64')):
        probes[bits] = root / ('probe%d.exe' % bits)
        shutil.copy2(Path('build/tools/shell-launch-probe') / platform / 'ShellLaunchProbe.exe', probes[bits])
    (root / 'portable.flag').touch()
    (root / 'ProxyLane.ini').write_text('''[options]
lastselected=ShellParent
language=en-US
[proxy_ShellParent]
HookChildProcess=1
HookTCP=1
HookUDP=0
BlockUDP=1
dnsOpt=1
ChildFilterMode=1
TargetFilterMode=1
Type=SOCKS5
Host=127.0.0.1
Port=7890
Transport=PLAIN
''')
    handles = []

    def event():
        name = 'Local\\PLShellParent-' + uuid.uuid4().hex
        handle = k.CreateEventW(None, True, False, name)
        assert handle
        handles.append(handle)
        return handle, name

    def record(path, key=None):
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            text = wait_file(path)
            result = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
            if key is None or key in result:
                return result
            time.sleep(.05)
        raise AssertionError((path, key))

    def open_process(pid):
        handle = k.OpenProcess(0x101000, False, pid)
        assert handle, (pid, C.get_last_error())
        handles.append(handle)
        return handle

    def exit_code(handle):
        assert k.WaitForSingleObject(handle, 30000) == 0, 'process did not exit'
        code = C.c_ulong()
        assert k.GetExitCodeProcess(handle, C.byref(code))
        return code.value

    def launch(command):
        return subprocess.Popen([str(x) for x in command], cwd=root, creationflags=subprocess.CREATE_NO_WINDOW,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def cli(target, tail=()):
        return [root / 'ProxyLane64.exe', '--auto', '--profile', 'ShellParent', '--wait-exit', '--run', target, '--', *tail]

    def caller(bits, label, target, tail, code=73, verb='open', denied=False):
        release, name = event()
        report = root / (label + '.caller')
        p = launch(cli(probes[bits], ['--parent-shell-denied' if denied else '--parent-shell', report, name, str(code), verb, target, subprocess.list2cmdline([str(x) for x in tail])]))
        info = record(report, 'helper')
        assert info['hook'] == '1', info
        return p, release, info, open_process(int(info['helper']))

    try:
        previous = set(os.listdir('\\\\.\\pipe\\'))
        initial = root / 'owner.txt'
        owner = launch([root / 'ProxyLane64.exe', '--auto', '--profile', 'ShellParent', '--run', probes[64], '--', '--record', initial])
        assert record(initial)['hook'] == '1'
        pipes = ['\\\\.\\pipe\\' + name for name in set(os.listdir('\\\\.\\pipe\\')) - previous if name.startswith('PRCPipeName')]
        pipes = [p for p in pipes if struct.unpack('<IIQ', transact(p, 1, 4)[-1048:-1032])[1] == owner.pid]
        assert len(pipes) == 1, pipes
        pipe = pipes[0]

        for caller_bits, target_bits in ((32, 32), (32, 64), (64, 32), (64, 64)):
            label = 'squirrel-%d-%d' % (caller_bits, target_bits)
            report = root / (label + '.target')
            wrapper, release, parent, helper = caller(caller_bits, label, probes[target_bits], ['--squirrel-child', report])
            child = record(report)
            assert child['hook'] == '1' and child['parent'] == parent['helper'], (parent, child)
            assert psutil.Process(int(parent['helper'])).ppid() == int(parent['pid'])
            assert k.WaitForSingleObject(helper, 200) == 258
            k.SetEvent(release)
            assert wrapper.wait(timeout=30) == 73
            assert exit_code(helper) == 73
            assert record(Path(str(report) + '.done'))['hook'] == '1'
            assert record(Path(str(report) + '.child'))['hook'] == '1'
            print('PASS:', label, 'real parent exit=73, helper exit=73, target and descendant hooked', flush=True)

        for code in (259, 0xC0000005):
            child_event, name = event()
            report = root / ('child-first-%d.target' % code)
            wrapper, release, parent, helper = caller(64, 'child-first-%d' % code, probes[64], ['--wait-child', report, name, str(code)])
            assert record(report)['parent'] == parent['helper']
            k.SetEvent(child_event)
            assert exit_code(helper) == code
            assert psutil.pid_exists(int(parent['pid']))
            k.SetEvent(release); wrapper.wait(timeout=30)
            print('PASS: target-first exact exit', code, flush=True)

        child_event, name = event(); report = root / 'denied-parent.target'
        wrapper, release, parent, helper = caller(64, 'denied-parent', probes[64],
            ['--wait-child', report, name, '22'], denied=True)
        assert record(report)['hook'] == '1'
        assert exit_code(helper) == 0
        k.SetEvent(child_event); k.SetEvent(release); wrapper.wait(timeout=30)
        print('PASS: real parent access denied, target launched and helper exits without waiting', flush=True)

        # Start a helper suspended, let its actual parent disappear, then resume.
        # No product-only switch or artificial parent identity is used.
        child_event, name = event()
        report = root / 'orphan.target'
        command = [str(root / 'ProxyLane.exe'), '--auto', '--profile', 'ShellParent', '--wait-exit', '--literal-arguments',
                   '--shell-pipe', pipe, '--show-window', '0', '--run', str(probes[64]), '--', '--wait-child', str(report), name, '19']
        orphan_ids = root / 'orphan.ids'
        spawner = root / 'orphan.py'
        spawner.write_text('import _winapi,subprocess\nfrom pathlib import Path\n'
            'h,t,pid,tid=_winapi.CreateProcess(None,subprocess.list2cmdline(%r),None,None,False,4,None,None,subprocess.STARTUPINFO())\n'
            'Path(%r).write_text(str(pid)+","+str(tid))\n_winapi.CloseHandle(h)\n_winapi.CloseHandle(t)\n' % (command, str(orphan_ids)))
        spawner_proc = launch([sys.executable, spawner]); assert spawner_proc.wait(timeout=20) == 0
        spawner_proc._handle.Close()
        pid, tid = map(int, orphan_ids.read_text().split(',')); helper = open_process(pid)
        thread = k.OpenThread(2, False, tid); assert thread
        assert k.ResumeThread(thread) == 1; k.CloseHandle(thread)
        child = record(report)
        assert child['hook'] == '1' and int(child['parent']) == pid
        assert exit_code(helper) == 0 and psutil.pid_exists(int(child['pid']))
        k.SetEvent(child_event)
        print('PASS: missing real parent, x86 helper injects x64 target and exits without waiting', flush=True)

        failure_report = root / 'must-not-run.txt'
        failed = launch([root / 'ProxyLane64.exe', '--auto', '--profile', 'ShellParent', '--wait-exit',
            '--literal-arguments', '--shell-pipe', '\\\\.\\pipe\\PRCPipeName-missing-' + uuid.uuid4().hex,
            '--run', probes[64], '--', '--record', failure_report])
        assert failed.wait(timeout=30) == 7 and not failure_report.exists()
        print('PASS: injection/PRC failure cancels target and returns failure, no direct fallback', flush=True)

        if args.squirrel:
            app = root / 'squirrel-app'; app.mkdir()
            squirrel = app / 'Squirrel.exe'; shutil.copy2(args.squirrel, squirrel)
            output = root / 'Update.exe'
            wrapper, release, parent, helper = caller(64, 'real-squirrel', squirrel, ['--updateSelf=' + str(output)], 37)
            log = app / 'Squirrel-UpdateSelf.log'
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if log.exists() and ('About to wait for parent PID ' + parent['helper']) in log.read_text(errors='replace'): break
                time.sleep(.05)
            else: raise AssertionError('Squirrel did not wait on the helper')
            running = psutil.Process(int(parent['helper'])).children()
            assert len(running) == 1 and Path(running[0].exe()) == squirrel
            assert any(Path(m.path).name.lower().startswith('proxylanehook') for m in running[0].memory_maps())
            assert not output.exists()
            k.SetEvent(release); assert wrapper.wait(timeout=30) == 37
            assert exit_code(helper) == 37
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if output.exists() and output.read_bytes() == squirrel.read_bytes(): break
                time.sleep(.05)
            else: raise AssertionError('Squirrel did not complete its isolated self-update')
            print('PASS: installed Squirrel copy waited on helper, then replaced isolated Update.exe', flush=True)

        if args.elevated:
            release_child, name = event(); report = root / 'elevated.target'
            wrapper, release, parent, helper = caller(64, 'elevated', probes[64], ['--wait-child', report, name, '87'], verb='runas')
            target = record(report)
            assert target['hook'] == '1' and target['admin'] == '1' and target['parent'] == parent['helper']
            k.SetEvent(release_child); assert exit_code(helper) == 87
            k.SetEvent(release); wrapper.wait(timeout=30)
            print('PASS: runas helper creates/injects target and propagates target exit', flush=True)
            manifest = root / 'require-admin.manifest'
            manifest.write_text('''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
<requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
</requestedPrivileges></security></trustInfo></assembly>''')
            admin_target = root / 'require-admin.exe'; shutil.copy2(probes[64], admin_target)
            mt = Path(os.environ['ProgramFiles(x86)']) / 'Microsoft SDKs/Windows/v7.1A/Bin/mt.exe'
            subprocess.run([str(mt), '-nologo', '-manifest', str(manifest), '-outputresource:' + str(admin_target) + ';#1'], check=True)
            release_child, name = event(); report = root / 'manifest.target'
            wrapper, release, parent, helper = caller(64, 'manifest', admin_target, ['--wait-child', report, name, '89'])
            target = record(report)
            assert target['hook'] == '1' and target['admin'] == '1'
            assert target['parent'] != str(owner.pid)
            k.SetEvent(release_child); assert exit_code(helper) == 89
            k.SetEvent(release); wrapper.wait(timeout=30)
            print('PASS: open verb + requireAdministrator elevates a local helper, target exit=89', flush=True)

        # Shortcut policy is checked again after resolution in the local helper.
        # Preserve policy exit 10, distinct from injection failure 7.
        import win32com.client
        owner.terminate(); owner.wait(timeout=20)
        ini = root / 'ProxyLane.ini'
        ini.write_text(ini.read_text().replace('ChildFilterMode=1', 'ChildFilterMode=0\nChildFilter=*excluded.exe'))
        excluded = root / 'excluded.exe'; shutil.copy2(probes[64], excluded)
        link = root / 'excluded.lnk'
        shortcut = win32com.client.Dispatch('WScript.Shell').CreateShortcut(str(link))
        shortcut.TargetPath = str(excluded); shortcut.Save()
        ready = root / 'policy-owner.txt'
        owner = launch([root / 'ProxyLane64.exe', '--auto', '--profile', 'ShellParent', '--run', probes[64], '--', '--record', ready])
        assert record(ready)['hook'] == '1'
        report = root / 'policy-must-not-run.txt'
        wrapper, release, parent, helper = caller(64, 'excluded-shortcut', link, ['--record', report])
        assert exit_code(helper) == 10 and not report.exists()
        k.SetEvent(release); wrapper.wait(timeout=30)
        print('PASS: resolved shortcut policy rejection remains exit 10 and target never runs', flush=True)
    finally:
        for p in psutil.process_iter(['exe']):
            try:
                if p.info['exe'] and Path(p.info['exe']).is_relative_to(root):
                    p.terminate(); p.wait(timeout=10)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        for handle in handles: k.CloseHandle(handle)


if __name__ == '__main__':
    main()
