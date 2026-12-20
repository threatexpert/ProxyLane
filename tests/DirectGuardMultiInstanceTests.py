"""Exercise shared guard ownership with independent processes and two PL windows.

The default backend uses the production coordinator and an in-memory firewall.
--live uses the release executable's runas path and an empty match directory.
"""
import argparse
import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET

import psutil
import pywintypes
import win32api
import win32con
import win32event
import win32gui

from DirectGuardInterfaceTests import page_with, text as control_text
from ExitWarningE2ETests import USER, capture_dialog, settings_page, windows
from HookRebindE2ETests import KERNEL

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/bin/x64/Release/DirectGuardTests.exe"


def wait(check, what, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = check()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError(what)


def signaled(name, presence=False):
    try:
        event = win32event.OpenEvent(0x00100000, False, name)
    except pywintypes.error as e:
        if e.winerror == 2:
            return False
        raise
    try:
        return presence or win32event.WaitForSingleObject(event, 0) == win32event.WAIT_OBJECT_0
    finally:
        event.Close()


def prepare(folder):
    targets = folder / "targets"
    targets.mkdir()
    config = ET.Element("rules", id=uuid.uuid4().hex, watch="true")
    ET.SubElement(config, "rule", group="QA", recursive="false", path=str(targets / "*.exe"))
    ET.ElementTree(config).write(folder / "ProxyLane.DirectGuard.xml", encoding="utf-8")
    return subprocess.check_output([str(FIXTURE), "--group-name", str(folder)], text=True).strip()


def active_count(folder):
    state = folder / "ProxyLane.DirectGuard.state" / os.environ["COMPUTERNAME"] / "status"
    return int(state.read_text(encoding="utf-8").splitlines()[1]) if state.exists() else 0


def stop_process(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=10)


def race(simultaneous_exit=False):
    with tempfile.TemporaryDirectory(prefix="PL guard election ") as tmp:
        folder = Path(tmp)
        scope = prepare(folder)
        barrier = win32event.CreateEvent(None, True, False, scope + "TestStart")
        exits = {tag: win32event.CreateEvent(None, True, False, scope + "TestExit" + tag) for tag in ("A", "B")}
        hosts = {}
        try:
            for tag in exits:
                hosts[tag] = subprocess.Popen([str(FIXTURE), "--race-client", tmp, tag])
            wait(lambda: all((folder / (tag + ".joined")).exists() for tag in hosts), "both clients registered")
            win32event.SetEvent(barrier)
            wait(lambda: all((folder / (tag + ".requested")).exists() for tag in hosts), "both requests completed")
            leaders = list(folder.glob("*.backend"))
            assert len(leaders) == 1, "only one client may enter the elevation callback"
            pid = int(leaders[0].read_text(encoding="utf-8"))
            leader = leaders[0].stem
            peer = "A" if leader == "B" else "B"
            wait(lambda: signaled(scope + "Monitoring"), "the elected backend is monitoring")
            if simultaneous_exit:
                for event in exits.values():
                    win32event.SetEvent(event)
                assert all(host.wait(timeout=10) == 0 for host in hosts.values())
                wait(lambda: not psutil.pid_exists(pid) and not signaled(scope + "Ready"), "both clients exited together")
                print("PASS both active clients exited simultaneously and released the shared backend")
                return
            stop_process(hosts[leader])
            (folder / "targets" / "after-owner-exit.exe").touch()
            wait(lambda: active_count(folder) == 1 and signaled(scope + "Monitoring"),
                 "remaining client discovers a new path after the launcher's abrupt exit")
            win32event.SetEvent(exits[peer])
            assert hosts[peer].wait(timeout=10) == 0
            wait(lambda: not psutil.pid_exists(pid) and not signaled(scope + "Ready"), "last exit releases backend")
            assert active_count(folder) == 1
            print("PASS simultaneous election issued one launch; original launcher crash and last graceful exit")
        finally:
            for host in hosts.values():
                stop_process(host)
            for event in [barrier, *exits.values()]:
                event.Close()


def release_hosts(live, mixed=False):
    with tempfile.TemporaryDirectory(prefix="PL guard windows ") as tmp:
        folder = Path(tmp)
        scope = prepare(folder)
        # Simulate a declined startup request until the isolated backend appears.
        # Neither opening a second window nor starting profiles may prompt again.
        declined = None if live else win32event.CreateEvent(None, True, True, scope + "Declined")
        for name in ("ProxyLane64.exe", "ProxyLaneHook64.dll", "ProxyLaneHook32.dll"):
            shutil.copy2(ROOT / "bin" / name, folder / name)
        exe = folder / "ProxyLane64.exe"
        # On x64 Windows the Win32 GUI forwards to ProxyLane64.exe. Exercise
        # cross-bitness with a Win32 coordinator and two distinct GUI files.
        # Both names resolve to ProxyLane.ini in portable mode.
        peer = folder / "ProxyLane.exe" if mixed else exe
        coordinator = FIXTURE
        if mixed:
            coordinator = ROOT / "tests/bin/Win32/Release/DirectGuardTests.exe"
            assert subprocess.check_output([str(coordinator), "--group-name", tmp], text=True).strip() == scope
            shutil.copy2(exe, peer)
        (folder / "portable.flag").touch()
        (folder / "ProxyLane.ini").write_text(
            "[options]\nlanguage=en-US\nlastselected=Local\n[proxy_Local]\nType=NOPROXY\nHookChildProcess=0\n",
            encoding="utf-16")
        hosts = []
        backend = None

        def backend_pids():
            found = set()
            for process in psutil.process_iter(["name"]):
                if process.info["name"] != exe.name or process.pid in {h.pid for h in hosts}:
                    continue
                try:
                    if Path(process.exe()) == exe:
                        found.add(process.pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            return found

        def command(page, control):
            win32gui.PostMessage(page, 0x111, control, win32gui.GetDlgItem(page, control))

        try:
            hosts.extend(subprocess.Popen([str(image)], cwd=tmp) for image in (exe, peer))
            main = [wait(lambda h=h: next((w for w in windows(h.pid) if settings_page(w)), None), "PL window")
                    for h in hosts]
            pages = [settings_page(m) for m in main]
            def members_ready():
                labels = [USER.GetDlgItem(win32gui.GetParent(p), 0x1010) for p in pages]
                return all(h and win32gui.IsWindowVisible(h) for h in labels) and signaled(scope + "Clients", presence=True)
            wait(members_ready, "both PL windows initialized shared guard membership")
            def check_sidebar(page, caption, color):
                from PIL import Image
                sidebar = win32gui.GetParent(page)
                wait(lambda: control_text(sidebar, 0x1010) == caption, caption)
                label = win32gui.GetDlgItem(sidebar, 0x1010)
                capture = folder / "sidebar-status.png"
                capture_dialog(label, capture)
                with Image.open(capture) as painted:
                    # Ignore the dot on the left and sample the rendered caption itself.
                    region = painted.crop((painted.width // 8, 0, painted.width, painted.height)).convert("RGB")
                    assert color in set(region.getdata()), (caption, color)
            if not live:
                check_sidebar(pages[0], "Direct guard configured", (102, 112, 133))
                assert signaled(scope + "Declined") and not signaled(scope + "Starting", presence=True)
                backend = subprocess.Popen([str(coordinator), "--shared-fixture", tmp])
                wait(lambda: signaled(scope + "Ready"), "fixture uses the shared backend scope")
            # Queue both real proxy start commands before waiting for either window.
            for page in pages:
                command(page, 1)
            wait(lambda: all(win32gui.IsWindowEnabled(win32gui.GetDlgItem(p, 2)) for p in pages), "both proxies started")
            wait(lambda: signaled(scope + "Monitoring"), "shared watcher starts", 120 if live else 20)
            if live:
                pids = backend_pids()
                assert len(pids) == 1, ("expected one elevated release backend", pids)
            if not live:
                check_sidebar(pages[0], "Direct connection guard on", (22, 163, 74))
                # DirectGuard's fixture owns the common Ready event but has no
                # helper pipe. Both PL windows must distinguish these states.
                if not ctypes.windll.shell32.IsUserAnAdmin():
                    for host in hosts:
                        about = wait(lambda: next((page_with(w, 0x2539) for w in windows(host.pid)
                                                   if page_with(w, 0x2539)), None), "administrator helper row")
                        wait(lambda: "cannot reach" in control_text(about, 0x2539),
                             "shared Ready does not imply a usable helper")
            pid = next(iter(pids)) if live else backend.pid
            def open_from(page):
                label = win32gui.GetDlgItem(win32gui.GetParent(page), 0x1010)
                win32gui.PostMessage(label, 0x201, 1, (5 << 16) | 5)
                win32gui.PostMessage(label, 0x202, 0, (5 << 16) | 5)
            def managers():
                return [hwnd for hwnd in windows(pid) if win32gui.GetWindowText(hwnd).startswith("Direct connection protection")]
            def focus_pl(hwnd):
                # Reproduce the foreground user's click on our test PL only.
                if win32gui.GetForegroundWindow() == hwnd:
                    return
                # Use PL's own Open-from-tray path in case proxy startup hid the window.
                win32gui.SendMessage(hwnd, 0x8000 + 100, 102, win32con.WM_LBUTTONDBLCLK)
                if win32gui.GetForegroundWindow() == hwnd:
                    return
                cursor = win32api.GetCursorPos()
                flags = win32con.SWP_NOSIZE | win32con.SWP_NOACTIVATE | win32con.SWP_SHOWWINDOW
                # Stagger the two otherwise identical windows so each has an exposed caption.
                left = 12 if hwnd == main[0] else 240
                top = 16 if hwnd == main[0] else 58
                win32gui.SetWindowPos(hwnd, win32con.HWND_TOPMOST, left, top, 0, 0, flags)
                try:
                    left, top, right, _ = win32gui.GetWindowRect(hwnd)
                    point = (left + 60 if hwnd == main[0] else right - 185, top + 17)
                    wait(lambda: win32gui.GetAncestor(win32gui.WindowFromPoint(point), 2) == hwnd,
                         f"test caption reachable at {point}, window {win32gui.GetWindowRect(hwnd)}")
                    win32api.SetCursorPos(point)
                    win32api.mouse_event(win32con.MOUSEEVENTF_LEFTDOWN, 0, 0)
                    win32api.mouse_event(win32con.MOUSEEVENTF_LEFTUP, 0, 0)
                    wait(lambda: win32gui.GetForegroundWindow() == hwnd, "test PL received foreground input")
                finally:
                    win32gui.SetWindowPos(hwnd, win32con.HWND_NOTOPMOST, 0, 0, 0, 0, flags | win32con.SWP_NOMOVE)
                    win32api.SetCursorPos(cursor)

            focus_pl(main[0])
            open_from(pages[0])
            manager = wait(lambda: next(iter(managers()), None), "first PL opens the shared manager")
            wait(lambda: win32gui.GetForegroundWindow() == manager, "first open activates the manager")
            if not live:
                wait(lambda: control_text(manager, 5230) == "File monitoring is active", "manager reports active file monitoring")
                win32gui.ShowWindow(manager, win32con.SW_MINIMIZE)
            focus_pl(main[1])
            guard_settings = page_with(main[1], 0x2505)
            command(guard_settings, 0x2505)
            wait(lambda: win32gui.GetForegroundWindow() == manager and not win32gui.IsIconic(manager),
                 "second PL brings the existing manager to the foreground")
            if not live:
                command(manager, 5203)
                editor = wait(lambda: next((w for w in windows(pid) if win32gui.GetWindowText(w) == "Program path rule"), None),
                              "nested rule editor")
                focus_pl(main[0])
                open_from(pages[0])
                wait(lambda: win32gui.GetForegroundWindow() == editor, "reopening activates the modal editor")
                command(editor, 2)
            command(pages[0], 2)
            wait(lambda: win32gui.IsWindowEnabled(win32gui.GetDlgItem(pages[0], 1)), "first proxy stopped")
            if not live:
                (folder / "targets" / "still-watching.exe").touch()
                wait(lambda: active_count(folder) == 1, "second profile keeps file notifications active")
                for i in range(55):
                    (folder / "targets" / f"upgrade-{i}.exe").touch()
                wait(lambda: active_count(folder) == 56 and signaled(scope + "Monitoring"),
                     "saved rules automatically protect a burst of new executables beyond 50 paths")
            assert signaled(scope + "Monitoring")
            win32gui.PostMessage(main[0], 0x10, 0, 0)
            hosts[0].wait(timeout=15)
            assert managers() == [manager], "the same manager survives the first PL exit"
            assert signaled(scope + "Monitoring")
            command(pages[1], 2)
            wait(lambda: not signaled(scope + "Monitoring"), "last profile stops monitoring")
            assert signaled(scope + "Ready"), "last idle PL keeps the elevated session available"
            if not live:
                check_sidebar(pages[1], "Direct guard configured", (102, 112, 133))
                wait(lambda: control_text(manager, 5230) == "File monitoring awaits proxy startup",
                     "manager distinguishes a stopped proxy from disabled monitoring")

            command(pages[1], 1)
            wait(lambda: signaled(scope + "Monitoring"), "remaining PL resumes monitoring")
            if live:
                assert backend_pids() == pids
            hosts[1].terminate()
            hosts[1].wait(timeout=10)
            wait(lambda: not signaled(scope + "Ready") and not signaled(scope + "Monitoring"),
                 "last PL crash releases the backend")
            if backend:
                assert backend.wait(timeout=10) == 0
            if live:
                wait(lambda: not backend_pids(), "release backend process exits")
            print("PASS two release PL windows: simultaneous start, one stop/exit, last stop, resume and final crash",
                  "(real elevated backend)" if live else "(isolated firewall)")
        finally:
            for host in hosts:
                stop_process(host)
            if backend and backend.poll() is None:
                try:
                    backend.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    stop_process(backend)
            if declined is not None:
                declined.Close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--mixed", action="store_true", help="use an isolated Win32 backend with two separate x64 GUI images")
    args = parser.parse_args()
    if KERNEL.GetModuleHandleW("ProxyLaneHook64.dll"):
        assert ctypes.WinDLL("ProxyLaneHook64.dll").gp_UnhookWinsock()
    if not args.live:
        race()
        race(simultaneous_exit=True)
    release_hosts(args.live, args.mixed)
