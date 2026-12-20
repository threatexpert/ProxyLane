"""Local-only UDP hook regression using the existing SOCKS5 datagram fixture."""
import argparse
import subprocess
from doh_transport import Proxy, isolate_controller


def run(host, mode):
    name = "udp-send-hook.invalid"
    udp_target, tcp_target, count = {
        "fakeip": ((name, 9999, 3), (name, 18888, 3), 120),
        "fakeip-legacy": ((name, 9999, 3), (name, 18888, 3), 120),
        "fakeip-custom": ((name, 9999, 3), (name, 18888, 3), 120),
        "fakeip6": ((name, 9999, 3), None, 120),
        "normal": (None, None, 120),
        "rebind": (None, None, 5),
        "single-route": (None, None, 1),
        "single-route-doh": (None, None, 1),
        "npcap": (None, None, 11),
        "npcap-bound": (None, None, 11),
        "npcap-bound-lan": (None, None, 11),
        "bound-lan": (None, None, 2),
        "npcap6": (None, None, 11),
        "npcap-dualstack": (None, None, 11),
        "npcap-fakeip": ((name, 9999, 3), None, 3),
        "fakeip-unmapped": (("198.18.255.254", 9999, 1), ("198.18.255.254", 18888, 1), 1),
        "fakeip-dns-no-replace": ((name, 53, 3), (name, 53, 3), 1),
        "fakeip-dns-replace": (("8.8.8.8", 53, 1), ("8.8.8.8", 53, 1), 2),
        "fakeip-dns-configured": (("9.9.9.9", 53, 1), ("9.9.9.9", 53, 1), 2),
    }.get(mode, (None, None, 0))
    proxy = Proxy("socks", udp_target=udp_target, tcp_target=tcp_target)
    try:
        result = subprocess.run([host, str(proxy.port), mode], capture_output=True,
                                text=True, errors="replace", timeout=45)
        assert result.returncode == 0, (mode, result.stdout, result.stderr, proxy.errors)
        assert "UDP_SEND_HOOK_PASS" in result.stdout, result.stdout
        packets = [request for request in proxy.requests if request[0] == "udp"]
        assert len(packets) == count, (mode, proxy.requests)
        tcp = [request for request in proxy.requests if request[0] != "udp"]
        assert tcp == ([tcp_target] * (2 if count == 2 else 1) if tcp_target else []), tcp
        assert not proxy.errors, proxy.errors
        if mode == "rebind":
            # Sockets re-created within the grace period keep one relay port;
            # after it expires, the next socket gets a new association.
            assert len(proxy.associations) == 2, proxy.associations
            first, second = proxy.associations
            assert proxy.udp_relays == [first] * 4 + [second], (proxy.associations, proxy.udp_relays)
        print("PASS", mode, len(packets), "upstream datagrams", flush=True)
    finally:
        proxy.listener.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--doh", action="store_true")
    parser.add_argument("--npcap", action="store_true")
    args = parser.parse_args()
    isolate_controller()
    for mode in ["loopback", "loopback-blocked", "fakeip", "fakeip6", "fakeip-legacy", "fakeip-custom",
                 "fakeip-unmapped", "fakeip-disabled", "fakeip-dns-replace", "fakeip-dns-configured",
                 "fakeip-dns-no-replace", "normal", "bound-lan", "rebind", "single-route", "single-route-doh", "blocked", "doh-blocked",
                 "ipv6-blocked", "mdns-blocked"]:
        run(args.host, mode)
    if args.npcap:
        for mode in ["npcap", "npcap-bound", "npcap-bound-lan", "npcap-fakeip", "npcap6", "npcap-dualstack"]:
            run(args.host, mode)
        if args.doh:
            run(args.host, "doh-local-npcap")
    if args.doh:
        for mode in ["doh-local", "doh-fakeip", "doh-fakeip-legacy", "doh-fakeip-custom", "doh-fakeip-direct"]:
            run(args.host, mode)
