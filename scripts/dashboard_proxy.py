#!/usr/bin/env python3
"""
scripts/dashboard_proxy.py — Kubernetes Dashboard TCP Relay Proxy
Forwards 0.0.0.0:8443 → kubernetes-dashboard-kong-proxy ClusterIP:443
so the browser's TLS handshake goes directly through to Kong's certificate.

Usage:
    nohup python3 /home/team36/MTG/scripts/dashboard_proxy.py &
    # Then access: https://172.17.24.153:8443

Also available via NodePort: https://172.17.24.153:32443
"""
import socket
import select
import os
import sys
import signal
import subprocess
import time

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = int(os.getenv("DASHBOARD_PROXY_PORT", "8443"))
BUFFER_SIZE = 65536
LOG = "/tmp/dashboard_proxy.log"


def log(msg):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")
    line = f"[{ts}] {msg}\n"
    sys.stdout.write(line)
    sys.stdout.flush()
    try:
        with open(LOG, "a") as f:
            f.write(line)
    except Exception:
        pass


def get_kong_target():
    """Resolve Kong proxy ClusterIP:port from Kubernetes."""
    try:
        ip = subprocess.check_output(
            ["microk8s", "kubectl", "get", "svc",
             "kubernetes-dashboard-kong-proxy",
             "-n", "kubernetes-dashboard",
             "-o", "jsonpath={.spec.clusterIP}"],
            text=True, timeout=10
        ).strip()
        return ip, 443
    except Exception:
        return "10.152.183.253", 443   # Static fallback


def relay(src, dst):
    """Bidirectional TCP relay via select until one side closes."""
    fds = [src, dst]
    try:
        while True:
            readable, _, exceptional = select.select(fds, [], fds, 30)
            if exceptional or not readable:
                break
            for s in readable:
                data = s.recv(BUFFER_SIZE)
                if not data:
                    return          # Connection closed cleanly
                target = dst if s is src else src
                target.sendall(data)
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass


def main():
    target_host, target_port = get_kong_target()
    log(f"Dashboard Proxy: {LISTEN_HOST}:{LISTEN_PORT} → {target_host}:{target_port}")
    log(f"Access: https://172.17.24.153:{LISTEN_PORT}")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_HOST, LISTEN_PORT))
    srv.listen(32)

    # Reap zombie children automatically
    signal.signal(signal.SIGCHLD, lambda s, f: None)

    # Graceful shutdown on SIGTERM/SIGINT
    def shutdown(sig, frame):
        log("Proxy stopped.")
        srv.close()
        sys.exit(0)
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    log(f"Listening on {LISTEN_HOST}:{LISTEN_PORT}")

    while True:
        try:
            client, addr = srv.accept()
        except OSError:
            break

        pid = os.fork()
        if pid == 0:
            # Child: relay client ↔ Kong
            srv.close()
            try:
                upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                upstream.settimeout(10)
                upstream.connect((target_host, target_port))
                upstream.settimeout(None)
                client.settimeout(None)
                relay(client, upstream)
            except Exception as e:
                log(f"Relay error from {addr}: {e}")
            finally:
                try: client.close()
                except: pass
                try: upstream.close()
                except: pass
            os._exit(0)
        else:
            # Parent: close client fd and loop
            client.close()


if __name__ == "__main__":
    main()
