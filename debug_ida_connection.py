#!/usr/bin/env python3
"""Diagnose the local IDA-AI bridge connection.

This script is safe to run from the normal project Python environment. It does
not mutate the IDB; it only checks the HTTP and JSONL health endpoints exposed
by ida_server.py after that script has been loaded inside IDA Pro.
"""

import json
import os
import socket
import sys

try:
    import requests
except Exception as exc:
    print("requests is not installed: %s" % exc)
    print("Run: pip install -r requirements.txt")
    sys.exit(1)

from ida_ai.config import get_config
from ida_ai.ida_client import IDAClient


def _print_result(name, ok, detail):
    state = "OK" if ok else "FAIL"
    print("[%s] %s - %s" % (state, name, detail))


def _http_get(url, timeout=5):
    try:
        resp = requests.get(url, timeout=timeout)
        text = resp.text.strip()
        if len(text) > 300:
            text = text[:300] + "...[truncated]"
        return resp.status_code == 200, "HTTP %s %s" % (resp.status_code, text)
    except Exception as exc:
        return False, str(exc)


def _jsonl_ping(host, port):
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((host, port))
        fh = sock.makefile("rw", buffering=1)
        fh.write(json.dumps({"action": "ping"}) + "\n")
        fh.flush()
        line = fh.readline()
        data = json.loads(line)
        return data.get("status") == "ok", json.dumps(data, sort_keys=True)
    except Exception as exc:
        return False, str(exc)
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def main():
    cfg = get_config()
    host = cfg.get("ida_server_host", "127.0.0.1")
    port = int(cfg.get("ida_server_port", 13370))
    jsonl_port = port + 1
    root = os.path.dirname(os.path.abspath(__file__))
    server_script = os.path.join(root, "ida_server.py")

    print("IDA-AI connection debug")
    print("Configured HTTP:  %s:%d" % (host, port))
    print("Configured JSONL: %s:%d" % (host, jsonl_port))
    print("Server script:    %s" % server_script)
    print()

    ping_ok, ping_detail = _http_get("http://%s:%d/ping" % (host, port))
    _print_result("HTTP /ping", ping_ok, ping_detail)

    info_ok, info_detail = _http_get("http://%s:%d/info" % (host, port))
    _print_result("HTTP /info", info_ok, info_detail)

    jsonl_ok, jsonl_detail = _jsonl_ping(host, jsonl_port)
    _print_result("JSONL ping", jsonl_ok, jsonl_detail)

    client = IDAClient(host=host, port=port, jsonl_port=jsonl_port, config=cfg)
    client_ok = client.ping()
    _print_result("IDAClient ping", client_ok, "transport=%s" % client.transport)
    client.close()

    if ping_ok and info_ok and client_ok:
        print()
        print("Bridge looks ready. Start the CLI with: python -m ida_ai")
        return 0

    print()
    print("IDA Pro may be open without the bridge loaded.")
    print("In IDA Pro, use File -> Script file... and select:")
    print("  %s" % server_script)
    print()
    print("Or paste this into IDA's Python console, not the IDC command line:")
    print("  import runpy")
    print("  runpy.run_path(%r)" % server_script)
    print()
    print("Expected IDA output includes:")
    print("  IDA-AI HTTP  -> 127.0.0.1:13370")
    print("  IDA-AI JSONL -> 127.0.0.1:13371")
    return 1


if __name__ == "__main__":
    sys.exit(main())
