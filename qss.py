#!/usr/bin/env python3
"""
qss.py - an unofficial command-line client for QNAP QSS-managed switches.

It speaks the same private REST API (/api/v1) that the QSS web UI uses,
reverse-engineered from the UI's own JavaScript bundle. QSS switches have no
SSH and (on at least some models) no SNMP toggle in the GUI, so this is a way
to read telemetry and drive configuration from a script.

  Validated ONLY on: QSW-M2106PR-2S2T, firmware 1.2.1 (build 20250218).
  Unofficial. Not affiliated with QNAP. May break on any firmware update.
  USE AT YOUR OWN RISK, especially the write commands ('call' with a non-GET
  method can change or brick your switch).

How auth works:
  POST /api/v1/users/login  {"username": ..., "password": base64(plaintext)}
  -> returns a JWT in .result; send it as `Authorization: Bearer <jwt>` after.

Configuration (highest precedence first):
  1. CLI flags        --host --user --password
  2. environment      QSS_HOST  QSS_USER  QSS_PASSWORD  QSS_VERIFY_TLS(0/1)
  3. YAML config      --config path.yaml  (keys: host/user/password/verify_tls)
  4. interactive      password is prompted if still unset

The core uses only the Python 3 standard library. PyYAML is needed only if you
choose to use a YAML config file.

Repo:    https://github.com/gothamsound/qss-switch-api
License: MIT
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from getpass import getpass

API = "/api/v1"
DEFAULT_TIMEOUT = 15

# Endpoints seen in the QSS UI bundle. GET reads them; many also take
# PUT/POST/DELETE for configuration. Run `qss.py endpoints` to list these.
ENDPOINTS = {
    "system":   ["/system/info", "/system/board", "/system/sensor", "/system/clock",
                 "/system/time", "/system/config", "/system/syslog", "/system/https"],
    "poe":      ["/poe", "/poe/port", "/poe/port/status", "/poe/port/schedule"],
    "ports":    ["/ports", "/ports/status", "/ports/statistics", "/ports/config",
                 "/ports/transceiver", "/portlist"],
    "lldp":     ["/lldp", "/lldp/interface", "/lldp/neighbors/status"],
    "layer2":   ["/vlan", "/lacp/group", "/lacp/info", "/rstp", "/mirror",
                 "/mac/fdb/status", "/igmp", "/loopProtect/state"],
    "ip":       ["/ip/ipv4/config", "/ip/ipv4/interface/status", "/ip/ipv4/route/status"],
    "qos":      ["/qos/mode", "/qos/dscp", "/qos/pcp"],
    "acl":      ["/acl/ip", "/acl/mac", "/acl/ports"],
    "firmware": ["/firmware/info", "/firmware/status", "/firmware/condition"],
    "snmp":     ["/snmp/service", "/snmp/community", "/snmp/security",
                 "/snmp/address", "/snmp/trap/event"],
    "users":    ["/users", "/users/login", "/users/verification"],
}


class QssError(Exception):
    """A user-facing error (printed without a traceback)."""


def _ssl_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def request(method, host, path, token=None, data=None, verify=True, timeout=DEFAULT_TIMEOUT):
    """Make one API call and return the parsed JSON dict."""
    url = f"https://{host}{API}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers)
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=timeout) as resp:
            raw = resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return json.loads(raw)
        except ValueError:
            raise QssError(f"HTTP {e.code} from {path}: {raw[:200]}")
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise QssError(
                "TLS certificate verification failed. QSS switches ship a self-signed "
                "certificate. If you trust this host on your LAN, re-run with --insecure "
                "(or set 'verify_tls: false' in your config)."
            )
        raise QssError(f"could not reach https://{host}: {reason}")
    try:
        return json.loads(raw)
    except ValueError:
        raise QssError(f"non-JSON response from {path}: {raw[:200]}")


def login(host, user, password, verify, timeout=DEFAULT_TIMEOUT):
    """Authenticate and return the bearer JWT."""
    pw_b64 = base64.b64encode(password.encode()).decode()
    resp = request("POST", host, "/users/login",
                   data={"username": user, "password": pw_b64},
                   verify=verify, timeout=timeout)
    if resp.get("error_code") != 200 or "result" not in resp:
        raise QssError(f"login failed: {resp.get('error_message', resp)}")
    return resp["result"]


def decode_jwt_payload(token):
    try:
        seg = token.split(".")[1]
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg).decode())
    except Exception:
        return {}


def load_yaml(path):
    try:
        import yaml  # optional dependency
    except ImportError:
        raise QssError("reading a YAML config needs PyYAML ('pip install pyyaml'); "
                       "or use the QSS_HOST/QSS_USER/QSS_PASSWORD environment variables.")
    with open(path) as f:
        return yaml.safe_load(f) or {}


def settings_from(args):
    """Resolve host/user/password/verify from flags, env, config, then prompt."""
    cfg = load_yaml(args.config) if args.config else {}
    host = args.host or os.environ.get("QSS_HOST") or cfg.get("host")
    user = args.user or os.environ.get("QSS_USER") or cfg.get("user") or "admin"
    password = args.password or os.environ.get("QSS_PASSWORD") or cfg.get("password")

    if args.insecure:
        verify = False
    elif os.environ.get("QSS_VERIFY_TLS") is not None:
        verify = os.environ["QSS_VERIFY_TLS"].lower() not in ("0", "false", "no")
    elif "verify_tls" in cfg:
        verify = bool(cfg["verify_tls"])
    else:
        verify = True

    if not host:
        raise QssError("no host. Set --host, QSS_HOST, or 'host:' in a --config file.")
    if not password:
        password = getpass(f"password for {user}@{host}: ")
    return host, user, password, verify


def _authed(args):
    host, user, password, verify = settings_from(args)
    return host, login(host, user, password, verify, args.timeout), verify


def _get_result(args, path):
    host, token, verify = _authed(args)
    resp = request("GET", host, path, token=token, verify=verify, timeout=args.timeout)
    if resp.get("error_code") != 200:
        raise QssError(f"API error {resp.get('error_code')}: {resp.get('error_message')}")
    return resp.get("result")


def pp(obj):
    print(json.dumps(obj, indent=2))


# --------------------------- command handlers ---------------------------

def cmd_login(args):
    host, user, password, verify = settings_from(args)
    token = login(host, user, password, verify, args.timeout)
    claims = decode_jwt_payload(token)
    print(f"OK - authenticated to {host} as {claims.get('UserName', user)} "
          f"(privilege {claims.get('Privilege', '?')}).")
    if args.show_token:
        print(token)


def cmd_info(args):
    pp(_get_result(args, "/system/info"))


def cmd_board(args):
    pp(_get_result(args, "/system/board"))


def cmd_sensors(args):
    r = _get_result(args, "/system/sensor") or {}
    if args.json:
        pp(r)
        return
    print(f"switch temp : {r.get('SwitchTemp')} C (max {r.get('MaxSwitchTemp')} C)")
    print(f"fan 1       : {r.get('Fan1Speed')} rpm")
    print(f"fan 2       : {r.get('Fan2Speed')} rpm (max {r.get('MaxFanRpm')} rpm)")


def cmd_poe(args):
    r = _get_result(args, "/poe/port/status")
    if args.json:
        pp(r)
        return
    print(f"{'port':<5}{'watts':>6}  {'state':<26}{'class':<6}mode")
    for row in r or []:
        v = row.get("val", {})
        print(f"{row.get('key'):<5}{v.get('PowerConsumption', 0):>6}  "
              f"{v.get('CurrentState', ''):<26}{str(v.get('PDClass', '')):<6}"
              f"{v.get('SupportMode', '')}")


def cmd_ports(args):
    r = _get_result(args, "/ports/status")
    if args.json:
        pp(r)
        return
    print(f"{'port':<5}{'link':<6}{'speed':<8}duplex")
    for row in r or []:
        v = row.get("val", {})
        print(f"{row.get('key'):<5}{'up' if v.get('Link') else 'down':<6}"
              f"{str(v.get('Speed', '')):<8}{'full' if v.get('FullDuplexStatus') else 'half'}")


def cmd_lldp(args):
    pp(_get_result(args, "/lldp/neighbors/status"))


def cmd_get(args):
    path = args.path if args.path.startswith("/") else "/" + args.path
    host, token, verify = _authed(args)
    pp(request("GET", host, path, token=token, verify=verify, timeout=args.timeout))


def cmd_call(args):
    method = args.method.upper()
    path = args.path if args.path.startswith("/") else "/" + args.path
    data = None
    if args.data:
        try:
            data = json.loads(args.data)
        except ValueError as e:
            raise QssError(f"--data is not valid JSON: {e}")
    if method != "GET" and not args.yes:
        raise QssError(
            f"{method} {path} is a write/mutating call; it can change or break the "
            f"switch. Re-run with --yes once you are sure.")
    host, token, verify = _authed(args)
    pp(request(method, host, path, token=token, data=data, verify=verify, timeout=args.timeout))


def cmd_endpoints(args):
    for group, paths in ENDPOINTS.items():
        print(f"# {group}")
        for p in paths:
            print(f"  {API}{p}")


HANDLERS = {
    "login": cmd_login, "info": cmd_info, "board": cmd_board, "sensors": cmd_sensors,
    "poe": cmd_poe, "ports": cmd_ports, "lldp": cmd_lldp, "get": cmd_get,
    "call": cmd_call, "endpoints": cmd_endpoints,
}


def build_parser():
    p = argparse.ArgumentParser(
        prog="qss.py",
        description="Unofficial CLI for QNAP QSS-managed switches "
                    "(validated on QSW-M2106PR-2S2T fw 1.2.1). Use at your own risk.")
    p.add_argument("--host", help="switch IP/hostname (or QSS_HOST)")
    p.add_argument("--user", help="username (or QSS_USER; default 'admin')")
    p.add_argument("--password", help="password (prefer QSS_PASSWORD or a config file; "
                                       "passing it here leaks it into your shell history)")
    p.add_argument("--config", help="path to a YAML config file")
    p.add_argument("--insecure", action="store_true",
                   help="skip TLS verification (QSS ships a self-signed cert)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds (default 15)")
    p.add_argument("--json", action="store_true", help="raw JSON for the table commands")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("login", help="test authentication").add_argument(
        "--show-token", action="store_true", help="also print the bearer token")
    sub.add_parser("info", help="system info (hostname, mac, contact, location)")
    sub.add_parser("board", help="board info (model, serial, port count)")
    sub.add_parser("sensors", help="temperature and fan speeds")
    sub.add_parser("poe", help="per-port PoE status (watts, class, mode)")
    sub.add_parser("ports", help="per-port link status (up/down, speed, duplex)")
    sub.add_parser("lldp", help="LLDP neighbors")
    g = sub.add_parser("get", help="GET any /api/v1 path, e.g. get /ports/statistics")
    g.add_argument("path")
    c = sub.add_parser("call", help="any method against any /api/v1 path "
                                    "(non-GET requires --yes)")
    c.add_argument("method", help="GET / POST / PUT / DELETE")
    c.add_argument("path")
    c.add_argument("--data", help="JSON request body")
    c.add_argument("--yes", action="store_true", help="confirm a write/mutating call")
    sub.add_parser("endpoints", help="print the known endpoint catalog")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        HANDLERS[args.cmd](args)
    except QssError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
