#!/usr/bin/env python3
"""
Passive Remote MCP Endpoint Posture Checker (tools/remote_mcp_posture.py).
Authorized Targets Only — strictly passive, non-intrusive observation:
  - HTTPS & TLS 1.2/1.3 certificate + HSTS/CSP header inspection
  - RFC 9728 / RFC 8414 OAuth 2.1 metadata & Dynamic Client Registration (DCR) discovery
  - Standard MCP Streamable HTTP initialize + tools/list auth-before-tools posture
Zero fuzzing, zero tools/call, zero exploitation, zero external dependencies.
Blocks private/loopback/link-local IPs (SSRF guard) by default unless --allow-local is set.
Emits a deterministic in-toto/v1 (`remote-mcp-posture/v1`) statement JSON.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple


UA = "Ouroboros-RemotePosture/1.0"
MAX_BODY_BYTES = 1048576  # 1 MB hard cap
TIMEOUT_SEC = 10


def validate_target_url(mcp_url: str, allow_local: bool = False) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(mcp_url)
    if parsed.scheme != "https" and not (allow_local and parsed.scheme == "http"):
        raise ValueError("Only https:// endpoints are permitted (pass --allow-local for local http:// testing).")
    host = parsed.hostname
    if not host:
        raise ValueError("Missing target hostname.")
    if not allow_local:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
        for info in infos:
            ip_str = info[4][0].split("%")[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
                raise ValueError(f"Blocked non-public IP {ip_str} for {host} (use --allow-local to override).")
    return parsed


def inspect_tls(hostname: str, port: int = 443, timeout: int = TIMEOUT_SEC) -> Dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                    days_left = round((exp - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400, 1)
                subject_cn = dict(x[0] for x in cert.get("subject", ())).get("commonName")
                issuer_o = dict(x[0] for x in cert.get("issuer", ())).get("organizationName")
                return {
                    "tls_verified": True,
                    "protocol": ssock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "subject_cn": subject_cn,
                    "issuer_org": issuer_o,
                    "not_after": not_after,
                    "days_remaining": days_left,
                }
    except Exception as exc:
        return {"tls_verified": False, "error": str(exc)}


def passive_request(url: str, method: str = "GET", payload: Optional[Dict[str, Any]] = None, timeout: int = TIMEOUT_SEC) -> Tuple[int, Dict[str, str], str]:
    headers = {"User-Agent": UA, "Accept": "application/json, text/event-stream"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
            return r.status, {k.lower(): v for k, v in r.headers.items()}, body
    except urllib.error.HTTPError as e:
        body = e.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
        return e.code, {k.lower(): v for k, v in e.headers.items()}, body
    except Exception as exc:
        return 0, {}, str(exc)


def parse_json_safe(text: str) -> Optional[Dict[str, Any]]:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def assess_endpoint(mcp_url: str, allow_local: bool = False) -> Dict[str, Any]:
    parsed = validate_target_url(mcp_url, allow_local=allow_local)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    tls_info = inspect_tls(parsed.hostname or "", port) if parsed.scheme == "https" else {"tls_verified": False, "reason": "non_https_scheme"}

    get_status, get_hdrs, get_body = passive_request(mcp_url, method="GET")
    get_json = parse_json_safe(get_body)

    sec_headers = {
        "strict_transport_security": get_hdrs.get("strict-transport-security"),
        "x_content_type_options": get_hdrs.get("x-content-type-options"),
        "content_security_policy_present": bool(get_hdrs.get("content-security-policy")),
    }

    prm_status, _, prm_body = passive_request(f"{origin}/.well-known/oauth-protected-resource", method="GET")
    prm_json = parse_json_safe(prm_body) if prm_status == 200 else None

    as_status, _, as_body = passive_request(f"{origin}/.well-known/oauth-authorization-server", method="GET")
    as_json = parse_json_safe(as_body) if as_status == 200 else None

    init_status, init_hdrs, init_body = passive_request(
        mcp_url,
        method="POST",
        payload={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "ouroboros-passive-posture", "version": "1.0.0"},
            },
        },
    )
    init_json = parse_json_safe(init_body) if init_status == 200 else None

    tl_status, tl_hdrs, tl_body = passive_request(
        mcp_url,
        method="POST",
        payload={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    tl_json = parse_json_safe(tl_body) if tl_status == 200 else None
    tools_count = len((tl_json or {}).get("result", {}).get("tools", [])) if tl_json else None

    if tl_status in (401, 403):
        auth_gate = "auth_required_before_tools_list"
    elif tl_status == 200 and tools_count is not None:
        auth_gate = "public_unauthenticated_catalog"
    else:
        auth_gate = f"http_{tl_status}"

    predicate = {
        "schema": "https://ouroboros-sentinel.dev/schemas/remote-mcp-posture/v1",
        "mode": "passive_non_intrusive",
        "authorized_targets_only": True,
        "endpoint": mcp_url,
        "observed_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "transport": {
            "https_enforced": parsed.scheme == "https",
            "tls": tls_info,
            "security_headers": sec_headers,
        },
        "oauth_discovery": {
            "rfc9728_protected_resource_http": prm_status,
            "rfc9728_present": prm_json is not None,
            "rfc8414_auth_server_http": as_status,
            "rfc8414_present": as_json is not None,
            "dcr_registration_endpoint_present": bool((as_json or {}).get("registration_endpoint")),
            "pkce_s256_supported": "S256" in ((as_json or {}).get("code_challenge_methods_supported") or []),
        },
        "mcp_handshake": {
            "get_metadata_http": get_status,
            "get_protocol_version": (get_json or {}).get("protocolVersion"),
            "initialize_http": init_status,
            "server_info": ((init_json or {}).get("result") or {}).get("serverInfo"),
            "negotiated_protocol": ((init_json or {}).get("result") or {}).get("protocolVersion"),
            "tools_list_http": tl_status,
            "tools_list_auth_posture": auth_gate,
            "www_authenticate_present": bool(tl_hdrs.get("www-authenticate") or init_hdrs.get("www-authenticate")),
            "tools_exposed_unauthenticated": tools_count,
        },
    }
    digest = hashlib.sha256(json.dumps(predicate, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": mcp_url, "digest": {"sha256": digest}}],
        "predicateType": predicate["schema"],
        "predicate": predicate,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Passive Remote MCP Endpoint Posture Checker (Authorized Targets Only)")
    parser.add_argument("--url", required=True, help="Target HTTPS MCP endpoint (e.g. https://ouroboros-sentinel.dev/mcp)")
    parser.add_argument("--allow-local", action="store_true", help="Permit loopback/private IPs or http:// for local dev testing")
    parser.add_argument("--out", help="Optional JSON output file path")
    args = parser.parse_args()
    result = assess_endpoint(args.url, allow_local=args.allow_local)
    text = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
