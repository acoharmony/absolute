"""Lab client probe API.

Forces all HTTP/HTTPS through the policy-proxy via env-vars. Refuses to start
without HTTPS_PROXY set — the whole point of this container is being proxied.

Endpoints:
  GET  /healthz                    - 200 if proxy reachable from here
  GET  /probes                     - list of probe names
  POST /probes/run {names: [...]}  - run probes, return JSON shaped like
                                     the notebook's existing tables
  POST /trust-ca {pem: "..."}      - append PEM to a tmpfs bundle so curl
                                     trusts the proxy's intercepting CA
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import time
from datetime import datetime, timezone

from aiohttp import web

PROXY_URL = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY")
if not PROXY_URL:
    raise SystemExit("lab-client: HTTPS_PROXY/HTTP_PROXY must be set")

CA_BUNDLE = pathlib.Path("/tmp/trusted.pem")  # tmpfs

# The same KB-mandated probes the notebook tests directly. Re-running them
# through the controlled proxy is the whole point of the lab.
KB_PROBES = [
    ("kb-1", "GET", "http://search.us.namequery.com", 200),
    ("kb-2", "GET", "https://search.us.namequery.com/ctes/1.0.0/configuration", 401),
    ("kb-3", "GET",
     "https://search.us.namequery.com/downloads/public/bin/Windows/CTES/CTES/1.0.0.3316/filelist.txt", 200),
    ("kb-4", "GET",
     "https://resources.us.namequery.com/downloads/public/bin/Windows/CTES/HDC/2.0.15.13/CtHWiPrvPackage.zip", 200),
]

# A handful of agent/web hosts to probe TLS through the proxy.
TLS_TARGETS = [
    ("search.us.namequery.com", "agent"),
    ("deviceapi.us1.absolute.com", "agent"),
    ("cc.us.absolute.com", "web-cf"),
    ("api.us.absolute.com", "web-cf"),
]


def _curl(args: list[str], timeout: int = 12) -> tuple[int, str, str]:
    """Run curl, return (returncode, stdout, stderr)."""
    base = [
        "curl", "--proxy", PROXY_URL, "--silent",
        "--connect-timeout", "5",
        "--max-time", str(timeout),
    ]
    if CA_BUNDLE.exists():
        base += ["--cacert", str(CA_BUNDLE)]
    try:
        out = subprocess.run(
            base + args, capture_output=True, text=True, timeout=timeout + 2
        )
        return out.returncode, out.stdout, out.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "curl-timeout"


def probe_kb_curls() -> list[dict]:
    rows = []
    for name, method, url, expected in KB_PROBES:
        t0 = time.perf_counter()
        rc, body, err = _curl(
            ["-o", "/dev/null", "-X", method, "-w",
             "%{http_code}|%{time_total}|%{ssl_verify_result}|%{num_redirects}|%{size_download}",
             url],
        )
        elapsed = time.perf_counter() - t0
        if rc != 0:
            rows.append({
                "name": name, "method": method, "url": url, "expected": expected,
                "code": 0, "verdict": f"UNREACHABLE rc={rc} {err.strip()[:120]}",
                "elapsed_s": elapsed,
            })
            continue
        parts = body.split("|")
        code = int(parts[0]) if parts and parts[0].isdigit() else 0
        ssl_verify = parts[2] if len(parts) > 2 else "?"
        verdict = (
            f"OK ({code})" if code == expected
            else f"WRONG-CODE got {code}, expected {expected}"
        )
        if ssl_verify not in ("0", "?"):
            verdict += f" · ssl_verify_result={ssl_verify}"
        rows.append({
            "name": name, "method": method, "url": url, "expected": expected,
            "code": code, "verdict": verdict, "elapsed_s": elapsed,
            "ssl_verify_result": ssl_verify,
        })
    return rows


def probe_tls_issuers() -> list[dict]:
    rows = []
    for host, role in TLS_TARGETS:
        url = f"https://{host}/"
        # `--cert-status` would probe OCSP; skip — the proxy's intercept
        # CA won't have a stapler, and we already test that in the notebook.
        rc, _body, err = _curl(
            ["--head", "-o", "/dev/null", "-w",
             "%{ssl_verify_result}|%{http_code}", url], timeout=12
        )
        # Use openssl through curl's CONNECT path to grab the issuer.
        # curl doesn't expose the issuer directly, so shell out to openssl
        # through the proxy via `--proxy CONNECT`.
        # openssl s_client has a -proxy flag in 1.1.0+.
        proxy_hostport = PROXY_URL.replace("http://", "").rstrip("/")
        s_client = subprocess.run(
            ["openssl", "s_client", "-proxy", proxy_hostport,
             "-servername", host, "-connect", f"{host}:443",
             "-showcerts"],
            input="", capture_output=True, text=True, timeout=8,
        )
        issuer = ""
        for line in s_client.stdout.splitlines():
            if line.startswith("issuer="):
                issuer = line.split("=", 1)[1].strip()
                break
        rows.append({
            "host": host, "role": role,
            "issuer": issuer or "(handshake failed)",
            "curl_rc": rc, "curl_err": err.strip()[:120],
        })
    return rows


async def healthz(_req: web.Request) -> web.Response:
    rc, _, _ = _curl(["-o", "/dev/null", "-w", "%{http_code}", "http://example.com/"], timeout=5)
    return web.json_response({"proxy": PROXY_URL, "egress_via_proxy": rc == 0})


async def list_probes(_req: web.Request) -> web.Response:
    return web.json_response({"probes": ["kb_curls", "tls_issuers"]})


async def run_probes(req: web.Request) -> web.Response:
    body = await req.json()
    names = body.get("names") or ["kb_curls", "tls_issuers"]
    results: dict = {"started_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if "kb_curls" in names:
        results["kb_curls"] = probe_kb_curls()
    if "tls_issuers" in names:
        results["tls_issuers"] = probe_tls_issuers()
    results["proxy"] = PROXY_URL
    return web.json_response(results)


async def trust_ca(req: web.Request) -> web.Response:
    body = await req.json()
    pem = body.get("pem", "").strip()
    if "BEGIN CERTIFICATE" not in pem:
        return web.json_response({"error": "expected PEM-encoded cert"}, status=400)
    CA_BUNDLE.write_text(pem + "\n")
    return web.json_response({"trusted_bundle": str(CA_BUNDLE), "size": len(pem)})


def make_app() -> web.Application:
    app = web.Application()
    app.add_routes([
        web.get("/healthz", healthz),
        web.get("/probes", list_probes),
        web.post("/probes/run", run_probes),
        web.post("/trust-ca", trust_ca),
    ])
    return app


if __name__ == "__main__":
    web.run_app(make_app(), host="0.0.0.0", port=8080, print=None)
