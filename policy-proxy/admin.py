"""Admin API for the Squid policy proxy.

Endpoints:
  GET  /healthz          - 200 if Squid PID is alive
  GET  /policy           - {active, available, applied_at}
  POST /policy {name}    - swap symlink, squid -k reconfigure
  GET  /ca.pem           - throwaway CA (so the lab client can opt to trust it)

State: symlink at /etc/squid/active-policy.conf (tmpfs). Nothing else.
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import subprocess
from datetime import datetime, timezone

from aiohttp import web

POLICY_DIR = pathlib.Path("/etc/squid/squid.conf.d")
ACTIVE = pathlib.Path("/etc/squid/runtime/active-policy.conf")
CA_PEM = pathlib.Path("/etc/squid/ssl_cert/ca.pem")
LOCK = asyncio.Lock()


def available_policies() -> list[str]:
    return sorted(p.stem for p in POLICY_DIR.glob("*.conf"))


def active_policy() -> str:
    try:
        return ACTIVE.resolve().stem
    except FileNotFoundError:
        return "(unset)"


def squid_alive() -> bool:
    try:
        out = subprocess.run(
            ["pgrep", "-x", "squid"], capture_output=True, text=True, timeout=2
        )
        return out.returncode == 0
    except Exception:
        return False


async def healthz(_req: web.Request) -> web.Response:
    return web.json_response({"squid": squid_alive(), "active": active_policy()})


async def get_policy(_req: web.Request) -> web.Response:
    return web.json_response(
        {
            "active": active_policy(),
            "available": available_policies(),
            "ca_url": "/ca.pem",
        }
    )


async def post_policy(req: web.Request) -> web.Response:
    body = await req.json()
    name = body.get("name", "")
    if name not in available_policies():
        return web.json_response(
            {"error": f"unknown policy '{name}'", "available": available_policies()},
            status=400,
        )
    target = POLICY_DIR / f"{name}.conf"
    async with LOCK:
        tmp = ACTIVE.with_suffix(".swap")
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink()
        tmp.symlink_to(target)
        os.replace(tmp, ACTIVE)
        # Reconfigure Squid in place. Failures are surfaced to the caller.
        rc = subprocess.run(
            ["squid", "-k", "reconfigure"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    return web.json_response(
        {
            "active": active_policy(),
            "applied_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "reconfigure_rc": rc.returncode,
            "stderr": rc.stderr.strip()[:500],
        }
    )


async def get_ca(_req: web.Request) -> web.Response:
    if not CA_PEM.exists():
        return web.Response(status=404, text="CA not minted yet")
    # Strip the private key half (entrypoint concatenates it for Squid).
    text = CA_PEM.read_text()
    cert_only = text.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    return web.Response(body=cert_only, content_type="application/x-pem-file")


def make_app() -> web.Application:
    app = web.Application()
    app.add_routes(
        [
            web.get("/healthz", healthz),
            web.get("/policy", get_policy),
            web.post("/policy", post_policy),
            web.get("/ca.pem", get_ca),
        ]
    )
    return app


if __name__ == "__main__":
    web.run_app(make_app(), host="0.0.0.0", port=8081, print=None)
