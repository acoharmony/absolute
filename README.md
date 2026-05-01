# absolute-netcheck

Stateless, immutable Marimo notebook that diagnoses why a host can't reach
the Absolute US Datacenter (USDC). Source-of-truth KB:
https://community.absolute.com/s/article/US-Datacenter-USDC-Required-Configuration-Settings-IPFirewall
(local copy: [`article.md`](./article.md), with errata).

Optional sidecar lab: a Squid forward proxy with hot-swappable policies and
a controlled probe runner, so the same KB curls can be replayed through
deliberately-broken network conditions to demonstrate which policy produces
which symptom.

## What it checks

The notebook walks the OSI stack from the bottom up. Each section is
designed so a finding at layer N rules out (or contextualises) any
finding at layer N+1.

| Section | Layer | What it answers |
|---|---|---|
| 1. Environment & egress sanity | host | IPv6 default route present? Egress probe to `api.ipify.org` succeeds? A TLS verify failure here is a likely **MITM signal** — `api.ipify.org` is Cloudflare-fronted, so the probe doubles as a canary for the same middlebox that may be intercepting Absolute. |
| 2. DNS resolution | L7 (DNS) | Does every KB-listed FQDN resolve? Is the family correct (`ipv4.cadc` is A-only, `ipv6.cadc` is AAAA-only). |
| 3. IP-space membership | L3 | Per-host expected-network tagger. Agent hosts must land in `199.91.188.0/22`. Cloudflare/CloudFront/Akamai/Google hosts must land in their respective allocations — drift inside those is normal CDN behaviour, not a hijack. |
| 4. TCP reachability | L4 | Connect once per family the host advertises. v6 attempts gated on §1. |
| 5. TLS chain inspection | L5 | Full peer chain, leaf SAN match, TLS version + cipher, days-until-expiry, OCSP/CRL distribution-point reachability. Issuer must match SSL.com (agent) or GTS/Cloudflare (web). |
| 6. KB curl validations + extended HTTP | L7 (HTTP) | The four KB-mandated probes plus HEAD-vs-GET, redirect handling (Cloudflare 52x tagged separately as `CDN-ORIGIN-ERR`), and a throughput sample on the hosted-installer ZIP. Distinguishes `0` (unreachable) from "got a response, wrong code". |
| 7. Decision-tree root cause | — | Severity-ranked causes derived from §1–6 with concrete remediation. |
| 8. References & sources | — | Citations to KB, ARIN RDAP, Cloudflare docs, RFC 6960, and UniFi help articles. |
| 9. Policy lab (optional) | — | When `LAB_ENABLED=1` and the sidecars are up, replay probes through a controllable Squid proxy. |

## KB errata baked into the probes

Three KB inaccuracies were surfaced by live DNS / RDAP / TLS verification.
They're called out in [`article.md`](./article.md) and corrected in the
probe set:

1. **`amp.us.namequery.com` is NXDOMAIN.** The reachable name is `amp.namequery.com`.
2. **IPv6 range is loose.** KB says `2607:6d40::/32`; Absolute's ARIN allocation is `2607:6d40:2000::/36`.
3. **"Web/console TLS = Cloudflare" is wrong at the cert level.** Cloudflare-fronted hosts present **Google Trust Services WE1** leaf certs (Cloudflare ACMEs through GTS for Universal SSL). The notebook accepts either "ssl.com" or "google trust services".

## A note on the UniFi Express gateway (UX)

The UX is the entry-level UniFi gateway: dual-core Cortex-A53 @ 1 GHz, 1 GB
RAM, ~50-user scale ([techspecs.ui.com/unifi/cloud-gateways/ux](https://techspecs.ui.com/unifi/cloud-gateways/ux)).
Crucially, the UX does **NOT** have the high-end inspection features that
break SSL-pinned clients on UDM-Pro / EFG / UCG-Max:

| Feature | UX | Effect on Absolute agent |
|---|---|---|
| Traffic Identification ("DPI") | **Yes**, passive | None — classification only ([help.ui.com](https://help.ui.com/hc/en-us/articles/12570783535383)) |
| Content & Domain Filtering | **Yes**, DNS-level | Can block via DNS — appears as NXDOMAIN ([help.ui.com](https://help.ui.com/hc/en-us/articles/12568927589143)) |
| Ad Blocking | **Yes**, DNS-level | Same mechanism as Content Filtering |
| Application Filtering | **Yes** | Can block named apps ([help.ui.com](https://help.ui.com/hc/en-us/articles/28314415752727)) |
| Traffic & Policy Management | **Yes** | Can block by domain / IP / region ([help.ui.com](https://help.ui.com/hc/en-us/articles/5546542486551)) |
| Zone-Based Firewall rules | **Yes** | Can block by 5-tuple ([help.ui.com](https://help.ui.com/hc/en-us/articles/27699646208279)) |
| IDS/IPS | **No** — not on UX tech-specs ([help.ui.com](https://help.ui.com/hc/en-us/articles/360006893234)) | N/A |
| CyberSecure (Proofpoint) | **No** — UDM-Pro / UCG-Max / EFG only ([help.ui.com](https://help.ui.com/hc/en-us/articles/25930305913751)) | N/A |
| NeXT AI SSL Traffic Inspection | **No** — Enterprise Fortress / Gateway Enterprise only ([help.ui.com](https://help.ui.com/hc/en-us/articles/18068491373975)) | N/A |

So if a UniFi Express is between the host and Absolute, **section 5's
issuer check is the wrong canary** — the UX cannot perform TLS interception.
The likely culprits, ranked:

1. **Content Filtering** miscategorising `community.absolute.com` or
   `*.namequery.com` and DNS-NXDOMAIN-ing them. Look at section 2 of the
   notebook — if names that should resolve return NXDOMAIN, this is it.
2. **Ad Blocking** doing the same via its blocklists.
3. **Traffic & Policy Management** dropping by domain/IP/region. Manifests
   as TCP timeout in section 4.
4. **Zone-based firewall rule** blocking outbound 80/443 to specific
   destinations. Same TCP-timeout signal.
5. **Application Filtering** matching a category that catches the agent.

The default UniFi Gateway firewall is "allow established/related; block
invalid" plus standard local-network rules — there is **no documented
hard-coded block of any IP range**, including `199.91.188.0/22`
([help.ui.com](https://help.ui.com/hc/en-us/articles/115006615247)).

Where to look in the UniFi Network app on the UX:
- Settings > Security > Content Filtering and Ad Blocking
- Settings > Security > Traffic Rules
- Settings > Security > Firewall Rules / Zone-Based Firewall
- Settings > Profiles > Application / Domain block lists

If §1 of the notebook shows `CERTIFICATE_VERIFY_FAILED` on the egress probe
*despite* the gateway being a UX, the interception is happening somewhere
else: an upstream ISP middlebox, a host-resident security agent, or another
device sitting between the UX and the WAN.

## The optional policy lab

Two sidecars (off by default) let you replay the KB probes through a
Squid forward proxy whose policy you flip on demand:

- **`policy-proxy`** — Debian + `squid-openssl`. Listens on `:3128` (proxy)
  and `:8081` (admin REST API). Mints a throwaway CA into tmpfs at startup
  for the `intercept-tls` policy; key never persists.
- **`lab-client`** — Debian + curl + Python. All HTTP/HTTPS forced through
  `policy-proxy` via env. Exposes `/probes/run` returning JSON shaped to
  match the notebook's existing tables.

### Available policies

| Policy | What it does | Notebook signal |
|---|---|---|
| `allow-all` | Pass everything through (`ssl_bump splice all`). Baseline. | §6 should match direct probes (subject to upstream reachability). |
| `deny-all` | Reject everything. Sanity check. | §6 KB-1 returns 403; HTTPS probes RST on CONNECT. |
| `block-agent-cidr` | `dst 199.91.188.0/22` denied. Simulates a firewall block. | §6 KB-1/2/3 fail; KB-4 (Cloudflare) passes. |
| `block-agent-fqdns` | `dstdomain .namequery.com .absolute.com` denied. | Same shape as above but DNS-independent. |
| `block-port-80` | All port-80 outbound denied. | §5 OCSP/CRL columns FAIL; §6 KB-1 fails. |
| `intercept-tls` | `ssl_bump bump all` with the throwaway CA. The closest analog to UniFi NeXT AI SSL Inspection (which the UX **cannot** do — see above). | §5 issuer ✗ for every agent endpoint; lab-client's TLS issuer column shows `absolute-netcheck-lab CA`. |
| `cache-agent-traffic` | Enables the small in-memory cache the KB explicitly forbids. | Repeat-probe responses may go stale. |

### Stateless / immutable guarantees

All three services share the same hardening profile:

- `read_only: true` root filesystem.
- Tmpfs for any writable path (`/tmp`, `/home/probe`, `/etc/squid/runtime`,
  `/etc/squid/ssl_cert`, `/var/run`, `/var/log/squid`).
- No bind mounts. No named volumes. Throwaway CA key vanishes on container exit.
- `cap_drop: [ALL]`, `no-new-privileges`, non-root users.
- Notebook + venv baked at build time; admin/probe code copied at build time. Nothing fetched at runtime besides the probes themselves.

## Run it

### Notebook only (default)

```bash
docker compose build
docker compose up -d
# open http://localhost:2718
```

### With the policy lab

```bash
docker compose --profile lab build
LAB_ENABLED=1 docker compose --profile lab up -d
# open http://localhost:2718 — §9 will be active
# admin API also exposed on http://localhost:8081
```

Inspect / drive the lab without the notebook:

```bash
# Current policy + list of options
curl http://localhost:8081/policy

# Flip to a different policy (Squid hot-reconfigures)
curl -X POST http://localhost:8081/policy \
     -H 'Content-Type: application/json' \
     -d '{"name":"intercept-tls"}'

# Run probes from the controlled client
docker exec lab-client curl -X POST http://127.0.0.1:8080/probes/run \
     -H 'Content-Type: application/json' \
     -d '{"names":["kb_curls","tls_issuers"]}'
```

### Behind a corporate proxy

```bash
HTTP_PROXY=http://proxy.corp:3128 \
HTTPS_PROXY=http://proxy.corp:3128 \
NO_PROXY=localhost,127.0.0.1 \
  docker compose up -d
```

### Stop everything

```bash
docker compose --profile lab down
```

## Repository layout

```
absolute/
├── article.md            # KB content + errata + verification commands
├── notebook.py           # the Marimo notebook (sections 1–9)
├── Dockerfile            # notebook image (Python 3.13 + uv + certifi)
├── docker-compose.yml    # 3 services; lab gated by `--profile lab`
├── pyproject.toml        # marimo, certifi, cryptography, httpx
├── policy-proxy/         # Squid forward proxy + admin API
│   ├── Dockerfile
│   ├── squid.conf.base
│   ├── squid.conf.d/     # 7 hot-swappable policy fragments
│   ├── admin.py          # aiohttp REST API (GET/POST /policy, /healthz, /ca.pem)
│   └── entrypoint.sh     # mints throwaway CA into tmpfs, launches Squid + admin
└── lab-client/           # probe runner forced through policy-proxy
    ├── Dockerfile
    └── probe_api.py      # aiohttp /probes/run, /trust-ca, /healthz
```
