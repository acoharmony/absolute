# absolute-netcheck

Stateless, immutable Marimo notebook that diagnoses why a host can't reach
the Absolute US Datacenter (USDC). Source-of-truth KB:
https://community.absolute.com/s/article/US-Datacenter-USDC-Required-Configuration-Settings-IPFirewall
(local copy: [`article.md`](./article.md), with errata).

## What it checks

The notebook walks the OSI stack from the bottom up. Each section is
designed so a finding at layer N rules out (or contextualises) any
finding at layer N+1.

| Section | Layer | What it answers |
|---|---|---|
| 1. Environment & IPv6 sanity gate | host | Is there even a default IPv6 route? AAAA-only "blocks" without one are environment, not firewall. |
| 2. DNS resolution | L7 (DNS) | Does every KB-listed FQDN resolve? Is the family correct (`ipv4.cadc` is A-only, `ipv6.cadc` is AAAA-only). |
| 3. IP-space membership | L3 | Per-host expected-network tagger. Agent hosts must land in `199.91.188.0/22`. Cloudflare/CloudFront/Akamai/Google hosts must land in their respective allocations — drift inside those is normal CDN behaviour, not a hijack. |
| 4. TCP reachability | L4 | Connect once per family the host advertises. v6 attempts gated on §1. |
| 5. TLS chain inspection | L5 | Full peer chain, leaf SAN match, TLS version + cipher, days-until-expiry, OCSP/CRL distribution-point reachability. Issuer must match SSL.com (agent) or GTS/Cloudflare (web). |
| 6. KB curl validations + extended HTTP | L7 (HTTP) | The four KB-mandated probes plus HEAD-vs-GET, redirect handling, and a throughput sample on the hosted-installer ZIP. Distinguishes "code 000 (unreachable)" from "got a response, wrong code". |
| 7. Decision-tree root cause | — | Severity-ranked causes derived from §1–6 with concrete remediation. |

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

## Stateless / immutable guarantees

- `read_only: true` root filesystem.
- Tmpfs at `/tmp` (16 MB) and `/home/probe` (16 MB) — the only writable paths.
- No bind mounts. No named volumes. No persistence between runs.
- `cap_drop: [ALL]`, `no-new-privileges`, non-root user (`probe`, uid 10001).
- Notebook + venv baked into the image at build time. Nothing fetched at runtime besides the probes themselves.

## Run it

```bash
docker compose build
docker compose up -d
# open http://localhost:2718
```

Behind a corporate proxy:

```bash
HTTP_PROXY=http://proxy.corp:3128 \
HTTPS_PROXY=http://proxy.corp:3128 \
NO_PROXY=localhost,127.0.0.1 \
  docker compose up -d
```

## Roadmap (not yet implemented)

A two-sidecar lab (`policy-proxy` + `fakeclient`) is planned for replaying
probes through deliberately-broken policies (block-agent-IPs, intercept-TLS
with throwaway CA, block-port-80, cache-agent-traffic, deny-all). Naming
note: the original idea was a "UniFi controller", but UniFi base DPI is L3/L4
classification on a gateway — not a forward proxy. Squid is the right tool
for the L7 policy demos. The "intercept-TLS" policy is the closest analogue
to UniFi's NeXT AI SSL Traffic Inspection.
