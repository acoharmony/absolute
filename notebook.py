import marimo

__generated_with = "0.23.4"
app = marimo.App(width="medium")


@app.cell
def _():
    import marimo as mo

    return (mo,)


@app.cell
def _(mo):
    mo.md(r"""
    # Absolute USDC Network Troubleshooter

    Live diagnostic for the firewall/network requirements documented in
    **[US-Datacenter-USDC-Required-Configuration-Settings-IPFirewall](https://community.absolute.com/s/article/US-Datacenter-USDC-Required-Configuration-Settings-IPFirewall)**.

    Each check maps to a specific row of the KB (see `article.md`). The probe set
    is corrected for three known KB inaccuracies surfaced by live DNS/RDAP/TLS
    research: `amp.us.namequery.com` is NXDOMAIN (use `amp.namequery.com`); the
    `cadc` hosts are intentionally single-stack (`ipv4.cadc` A-only,
    `ipv6.cadc` AAAA-only); and Cloudflare-fronted hosts present
    **Google Trust Services WE1** certs (Cloudflare ACMEs through GTS), not a
    literal "Cloudflare CA".
    """)
    return


@app.cell
def _():
    # --- Endpoint catalog --------------------------------------------------
    # Each entry carries: ports tuple, AF restriction (None=both, 4=v4-only, 6=v6-only),
    # expected_networks list (CIDRs the IP MUST land in), expected_issuer regex,
    # role tag for the summary section.
    import re

    ENDPOINTS = {
        # Agent endpoints — must land in Absolute's ARIN allocation.
        "search.us.namequery.com": {
            "ports": (80, 443),
            "af": None,
            "role": "agent",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "search.namequery.com": {
            "ports": (80, 443),
            "af": None,
            "role": "agent",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "deviceapi.us1.absolute.com": {
            "ports": (443,),
            "af": None,
            "role": "agent",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "pp.usdc.absolute.com": {
            "ports": (443,),
            "af": None,
            "role": "agent",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "ipv4.cadc.absolute.com": {
            "ports": (443,),
            "af": 4,
            "role": "agent-chromebook",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": [],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "ipv6.cadc.absolute.com": {
            "ports": (443,),
            "af": 6,
            "role": "agent-chromebook",
            "expected_v4": [],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "ps.us.namequery.com": {
            "ports": (443,),
            "af": None,
            "role": "agent-ps",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "amp.namequery.com": {
            "ports": (443,),
            "af": None,
            "role": "agent-ps",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        "ps.us.absolute.com": {
            "ports": (443,),
            "af": None,
            "role": "agent-ps",
            "expected_v4": ["199.91.188.0/22"],
            "expected_v6": ["2607:6d40:2000::/36"],
            "expected_issuer": r"ssl\.com|ssl corporation",
        },
        # Cloudflare-fronted (KB-correct).
        "cc.us.absolute.com": {
            "ports": (80, 443),
            "af": None,
            "role": "web-cf",
            "expected_v4": ["104.16.0.0/12", "162.158.0.0/15", "172.64.0.0/13"],
            "expected_v6": ["2606:4700::/32"],
            "expected_issuer": r"google trust services|cloudflare",
        },
        "api.us.absolute.com": {
            "ports": (80, 443),
            "af": None,
            "role": "web-cf",
            "expected_v4": ["104.16.0.0/12", "162.158.0.0/15", "172.64.0.0/13"],
            "expected_v6": ["2606:4700::/32"],
            "expected_issuer": r"google trust services|cloudflare",
        },
        "breakglass.us1.absolute.com": {
            "ports": (80, 443),
            "af": None,
            "role": "web-cf",
            "expected_v4": ["104.16.0.0/12", "162.158.0.0/15", "172.64.0.0/13"],
            "expected_v6": ["2606:4700::/32"],
            "expected_issuer": r"google trust services|cloudflare",
        },
        "resources.us.namequery.com": {
            "ports": (80, 443),
            "af": None,
            "role": "web-cf",
            "expected_v4": ["104.16.0.0/12", "162.158.0.0/15", "172.64.0.0/13"],
            "expected_v6": ["2606:4700::/32"],
            "expected_issuer": r"google trust services|cloudflare",
        },
        # CloudFront-fronted (App Resilience hosted installers).
        "filehosting.us.absolute.com": {
            "ports": (80, 443),
            "af": None,
            "role": "web-cloudfront",
            "expected_v4": [
                "18.160.0.0/12",
                "18.236.0.0/14",
                "52.84.0.0/15",
                "13.224.0.0/14",
                "143.204.0.0/16",
                "99.84.0.0/16",
                "108.156.0.0/14",
                "204.246.164.0/22",
            ],
            "expected_v6": ["2600:9000::/28"],
            "expected_issuer": r"amazon|ssl corporation",
        },
        # Chromebook management.
        "chrome.google.com": {
            "ports": (443,),
            "af": None,
            "role": "chromebook",
            "expected_v4": ["142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19"],
            "expected_v6": ["2607:f8b0::/32"],
            "expected_issuer": r"google trust services|gts",
        },
        "gcm-http.googleapis.com": {
            "ports": (443,),
            "af": None,
            "role": "chromebook",
            "expected_v4": ["142.250.0.0/15", "172.217.0.0/16", "216.58.192.0/19"],
            "expected_v6": ["2607:f8b0::/32"],
            "expected_issuer": r"google trust services|gts",
        },
        # Cert providers — port 80 (OCSP/CRL).
        "cert.ssl.com": {
            "ports": (80,),
            "af": 4,
            "role": "cert",
            "expected_v4": ["13.0.0.0/8", "16.0.0.0/8", "52.0.0.0/8", "54.0.0.0/8"],
            "expected_v6": [],
            "expected_issuer": r".",
        },  # not used; HTTP-only.
        "ocsps.ssl.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": [
                "13.32.0.0/15",
                "13.224.0.0/14",
                "13.34.0.0/15",
                "13.35.0.0/16",
            ],
            "expected_v6": ["2600:9000::/28"],
            "expected_issuer": r".",
        },
        "crls.ssl.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": [
                "13.32.0.0/15",
                "13.224.0.0/14",
                "13.34.0.0/15",
                "13.35.0.0/16",
            ],
            "expected_v6": ["2600:9000::/28"],
            "expected_issuer": r".",
        },
        "cacerts.digicert.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": ["23.0.0.0/12", "104.64.0.0/10"],
            "expected_v6": ["2600:14e0::/32", "2600:1400::/24"],
            "expected_issuer": r".",
        },
        "ocsp.digicert.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": ["23.0.0.0/12", "104.64.0.0/10"],
            "expected_v6": ["2600:14e0::/32", "2600:1400::/24"],
            "expected_issuer": r".",
        },
        "crl3.digicert.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": ["23.0.0.0/12", "104.64.0.0/10"],
            "expected_v6": ["2600:14e0::/32", "2600:1400::/24"],
            "expected_issuer": r".",
        },
        "crl4.digicert.com": {
            "ports": (80,),
            "af": None,
            "role": "cert",
            "expected_v4": [
                "23.0.0.0/12",
                "104.64.0.0/10",
                "162.158.0.0/15",
                "172.64.0.0/13",
            ],  # split-CDN: v4 on Cloudflare for some pops
            "expected_v6": ["2600:14e0::/32", "2600:1400::/24"],
            "expected_issuer": r".",
        },
    }

    AGENT_ROLES = {"agent", "agent-chromebook", "agent-ps"}
    TLS_ROLES = {"agent", "agent-chromebook", "agent-ps", "web-cf", "web-cloudfront"}
    return AGENT_ROLES, ENDPOINTS, TLS_ROLES, re


@app.cell
def _(mo):
    mo.md(r"""
    ## 1. Environment & IPv6 sanity gate
    """)
    return


@app.cell
def _(mo):
    import os
    import socket
    import platform
    import ssl
    import certifi
    import urllib.request as _urlreq
    from datetime import datetime, timezone

    proxy_http = os.environ.get("HTTP_PROXY", "")
    proxy_https = os.environ.get("HTTPS_PROXY", "")
    has_proxy = bool(proxy_http or proxy_https)

    # Use certifi explicitly — alpine base has no system CA bundle.
    SSL_CTX = ssl.create_default_context(cafile=certifi.where())

    # api.ipify.org is itself Cloudflare-fronted, so a failure here often
    # tells you the *same* middlebox that's blocking Absolute is also
    # intercepting this probe — not "you have no egress". Surface the real
    # reason, then flag TLS-verify failures as a likely MITM signal.
    egress_target = "https://api.ipify.org"
    try:
        with _urlreq.urlopen(egress_target, timeout=5, context=SSL_CTX) as _r:
            egress_result = _r.read().decode().strip()
            egress_is_tls_mitm = False
    except Exception as _e:
        _reason = getattr(_e, "reason", _e)
        _msg = str(_reason)
        egress_result = f"failed — {type(_e).__name__}: {_msg}"
        egress_is_tls_mitm = (
            "CERTIFICATE_VERIFY_FAILED" in _msg or "self-signed" in _msg.lower()
        )

    # IPv6 reachability gate — controls whether we count AAAA failures as "blocks".
    def _has_ipv6_route():
        try:
            s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s.settimeout(2)
            s.connect(("2001:4860:4860::8888", 53))  # google public DNS v6
            s.close()
            return True
        except OSError:
            return False

    ipv6_available = _has_ipv6_route()

    _env_md = f"""
    | Field | Value |
    |---|---|
    | Container hostname | `{socket.gethostname()}` |
    | Platform | `{platform.platform()}` |
    | UTC time | `{datetime.now(timezone.utc).isoformat(timespec="seconds")}` |
    | Egress probe (`api.ipify.org`) | `{egress_result}` |
    | IPv6 default route | `{"present" if ipv6_available else "ABSENT — AAAA probes will be marked N/A"}` |
    | HTTP_PROXY | `{proxy_http or "(unset)"}` |
    | HTTPS_PROXY | `{proxy_https or "(unset)"}` |
    | CA bundle | `{certifi.where()}` |
    """

    _proxy_warning = (
        mo.callout(
            mo.md(
                "**Proxy detected.** The KB explicitly forbids caching agent traffic "
                "and requires anonymous/all-users access. Make sure Absolute domains "
                "are on the proxy bypass list."
            ),
            kind="warn",
        )
        if has_proxy
        else mo.callout(mo.md("No proxy environment variables set."), kind="success")
    )

    _v6_warning = (
        mo.callout(
            mo.md(
                "**No IPv6 default route.** AAAA-only probes will be marked **N/A** rather "
                "than FAIL — `Network is unreachable` on a v6-disabled host is not a firewall block."
            ),
            kind="info",
        )
        if not ipv6_available
        else mo.callout(
            mo.md("IPv6 reachable — both AF families will be probed."), kind="success"
        )
    )

    _egress_warning = (
        mo.callout(
            mo.md(
                "**Egress probe failed with TLS `CERTIFICATE_VERIFY_FAILED`.** "
                f"`{egress_target}` is Cloudflare-fronted, so this almost always means "
                "a TLS-intercepting middlebox is in the path *for this container too*. "
                "If you see the same kind of failure for Absolute hosts in §5, the cause "
                "is likely the same. (On UniFi, this is NeXT AI SSL Inspection — but the "
                "UniFi Express does not have that feature, so check upstream gateways or "
                "an in-host security agent.)"
            ),
            kind="danger",
        )
        if egress_is_tls_mitm
        else (
            mo.callout(
                mo.md(
                    f"**Egress probe failed:** `{egress_result}`. The probe target "
                    f"(`{egress_target}`) may itself be blocked. Sections 4–6 will "
                    "tell you whether Absolute endpoints are reachable directly."
                ),
                kind="warn",
            )
            if egress_result.startswith("failed")
            else mo.callout(
                mo.md(f"Public egress IPv4: `{egress_result}`."), kind="success"
            )
        )
    )

    mo.vstack([mo.md(_env_md), _proxy_warning, _v6_warning, _egress_warning])
    return SSL_CTX, has_proxy, ipv6_available


@app.cell
def _(mo):
    mo.md(r"""
    ## 2. DNS resolution per KB-listed FQDN
    """)
    return


@app.cell
def _(ENDPOINTS, mo):
    import socket as _socket

    def _resolve(fqdn):
        v4, v6 = [], []
        try:
            for fam, _, _, _, sa in _socket.getaddrinfo(fqdn, None):
                ip = sa[0]
                if fam == _socket.AF_INET and ip not in v4:
                    v4.append(ip)
                elif fam == _socket.AF_INET6 and ip not in v6:
                    v6.append(ip)
        except _socket.gaierror as e:
            return [], [], str(e)
        return v4, v6, ""

    dns_results = {}
    _rows = []
    for _fqdn in sorted(ENDPOINTS):
        _meta = ENDPOINTS[_fqdn]
        _v4, _v6, _err = _resolve(_fqdn)
        dns_results[_fqdn] = (_v4, _v6, _err)
        # Determine PASS/FAIL given the family restriction.
        if _meta["af"] == 4:
            _ok = bool(_v4)
            _expected = "A only"
        elif _meta["af"] == 6:
            _ok = bool(_v6)
            _expected = "AAAA only"
        else:
            _ok = bool(_v4 or _v6)
            _expected = "any"
        _status = "OK" if _ok else f"FAIL ({_err or 'no records'})"
        _rows.append(
            f"| `{_fqdn}` | {_meta['role']} | {_expected} | "
            f"{', '.join(_v4) or '—'} | {', '.join(_v6) or '—'} | {_status} |"
        )
    mo.md(
        "| FQDN | Role | Expected | IPv4 | IPv6 | Status |\n"
        "|---|---|---|---|---|---|\n" + "\n".join(_rows)
    )
    return (dns_results,)


@app.cell
def _(mo):
    mo.md(r"""
    ## 3. IP-space membership (per-role expected networks)

    Each FQDN must resolve into the network the KB or upstream hoster owns. A
    mismatch on an **agent** host points to DNS hijack or split-horizon DNS. A
    mismatch on a **Cloudflare/CloudFront/Akamai/Google** host is interesting but
    rarely a problem — those CDNs reshuffle IPs frequently.
    """)
    return


@app.cell
def _(ENDPOINTS, dns_results, mo):
    import ipaddress

    def _in_any(ip, cidrs):
        if not cidrs:
            return None
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(c) for c in cidrs)

    cidr_failures = []
    _rows = []
    for _fqdn in sorted(ENDPOINTS):
        _meta = ENDPOINTS[_fqdn]
        _v4, _v6, _ = dns_results.get(_fqdn, ([], [], ""))
        for _addr, _expected in [
            (_v4[0] if _v4 else None, _meta["expected_v4"]),
            (_v6[0] if _v6 else None, _meta["expected_v6"]),
        ]:
            if _addr is None:
                continue
            _hit = _in_any(_addr, _expected)
            if _hit is True:
                _verdict = "INSIDE expected"
            elif _hit is False:
                _verdict = f"**OUTSIDE** {_expected[0] if _expected else '(none)'}"
                # Only count agent-role mismatches as failures; CDN drift on web hosts is normal.
                if _meta["role"] in {"agent", "agent-chromebook", "agent-ps"}:
                    cidr_failures.append((_fqdn, _addr, _meta["role"]))
            else:
                _verdict = "no expected list"
            _rows.append(f"| `{_fqdn}` | {_meta['role']} | `{_addr}` | {_verdict} |")
    mo.md("| FQDN | Role | IP | Verdict |\n|---|---|---|---|\n" + "\n".join(_rows))
    return (cidr_failures,)


@app.cell
def _(mo):
    mo.md(r"""
    ## 4. TCP reachability (port-correct, family-correct)

    Each port is probed once per address family the host advertises. AAAA-only
    probes are skipped when no v6 route exists — that's an environment limit,
    not a firewall block.
    """)
    return


@app.cell
def _(ENDPOINTS, dns_results, ipv6_available, mo):
    import socket as _sock

    def _tcp_open(family, addr, port, timeout=4.0):
        try:
            with _sock.socket(family, _sock.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((addr, port))
                return True, ""
        except OSError as e:
            return False, f"{type(e).__name__}: {e.errno or ''}"

    tcp_failures = []
    tcp_results = {}  # (fqdn, port) -> ("OPEN"|"BLOCKED"|"NA", detail)
    _rows = []
    for _fqdn in sorted(ENDPOINTS):
        _meta = ENDPOINTS[_fqdn]
        _v4, _v6, _ = dns_results.get(_fqdn, ([], [], ""))
        _try_v4 = (_meta["af"] in (None, 4)) and _v4
        _try_v6 = (_meta["af"] in (None, 6)) and _v6 and ipv6_available
        for _port in _meta["ports"]:
            _v4_ok = _v4_err = _v6_ok = _v6_err = None
            if _try_v4:
                _v4_ok, _v4_err = _tcp_open(_sock.AF_INET, _v4[0], _port)
            if _try_v6:
                _v6_ok, _v6_err = _tcp_open(_sock.AF_INET6, _v6[0], _port)

            # Host counts as reachable if EITHER family connects.
            if _v4_ok or _v6_ok:
                _verdict = "OPEN"
                if _try_v4 and not _v4_ok:
                    _verdict += f" (v6 only; v4 {_v4_err})"
            elif _try_v4 or _try_v6:
                _verdict = "BLOCKED"
                _detail = []
                if _try_v4:
                    _detail.append(f"v4: {_v4_err}")
                if _try_v6:
                    _detail.append(f"v6: {_v6_err}")
                _verdict += f" ({'; '.join(_detail)})"
                tcp_failures.append((_fqdn, _port, _meta["role"], _verdict))
            else:
                _verdict = "N/A (no probable family)"
            tcp_results[(_fqdn, _port)] = _verdict
            _rows.append(f"| `{_fqdn}` | {_meta['role']} | {_port} | {_verdict} |")
    mo.md("| FQDN | Role | Port | Result |\n|---|---|---|---|\n" + "\n".join(_rows))
    return tcp_failures, tcp_results


@app.cell
def _(mo):
    mo.md(r"""
    ## 5. TLS chain inspection

    For every host that succeeded TCP/443: the full peer cert chain, leaf SAN
    match against the requested hostname, TLS protocol version, negotiated
    cipher, days-until-expiry, and OCSP/CRL distribution-point reachability.

    The KB's *Digital Certificate Information* says:

    - **Agent endpoints** present **SSL.com** certs.
    - **Web/console/API endpoints** present **Cloudflare** certs — note that since
      2023 Cloudflare ACMEs through **Google Trust Services (WE1)**, so the
      literal issuer string is *Google Trust Services*. Both are accepted here.

    A leaf cert whose issuer matches neither pattern strongly suggests a
    TLS-intercepting proxy.
    """)
    return


@app.cell
def _(
    ENDPOINTS,
    SSL_CTX,
    TLS_ROLES,
    dns_results,
    ipv6_available,
    mo,
    re,
    tcp_results,
):
    import socket as _ts
    import ssl as _ssl
    import datetime as _dt
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID
    import urllib.request as _u
    import urllib.error as _ue

    # Wrap with verification disabled so we can SEE a MITM cert; the issuer/SAN
    # checks below tell us whether it's actually trustworthy.
    _no_verify_ctx = _ssl.create_default_context()
    _no_verify_ctx.check_hostname = False
    _no_verify_ctx.verify_mode = _ssl.CERT_NONE

    def _fetch_chain(host, port=443, timeout=6.0):
        """Return (chain_certs, version, cipher, error). chain_certs is a list
        of cryptography x509.Certificate objects (leaf first)."""
        v4, v6, _ = dns_results.get(host, ([], [], ""))
        candidates = []
        if v4:
            candidates.append((_ts.AF_INET, v4[0]))
        if v6 and ipv6_available:
            candidates.append((_ts.AF_INET6, v6[0]))
        last_err = "no addrs"
        for fam, addr in candidates:
            try:
                with _ts.socket(fam, _ts.SOCK_STREAM) as raw:
                    raw.settimeout(timeout)
                    raw.connect((addr, port))
                    with _no_verify_ctx.wrap_socket(
                        raw, server_hostname=host
                    ) as sslsock:
                        # _sslobj.get_unverified_chain() (Python 3.13+) returns
                        # a list of objects whose public_bytes() yields PEM.
                        chain_certs = []
                        try:
                            raw_chain = sslsock._sslobj.get_unverified_chain()
                            for c in raw_chain:
                                pem = c.public_bytes()
                                if isinstance(pem, str):
                                    pem = pem.encode()
                                chain_certs.append(x509.load_pem_x509_certificate(pem))
                        except (AttributeError, NotImplementedError):
                            # Fallback: leaf only via getpeercert(True) -> DER.
                            der = sslsock.getpeercert(True)
                            if der:
                                chain_certs.append(x509.load_der_x509_certificate(der))
                        return chain_certs, sslsock.version(), sslsock.cipher(), ""
            except Exception as e:
                last_err = f"{type(e).__name__}: {e}"
                continue
        return [], None, None, last_err

    def _san(cert):
        try:
            ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )
            return [n.value for n in ext.value]
        except x509.ExtensionNotFound:
            return []

    def _cn(cert):
        try:
            return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        except IndexError:
            return ""

    def _issuer_cn(cert):
        try:
            return cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        except IndexError:
            return cert.issuer.rfc4514_string()

    def _issuer_org(cert):
        try:
            return cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[
                0
            ].value
        except IndexError:
            return ""

    def _ocsp_urls(cert):
        try:
            ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.AUTHORITY_INFORMATION_ACCESS
            )
            return [
                d.access_location.value
                for d in ext.value
                if d.access_method.dotted_string == "1.3.6.1.5.5.7.48.1"
            ]
        except x509.ExtensionNotFound:
            return []

    def _crl_urls(cert):
        try:
            ext = cert.extensions.get_extension_for_oid(
                ExtensionOID.CRL_DISTRIBUTION_POINTS
            )
            urls = []
            for dp in ext.value:
                if dp.full_name:
                    for n in dp.full_name:
                        urls.append(n.value)
            return urls
        except x509.ExtensionNotFound:
            return []

    def _http_head_reachable(url, timeout=4.0):
        try:
            req = _u.Request(url, method="HEAD")
            with _u.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
                return True, r.status
        except _ue.HTTPError as e:
            return True, e.code  # responded, even if 4xx
        except Exception as e:
            return False, type(e).__name__

    tls_findings = []  # rich records for sec 7
    _rows = []
    _now = _dt.datetime.now(_dt.timezone.utc)
    for _fqdn in sorted(ENDPOINTS):
        _meta = ENDPOINTS[_fqdn]
        if _meta["role"] not in TLS_ROLES:
            continue
        if 443 not in _meta["ports"]:
            continue
        if tcp_results.get((_fqdn, 443), "").startswith(("BLOCKED", "N/A")):
            tls_findings.append(
                {
                    "fqdn": _fqdn,
                    "role": _meta["role"],
                    "skipped": "TCP/443 not reachable",
                }
            )
            _rows.append(
                f"| `{_fqdn}` | {_meta['role']} | SKIP — TCP/443 unreachable | — | — | — | — |"
            )
            continue
        _chain, _ver, _cipher, _err = _fetch_chain(_fqdn)
        if not _chain:
            tls_findings.append({"fqdn": _fqdn, "role": _meta["role"], "error": _err})
            _rows.append(
                f"| `{_fqdn}` | {_meta['role']} | TLS-ERR — {_err} | — | — | — | — |"
            )
            continue
        _leaf = _chain[0]
        _issuer = f"{_issuer_org(_leaf)} / {_issuer_cn(_leaf)}"
        _cn_val = _cn(_leaf)
        _sans = _san(_leaf)
        _matches_host = (_fqdn in _sans) or any(
            (s.startswith("*.") and _fqdn.endswith(s[1:])) for s in _sans
        )
        _expiry_days = (_leaf.not_valid_after_utc - _now).days
        _expected_pat = _meta["expected_issuer"]
        _issuer_ok = bool(re.search(_expected_pat, _issuer, re.I))
        _ocsp = _ocsp_urls(_leaf)
        _crl = _crl_urls(_leaf)

        # OCSP reachability (HEAD on the responder URL).
        _ocsp_reach = []
        for u in _ocsp[:2]:
            ok, code = _http_head_reachable(u)
            _ocsp_reach.append(f"{'OK' if ok else 'FAIL'}({code})")
        _crl_reach = []
        for u in _crl[:2]:
            ok, code = _http_head_reachable(u)
            _crl_reach.append(f"{'OK' if ok else 'FAIL'}({code})")

        _verdict_bits = []
        _verdict_bits.append("issuer ✓" if _issuer_ok else "issuer ✗ (MITM?)")
        _verdict_bits.append("SAN ✓" if _matches_host else "SAN ✗")
        if _expiry_days < 14:
            _verdict_bits.append(f"expires in {_expiry_days}d")
        _row_summary = ", ".join(_verdict_bits)

        tls_findings.append(
            {
                "fqdn": _fqdn,
                "role": _meta["role"],
                "issuer": _issuer,
                "issuer_ok": _issuer_ok,
                "san_ok": _matches_host,
                "version": _ver,
                "cipher": _cipher[0] if _cipher else "",
                "expiry_days": _expiry_days,
                "chain_len": len(_chain),
                "ocsp": _ocsp_reach,
                "crl": _crl_reach,
                "cn": _cn_val,
            }
        )
        _rows.append(
            f"| `{_fqdn}` | {_meta['role']} | {_row_summary} | "
            f"{_issuer} | {_ver} / {_cipher[0] if _cipher else '?'} | "
            f"{_expiry_days}d | OCSP {','.join(_ocsp_reach) or '—'} · "
            f"CRL {','.join(_crl_reach) or '—'} |"
        )

    mo.md(
        "| FQDN | Role | Verdict | Issuer | TLS / Cipher | Expiry | Revocation |\n"
        "|---|---|---|---|---|---|---|\n" + "\n".join(_rows)
    )
    return (tls_findings,)


@app.cell
def _(mo):
    mo.md(r"""
    ## 6. KB curl validations + extended HTTP behavior

    Six probes per row: the four KB-mandated commands at the top, plus
    HEAD-vs-GET parity, redirect handling, and a throughput sample on the
    hosted-installer ZIP.

    A status code of **`000` means TCP/TLS never completed** — that's a
    reachability problem, not "wrong code". Distinguishing the two is the whole
    point of running this from a controlled environment.
    """)
    return


@app.cell
def _(SSL_CTX, mo):
    import urllib.request as _r
    import urllib.error as _err
    import time as _t

    # Probe kinds:
    #   "kb"        - one of the four KB-mandated curls (exact code expected)
    #   "head"      - HEAD-vs-GET parity (any 2xx OK)
    #   "redirect"  - follow redirects, report hops + final URL (any 2xx/3xx OK)
    #   "throughput"- streamed download with rate measurement
    KB_FILELIST = (
        "https://search.us.namequery.com/downloads/public/bin/Windows/"
        "CTES/CTES/1.0.0.3316/filelist.txt"
    )
    KB_INSTALLER = (
        "https://resources.us.namequery.com/downloads/public/bin/Windows/"
        "CTES/HDC/2.0.15.13/CtHWiPrvPackage.zip"
    )
    KB_CONFIG = "https://search.us.namequery.com/ctes/1.0.0/configuration"

    PROBES = [
        ("kb-1", "GET", "http://search.us.namequery.com", 200, "kb"),
        ("kb-2", "GET", KB_CONFIG, 401, "kb"),
        ("kb-3", "GET", KB_FILELIST, 200, "kb"),
        ("kb-4", "GET", KB_INSTALLER, 200, "kb"),
        ("head-vs-get", "HEAD", KB_INSTALLER, None, "head"),
        ("redirect", "GET", "http://cc.us.absolute.com/", None, "redirect"),
        ("throughput", "GET", KB_INSTALLER, 200, "throughput"),
    ]

    def _probe(method, url, kind, timeout=20.0):
        """Returns (code, err, elapsed_s, size, rate_kbps, final_url, redirects)."""
        t0 = _t.perf_counter()
        # Module-level urlopen accepts `context`; OpenerDirector.open does not.
        # Both follow redirects by default unless we plug in a no-op handler.
        ctx = SSL_CTX if url.startswith("https") else None
        req = _r.Request(url, method=method)
        try:
            with _r.urlopen(req, timeout=timeout, context=ctx) as resp:
                final = resp.geturl()
                hops = 1 if final != url else 0
                if kind == "throughput":
                    bytes_read = 0
                    chunk = resp.read(65536)
                    while chunk and bytes_read < 8 * 1024 * 1024:
                        bytes_read += len(chunk)
                        chunk = resp.read(65536)
                    elapsed = _t.perf_counter() - t0
                    rate = (bytes_read / 1024) / elapsed if elapsed else 0
                    return resp.status, "", elapsed, bytes_read, rate, final, hops
                body_len = int(resp.headers.get("Content-Length", "-1"))
                elapsed = _t.perf_counter() - t0
                return resp.status, "", elapsed, body_len, 0.0, final, hops
        except _err.HTTPError as e:
            elapsed = _t.perf_counter() - t0
            # 521 / 522 / 523 are Cloudflare edge errors (origin unreachable).
            return e.code, "", elapsed, -1, 0.0, url, 0
        except Exception as e:
            elapsed = _t.perf_counter() - t0
            return 0, f"{type(e).__name__}: {e}", elapsed, -1, 0.0, url, 0

    def _verdict(kind, code, expected, err, size, rate, final, hops, url):
        if code == 0:
            return f"UNREACHABLE — {err}", "unreachable"
        if kind == "kb":
            if code == expected:
                return f"OK ({code})", None
            return f"WRONG-CODE — got {code}, expected {expected}", f"got {code}"
        if kind == "head":
            return (
                (f"OK ({code})", None)
                if 200 <= code < 300
                else (f"WRONG-CODE — got {code}", f"got {code}")
            )
        if kind == "redirect":
            arrow = f" → `{final}` ({hops} hop{'s' if hops != 1 else ''})"
            if 200 <= code < 400:
                return f"OK ({code}){arrow}", None
            if 520 <= code < 530:
                return (
                    f"CDN-ORIGIN-ERR — {code} (Cloudflare edge couldn't reach origin){arrow}",
                    f"cdn-{code}",
                )
            return f"UNEXPECTED — {code}{arrow}", f"got {code}"
        if kind == "throughput":
            tail = f" · {size / 1024:.0f} KB @ {rate:.0f} KB/s" if size > 0 else ""
            if code == expected:
                return f"OK ({code}){tail}", None
            return f"WRONG-CODE — got {code}, expected {expected}{tail}", f"got {code}"
        return f"({code})", None

    probe_failures = []
    probe_records = []
    _rows = []
    for _name, _method, _url, _expected, _kind in PROBES:
        _code, _err_str, _t_s, _size, _rate, _final, _hops = _probe(
            _method, _url, _kind
        )
        _v_text, _fail_tag = _verdict(
            _kind, _code, _expected, _err_str, _size, _rate, _final, _hops, _url
        )
        if _fail_tag is not None:
            probe_failures.append((_name, _url, _expected, _fail_tag))
        probe_records.append(
            {
                "name": _name,
                "url": _url,
                "method": _method,
                "expected": _expected,
                "code": _code,
                "elapsed_s": _t_s,
                "size": _size,
                "rate_kbps": _rate,
                "final_url": _final,
                "redirects": _hops,
                "kind": _kind,
            }
        )
        _exp_str = (
            "any 2xx"
            if _kind == "head"
            else ("any 2xx/3xx" if _kind == "redirect" else str(_expected))
        )
        _rows.append(
            f"| `{_name}` | {_method} | `{_url}` | {_exp_str} | {_t_s * 1000:.0f} ms | {_v_text} |"
        )
    mo.md(
        "| Probe | Method | URL | Expected | Time | Result |\n|---|---|---|---|---|---|\n"
        + "\n".join(_rows)
    )
    return probe_failures, probe_records


@app.cell
def _(mo):
    mo.md(r"""
    ## 7. Decision-tree root cause

    Failures are grouped by the layer that caught them. The order matters:
    network blocks subsume TLS findings, which subsume HTTP findings.
    """)
    return


@app.cell
def _(
    AGENT_ROLES,
    ENDPOINTS,
    cidr_failures,
    has_proxy,
    ipv6_available,
    mo,
    probe_failures,
    probe_records,
    tcp_failures,
    tls_findings,
):
    # --- Categorize failures ---------------------------------------------------
    _agent_tcp_fail = [f for f in tcp_failures if f[2] in AGENT_ROLES]
    _cert_tcp_fail = [f for f in tcp_failures if f[2] == "cert"]
    _web_tcp_fail = [f for f in tcp_failures if f[2].startswith("web")]
    _other_tcp_fail = [
        f
        for f in tcp_failures
        if f not in _agent_tcp_fail + _cert_tcp_fail + _web_tcp_fail
    ]

    _tls_mitm = [
        t
        for t in tls_findings
        if t.get("issuer_ok") is False and t.get("role") in AGENT_ROLES
    ]
    _tls_san_fail = [t for t in tls_findings if t.get("san_ok") is False]
    _tls_unreachable = [
        t for t in tls_findings if t.get("error") and t.get("role") in AGENT_ROLES
    ]
    _tls_expiring = [
        t
        for t in tls_findings
        if isinstance(t.get("expiry_days"), int) and t["expiry_days"] < 14
    ]

    _kb_curl_unreach = [
        p for p in probe_failures if p[0].startswith("kb-") and p[3] == "unreachable"
    ]
    _kb_curl_wrong = [
        p for p in probe_failures if p[0].startswith("kb-") and p[3] != "unreachable"
    ]
    _head_get_mismatch = [p for p in probe_failures if p[0] == "head-vs-get"]

    _slow_xfer = [
        r
        for r in probe_records
        if r["name"] == "throughput" and 0 < r["rate_kbps"] < 100
    ]

    causes = []

    if _agent_tcp_fail:
        _sample = ", ".join(f"`{h}:{p}`" for h, p, _, _ in _agent_tcp_fail[:3])
        causes.append(
            {
                "kind": "L3/L4 firewall block (agent endpoints)",
                "severity": "critical",
                "detail": (
                    f"{len(_agent_tcp_fail)} agent TCP probe(s) failed (e.g. {_sample}). "
                    f"This is the most common root cause. **Whitelist `199.91.188.0/22` outbound on 80/443**. "
                    f"If using a proxy, also bypass that range from any TLS interception."
                ),
            }
        )
    if _cert_tcp_fail:
        causes.append(
            {
                "kind": "Cert provider port-80 block",
                "severity": "high",
                "detail": (
                    f"{len(_cert_tcp_fail)} cert provider host(s) unreachable on port 80. "
                    "OCSP and CRL traffic is HTTP-only by design (RFC 6960). Blocking it makes "
                    "TLS validation fall back to CRL → soft-fail → silent risk. **Allow outbound :80 to** "
                    + ", ".join(f"`{h}`" for h, _, _, _ in _cert_tcp_fail[:5])
                    + "."
                ),
            }
        )
    if cidr_failures:
        _sample = ", ".join(f"`{h}`→`{ip}`" for h, ip, _ in cidr_failures[:3])
        causes.append(
            {
                "kind": "Agent FQDN resolved outside Absolute's allocation",
                "severity": "high",
                "detail": (
                    f"{len(cidr_failures)} agent FQDN(s) returned IPs outside `199.91.188.0/22` ({_sample}). "
                    "This usually means split-horizon DNS, a hijacked resolver, or a TLS-intercepting proxy "
                    "is rewriting A records. Confirm DNS lookups land on Absolute IPs from the host the "
                    "agent runs on."
                ),
            }
        )
    if _tls_mitm:
        _sample = ", ".join(
            f"`{t['fqdn']}` (issuer: {t['issuer']})" for t in _tls_mitm[:3]
        )
        causes.append(
            {
                "kind": "TLS interception detected",
                "severity": "critical",
                "detail": (
                    f"{len(_tls_mitm)} agent endpoint(s) presented an issuer that does **not** match SSL.com: "
                    f"{_sample}. Add Absolute domains to the proxy's TLS-bypass list. "
                    "The agent pins SSL.com — interception will break it even when ports look open."
                ),
            }
        )
    if _tls_san_fail:
        causes.append(
            {
                "kind": "Cert SAN doesn't include the requested host",
                "severity": "medium",
                "detail": (
                    f"{len(_tls_san_fail)} endpoint(s) returned a cert whose SAN list doesn't cover the hostname. "
                    "If this co-occurs with a non-SSL.com issuer, it's a MITM proxy serving a generic cert."
                ),
            }
        )
    if _tls_expiring:
        causes.append(
            {
                "kind": "Cert nearing expiry",
                "severity": "low",
                "detail": (
                    f"{len(_tls_expiring)} endpoint(s) have certs expiring in <14 days. "
                    "Likely a control-plane issue at Absolute or the CDN, not your firewall."
                ),
            }
        )
    if _kb_curl_unreach and not _agent_tcp_fail:
        causes.append(
            {
                "kind": "KB curl probes unreachable but TCP looks fine",
                "severity": "high",
                "detail": (
                    f"{len(_kb_curl_unreach)} KB validation probes couldn't complete despite TCP being open. "
                    "This points to TLS handshake failure (CA bundle, cipher mismatch) or a proxy that "
                    "accepts the connection then RSTs."
                ),
            }
        )
    if _kb_curl_wrong:
        causes.append(
            {
                "kind": "KB curl probes returned the wrong status",
                "severity": "high",
                "detail": (
                    f"{len(_kb_curl_wrong)} of the four KB-documented probes returned an unexpected code. "
                    "A caching or response-rewriting proxy is the usual culprit; KB explicitly forbids both for "
                    "agent traffic."
                ),
            }
        )
    if _head_get_mismatch:
        causes.append(
            {
                "kind": "HEAD vs GET mismatch",
                "severity": "low",
                "detail": "A middlebox is mishandling HEAD requests — cosmetic for the agent, sometimes a smoking gun.",
            }
        )
    if _slow_xfer:
        _r = _slow_xfer[0]
        causes.append(
            {
                "kind": "Throughput floor",
                "severity": "low",
                "detail": (
                    f"Hosted-installer download came back at {_r['rate_kbps']:.0f} KB/s. "
                    "Below ~100 KB/s suggests rate-limiting or deep-inspection on the egress path."
                ),
            }
        )
    if has_proxy:
        causes.append(
            {
                "kind": "Proxy in environment",
                "severity": "info",
                "detail": (
                    "`HTTP_PROXY`/`HTTPS_PROXY` is set. The KB **forbids caching agent traffic** and requires "
                    "anonymous/all-users access. Verify your proxy bypasses Absolute domains entirely for "
                    "agent HTTPS, and never caches their responses."
                ),
            }
        )
    if not ipv6_available:
        # informational only — don't penalize the network
        causes.append(
            {
                "kind": "No IPv6 in this environment",
                "severity": "info",
                "detail": (
                    "AAAA-only hosts (e.g. `ipv6.cadc.absolute.com`) were marked N/A. "
                    "Per the KB, IPv6 whitelisting is required only on dual-stack/v6-only networks."
                ),
            }
        )

    # --- Render -----------------------------------------------------------------
    _critical = [c for c in causes if c["severity"] == "critical"]
    _high = [c for c in causes if c["severity"] == "high"]
    _medium = [c for c in causes if c["severity"] == "medium"]
    _low = [c for c in causes if c["severity"] == "low"]
    _info = [c for c in causes if c["severity"] == "info"]

    if not (_critical or _high or _medium):
        _kind = "success"
        _header = f"**All KB-required checks passed.** {len(ENDPOINTS)} endpoints probed, no critical findings."
    elif _critical:
        _kind = "danger"
        _header = f"**{len(_critical)} critical finding(s) — fix these first.**"
    else:
        _kind = "warn"
        _header = f"**{len(_high) + len(_medium)} non-critical finding(s).**"

    def _fmt(c):
        return f"- **{c['kind']}** ({c['severity']}). {c['detail']}"

    _body = mo.callout(
        mo.md(
            _header
            + "\n\n"
            + "\n".join(_fmt(c) for c in _critical + _high + _medium + _low + _info)
        ),
        kind=_kind,
    )
    _body
    return


@app.cell
def _(mo):
    mo.md(r"""
    ## 8. References & sources
    """)
    return


@app.cell
def _(mo):
    mo.md(r"""
    **Absolute (KB):**
    - [US Datacenter (USDC) Required Configuration Settings — IP Firewall](https://community.absolute.com/s/article/US-Datacenter-USDC-Required-Configuration-Settings-IPFirewall) — the source-of-truth article all probes derive from.

    **KB errata, verified independently:**
    - `amp.us.namequery.com` returns NXDOMAIN; the reachable name is `amp.namequery.com` (`199.91.190.22`). ARIN: [RDAP for `199.91.190.22`](https://rdap.arin.net/registry/ip/199.91.190.22) → handle `ABT-CA1`, inside `199.91.188.0/22`.
    - Absolute's IPv6 ARIN allocation is `2607:6d40:2000::/36`, not the KB's `2607:6d40::/32`. ARIN: [RDAP for `2607:6d40::`](https://rdap.arin.net/registry/ip/2607:6d40::) → handle `ABT-IPV6-NET-AWS2`.
    - Cloudflare-fronted hosts present **Google Trust Services WE1** certs (Cloudflare ACMEs through GTS): [Cloudflare blog — Google Trust Services and Universal SSL](https://blog.cloudflare.com/google-trust-services-and-universal-ssl/); [Cloudflare docs — Universal SSL CAs](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/).

    **OCSP/CRL traffic is HTTP-only by design:** [RFC 6960 §A.1](https://datatracker.ietf.org/doc/html/rfc6960#appendix-A.1) — that's why the cert-provider rows in the KB are port 80.

    **UniFi Express (UX) — gateway capabilities relevant to this troubleshooter:**

    The UX *cannot* perform TLS interception (no NeXT AI SSL Inspection, no IDS/IPS, no CyberSecure on this hardware tier). If a UX is in the path, the issuer check in §5 is the wrong canary. The relevant UX features that *can* block outbound HTTPS:

    - [UX tech specs](https://techspecs.ui.com/unifi/cloud-gateways/ux) — confirms which inspection features are present.
    - [Traffic & Device Identification ("DPI")](https://help.ui.com/hc/en-us/articles/12570783535383) — passive classification only; cannot block.
    - [Content & Domain Filtering](https://help.ui.com/hc/en-us/articles/12568927589143) — DNS-level; manifests as NXDOMAIN in §2.
    - [Application Filtering](https://help.ui.com/hc/en-us/articles/28314415752727) — category-based blocks.
    - [Traffic & Policy Management](https://help.ui.com/hc/en-us/articles/5546542486551) — block by domain/IP/region; manifests as TCP timeout in §4.
    - [Zone-Based Firewall Rules](https://help.ui.com/hc/en-us/articles/27699646208279) — 5-tuple blocks; same TCP-timeout signal.
    - [Default Firewall Rules](https://help.ui.com/hc/en-us/articles/115006615247) — there is **no documented hard-coded block of any IP range**.

    The high-end inspection features that *would* substitute the TLS cert (and therefore break the SSL-pinned Absolute agent) are explicitly NOT on UX:

    - [NeXT AI SSL Traffic Inspection](https://help.ui.com/hc/en-us/articles/18068491373975) — Enterprise Fortress / Gateway Enterprise tier only.
    - [CyberSecure (Proofpoint)](https://help.ui.com/hc/en-us/articles/25930305913751) — UDM-Pro / UCG-Max / EFG tier only.
    - [IDS/IPS](https://help.ui.com/hc/en-us/articles/360006893234) — not enumerated for UX.
    """)
    return


@app.cell
def _(mo):
    mo.md(r"""
    ## 9. Policy lab (optional)

    Active only when `LAB_ENABLED=1` and the `policy-proxy` + `lab-client`
    sidecars are running (`docker compose --profile lab up -d`).

    The lab lets you re-run the KB curl probes through a Squid forward proxy
    whose policy you flip from a dropdown — `allow-all`, `deny-all`,
    `block-agent-cidr`, `block-agent-fqdns`, `block-port-80`, `intercept-tls`,
    or `cache-agent-traffic`. The `intercept-tls` policy uses an ephemeral
    throwaway CA minted in tmpfs at container start; it's the closest analog
    to UniFi NeXT AI SSL Traffic Inspection (which the UX hardware does not
    support — see §8).
    """)
    return


@app.cell
def _():
    import os as _os
    import httpx as _httpx

    LAB_ENABLED = _os.environ.get("LAB_ENABLED", "0") == "1"
    POLICY_URL = _os.environ.get("POLICY_PROXY_ADMIN", "http://policy-proxy:8081")
    CLIENT_URL = _os.environ.get("LAB_CLIENT_API", "http://lab-client:8080")
    return CLIENT_URL, LAB_ENABLED, POLICY_URL, _httpx


@app.cell
def _(CLIENT_URL, LAB_ENABLED, POLICY_URL, _httpx, mo):
    if not LAB_ENABLED:
        _content = mo.callout(
            mo.md(
                "Lab is disabled. Set `LAB_ENABLED=1` and start the sidecars "
                "with `docker compose --profile lab up -d` to enable."
            ),
            kind="info",
        )
        _state = None
    else:
        try:
            _r = _httpx.get(f"{POLICY_URL}/policy", timeout=3)
            _state = _r.json()
            _content = mo.callout(
                mo.md(
                    f"**policy-proxy reachable.** Active policy: "
                    f"`{_state['active']}`. Available: "
                    + ", ".join(f"`{p}`" for p in _state["available"])
                ),
                kind="success",
            )
        except Exception as _e:
            _state = None
            _content = mo.callout(
                mo.md(
                    f"**Cannot reach policy-proxy at `{POLICY_URL}`** "
                    f"({type(_e).__name__}: {_e}). Is the lab up?"
                ),
                kind="danger",
            )
        try:
            _ch = _httpx.get(f"{CLIENT_URL}/healthz", timeout=3).json()
            _content = mo.vstack(
                [
                    _content,
                    mo.callout(
                        mo.md(f"**lab-client healthz:** `{_ch}`"),
                        kind="success" if _ch.get("egress_via_proxy") else "warn",
                    ),
                ]
            )
        except Exception as _e:
            _content = mo.vstack(
                [
                    _content,
                    mo.callout(
                        mo.md(
                            f"**Cannot reach lab-client at `{CLIENT_URL}`** ({type(_e).__name__})."
                        ),
                        kind="warn",
                    ),
                ]
            )
    _content
    return (_state,)


@app.cell
def _(LAB_ENABLED, POLICY_URL, _httpx, _state, mo):
    if not LAB_ENABLED or _state is None:
        policy_picker = None
        apply_button = None
        _ui = mo.md("")
    else:
        policy_picker = mo.ui.dropdown(
            options=_state["available"],
            value=_state["active"],
            label="Policy",
        )
        apply_button = mo.ui.run_button(label="Apply policy")
        _ui = mo.hstack([policy_picker, apply_button])
    _ui
    return apply_button, policy_picker


@app.cell
def _(LAB_ENABLED, POLICY_URL, _httpx, apply_button, mo, policy_picker):
    if not LAB_ENABLED or policy_picker is None or apply_button is None:
        _result = mo.md("")
    elif apply_button.value:
        try:
            _r = _httpx.post(
                f"{POLICY_URL}/policy",
                json={"name": policy_picker.value},
                timeout=5,
            )
            _result = mo.callout(mo.md(f"**Applied:** `{_r.json()}`"), kind="success")
        except Exception as _e:
            _result = mo.callout(
                mo.md(f"**Apply failed:** {type(_e).__name__}: {_e}"),
                kind="danger",
            )
    else:
        _result = mo.md("_Pick a policy and click Apply._")
    _result
    return


@app.cell
def _(CLIENT_URL, LAB_ENABLED, _httpx, mo):
    if not LAB_ENABLED:
        run_lab_button = None
        _ui = mo.md("")
    else:
        run_lab_button = mo.ui.run_button(label="Run probes through lab-client")
        _ui = run_lab_button
    _ui
    return (run_lab_button,)


@app.cell
def _(CLIENT_URL, LAB_ENABLED, _httpx, mo, run_lab_button):
    if not LAB_ENABLED or run_lab_button is None or not run_lab_button.value:
        _out = mo.md("")
    else:
        try:
            _r = _httpx.post(
                f"{CLIENT_URL}/probes/run",
                json={"names": ["kb_curls", "tls_issuers"]},
                timeout=60,
            )
            _data = _r.json()
            _kb_rows = [
                f"| `{p['name']}` | `{p['url']}` | {p['expected']} | {p['code']} | "
                f"{p['elapsed_s'] * 1000:.0f} ms | {p['verdict']} |"
                for p in _data.get("kb_curls", [])
            ]
            _kb_table = (
                "**KB curl probes via proxy:**\n\n"
                "| Probe | URL | Expected | Got | Time | Verdict |\n"
                "|---|---|---|---|---|---|\n" + "\n".join(_kb_rows)
            )
            _tls_rows = [
                f"| `{t['host']}` | {t['role']} | `{t['issuer']}` |"
                for t in _data.get("tls_issuers", [])
            ]
            _tls_table = (
                "\n\n**TLS issuer through proxy:**\n\n"
                "| Host | Role | Issuer (as seen through proxy) |\n"
                "|---|---|---|\n" + "\n".join(_tls_rows)
            )
            _out = mo.md(_kb_table + _tls_table)
        except Exception as _e:
            _out = mo.callout(
                mo.md(f"**Probe run failed:** {type(_e).__name__}: {_e}"),
                kind="danger",
            )
    _out
    return


if __name__ == "__main__":
    app.run()
