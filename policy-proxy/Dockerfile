FROM debian:12-slim

# Squid built with --with-openssl is the squid-openssl variant on Debian.
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
         squid-openssl openssl ca-certificates \
         python3 python3-aiohttp procps \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /var/spool/squid /var/log/squid \
    && mkdir -p /etc/squid/squid.conf.d /etc/squid/ssl_cert

COPY squid.conf.base   /etc/squid/squid.conf
COPY squid.conf.d/     /etc/squid/squid.conf.d/
COPY admin.py          /usr/local/bin/admin.py
COPY entrypoint.sh     /usr/local/bin/entrypoint.sh
RUN chmod 0555 /usr/local/bin/admin.py /usr/local/bin/entrypoint.sh \
    && chown -R proxy:proxy /etc/squid

USER proxy
EXPOSE 3128 8081

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
