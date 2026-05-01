FROM debian:12-slim

RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
         curl openssl ca-certificates python3 python3-aiohttp \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -m -s /usr/sbin/nologin probe

COPY probe_api.py /usr/local/bin/probe_api.py
RUN chmod 0555 /usr/local/bin/probe_api.py

USER probe
EXPOSE 8080

ENTRYPOINT ["python3", "/usr/local/bin/probe_api.py"]
