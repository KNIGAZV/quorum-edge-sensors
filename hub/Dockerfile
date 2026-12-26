FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HUB_DB=/data/hub.sqlite3 \
    HUB_HOST=0.0.0.0 \
    HUB_PORT=8080

RUN groupadd -g 10001 edgehub && \
    useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin edgehub && \
    mkdir -p /app /data && \
    chown -R 10001:10001 /app /data

WORKDIR /app
COPY --chown=10001:10001 hub /app/hub

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/v1/status', timeout=3).read()"

CMD ["sh", "-c", "exec python3 -m hub.server --db \"${HUB_DB}\" --host \"${HUB_HOST}\" --port \"${HUB_PORT}\""]
