# logAi hosted. Build from the repository root:
#   docker build -f logai/hosted/Dockerfile -t logai-hosted .
#   docker run -p 8000:8000 -v logai-data:/data -e LOGAI_SECRET_KEY=... logai-hosted
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 LOGAI_DB=/data/logai-hosted.db PORT=8000
WORKDIR /app
COPY logai/hosted/requirements.txt /app/requirements.txt
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir -r /app/requirements.txt \
 && useradd --system --uid 10001 --home-dir /data logai \
 && mkdir -p /data && chown logai:logai /data
COPY logai /app/logai
USER logai
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1
CMD ["python", "-m", "logai.hosted"]
