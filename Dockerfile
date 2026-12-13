FROM node:20-alpine AS ui
WORKDIR /ui
COPY ui/package.json ./
RUN npm install --no-audit --no-fund
COPY ui/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app ./app
COPY data ./data
COPY policies ./policies
COPY mcp ./mcp
COPY --from=ui /ui/dist ./ui/dist
COPY .mcp.json ./.mcp.json
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin cx \
 && mkdir -p /data /logs && chown cx:cx /data /logs
USER 10001:10001
ENV APP_ENV=prod DB_PATH=/data/retail_orders.db AUDIT_LOG=/logs/audit.jsonl
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status==200 else 1)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
