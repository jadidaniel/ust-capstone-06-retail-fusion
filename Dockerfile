FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --uid 10001 --create-home appuser
WORKDIR /srv/app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY policies ./policies
COPY data ./data
COPY ui ./ui
COPY mcp_servers ./mcp_servers
COPY .mcp.json ./.mcp.json
COPY .claude ./.claude
RUN mkdir -p /srv/app/logs /srv/app/data/audit /srv/app/data/state && chown -R appuser /srv/app/logs /srv/app/data/audit /srv/app/data/state
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/healthz')"
CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
