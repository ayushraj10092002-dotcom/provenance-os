FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    DEV_MODE=false \
    PROVENANCE_DATA_DIR=/var/data

WORKDIR /app

RUN groupadd --system provenance \
    && useradd --system --gid provenance --home-dir /app --shell /sbin/nologin provenance \
    && mkdir -p /var/data \
    && chown -R provenance:provenance /app /var/data

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN chown -R provenance:provenance /app

USER provenance

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); sys.exit(0 if r.status == 200 else 1)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
