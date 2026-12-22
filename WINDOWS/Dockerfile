FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install minimal runtime packages
RUN apt-get update && apt-get install -y --no-install-recommends \
    nftables \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
RUN pip install --no-cache-dir \
    fastapi \
    "uvicorn[standard]" \
    sqlalchemy \
    pydantic \
    jinja2 \
    psutil \
    psycopg2-binary

COPY . /app

RUN useradd --create-home --shell /usr/sbin/nologin netsentinel \
    && mkdir -p /app/database /app/evidence \
    && chown -R netsentinel:netsentinel /app

USER netsentinel

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/health || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
