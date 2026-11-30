# Non-root container image for log-sentinel Mini-SIEM FastAPI service
FROM python:3.13-slim

WORKDIR /app

COPY pyproject.toml LICENSE README.md ./
COPY src ./src

RUN pip install --no-cache-dir ".[api]" \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin sentinel

USER sentinel
EXPOSE 8000

CMD ["uvicorn", "log_sentinel.api:app", "--host", "0.0.0.0", "--port", "8000"]
