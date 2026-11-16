FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends gnupg \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 sealdrop

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY sealdrop ./sealdrop
RUN pip install --no-cache-dir .

ENV SEALDROP_DATA_DIR=/data \
    SEALDROP_GPG_TMP=/tmp \
    PYTHONUNBUFFERED=1
RUN mkdir -p /data && chown sealdrop:sealdrop /data
USER sealdrop
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=4)"
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--threads", "4", "--timeout", "600", "sealdrop.wsgi:app"]
