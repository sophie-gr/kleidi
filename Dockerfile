# Образ шлюза Kleidi
FROM python:3.12-slim

LABEL org.opencontainers.image.source=https://github.com/sophie-gr/kleidi \
      org.opencontainers.image.description="Kleidi — гибридный шлюз доступа к языковым моделям"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KLEIDI_HOST=0.0.0.0 \
    KLEIDI_DB_URL=sqlite+aiosqlite:////data/kleidi.db

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY kleidi ./kleidi
COPY kleidi.yaml policies.yaml ./

# Процесс работает не от root; база и журнал — в томе /data
RUN useradd --create-home kleidi && mkdir -p /data && chown kleidi /data
USER kleidi
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["python", "-m", "kleidi"]
