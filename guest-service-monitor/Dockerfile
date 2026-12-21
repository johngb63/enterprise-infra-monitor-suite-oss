FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Taipei

RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping iproute2 openssl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY config.example.yaml ./config.example.yaml

RUN useradd --system --no-create-home --uid 10001 monitor \
    && mkdir -p /app/data \
    && chown -R monitor:monitor /app/data

USER monitor

EXPOSE 8085

CMD ["python", "-m", "app.main", "--config", "/app/config.yaml"]
