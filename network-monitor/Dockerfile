FROM python:3.12-slim

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 monitor

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY config.example.yaml ./config.example.yaml
RUN mkdir -p /app/data && chown -R monitor:monitor /app

USER monitor
EXPOSE 8086
CMD ["python", "-m", "app.main", "--config", "/app/config.yaml"]
