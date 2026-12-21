FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Taipei

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY config.example.yaml ./config.example.yaml

RUN mkdir -p /app/data

EXPOSE 8080/tcp
EXPOSE 1514/udp

CMD ["python", "-m", "app.main", "--config", "/app/config.yaml"]
