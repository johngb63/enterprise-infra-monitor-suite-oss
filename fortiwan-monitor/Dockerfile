FROM python:3.12-slim

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY config.example.yaml ./config.example.yaml

RUN mkdir -p /app/data

EXPOSE 8081/tcp
EXPOSE 514/udp

CMD ["python", "-m", "app.main", "--config", "/app/config.yaml"]
