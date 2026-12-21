FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Taipei

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY config.example.yaml ./config.example.yaml

# 最小權限原則：使用非 root 專用帳號執行
RUN useradd --system --no-create-home --uid 10001 monitor

USER monitor

EXPOSE 8088

CMD ["python", "-m", "app.main", "--config", "/app/config.yaml"]
