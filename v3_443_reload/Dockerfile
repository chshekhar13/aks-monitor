FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.111.0 \
    uvicorn[standard]==0.29.0 \
    httpx==0.27.0 \
    pyyaml==6.0.1 \
    websockets==12.0

COPY monitor.py .
COPY dashboard.html .

EXPOSE 8080

CMD ["python", "monitor.py"]
