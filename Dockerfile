FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

RUN gcc -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.so -lm
RUN pip install --no-cache-dir -r requirements.txt gunicorn

EXPOSE 5001
CMD ["gunicorn", "--workers", "2", "--threads", "4", "--bind", "0.0.0.0:5001", "backend.app:app"]
