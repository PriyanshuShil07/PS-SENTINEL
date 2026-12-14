FROM python:3.12-slim

# Install GCC to compile the native C scoring engine
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python dependencies first (faster rebuilds)
COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt gunicorn

# Copy full project and compile the C engine
COPY . /app
RUN gcc -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.so -lm

# Default port for local web; cloud hosts override PORT automatically
ENV PORT=5001
EXPOSE 5001

# Dynamic port + 120s timeout for Full Target Sweeps & OSINT
CMD sh -c "gunicorn --workers 2 --threads 4 --timeout 120 --bind 0.0.0.0:${PORT:-5001} backend.app:app"
