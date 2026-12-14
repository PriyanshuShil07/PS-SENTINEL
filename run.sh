#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

echo "[1/3] Compiling native C scoring engine..."
OS_NAME="$(uname -s)"
if [ "$OS_NAME" = "Darwin" ]; then
    clang -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.dylib
    echo "      Built engine/libcore.dylib"
elif [ "$OS_NAME" = "Linux" ]; then
    gcc -O2 -shared -fPIC engine/core_metrics.c -o engine/libcore.so -lm
    echo "      Built engine/libcore.so"
else
    echo "      Unsupported OS for automatic C build; Python fallback will activate."
fi

echo "[2/3] Preparing Python virtual environment..."
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
fi
source .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

echo "[3/3] Starting PS-SENTINEL v2 at http://127.0.0.1:5001 ..."
python3 backend/app.py
