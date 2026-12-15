#!/usr/bin/env bash
set -o errexit
set -o pipefail

echo "==> Installing Python backend dependencies..."
pip install --no-cache-dir -r requirements.txt

echo "==> Installing Node dependencies and building React frontend..."
cd frontend
if [ -f package-lock.json ]; then
  npm ci --no-audit --no-fund
else
  npm install --no-audit --no-fund
fi
npm run build
cd ..

echo "==> Build complete. Static bundle generated at frontend/dist."
