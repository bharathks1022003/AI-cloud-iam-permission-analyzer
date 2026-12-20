#!/usr/bin/env bash
set -euo pipefail

echo "=== Cloud IAM Permission Analyzer Setup ==="
if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example. Replace all CHANGE_ME secrets before production use."
fi

echo "Installing backend dependencies..."
python3 -m venv backend/.venv
source backend/.venv/bin/activate
pip install --upgrade pip
pip install -r backend/requirements.txt

echo "Installing frontend dependencies..."
cd frontend && npm ci
cd ..

echo "Setup complete. Run 'make dev-backend' and 'make dev-frontend' or 'make docker-up'."
