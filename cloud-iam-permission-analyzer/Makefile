.PHONY: help install-backend install-frontend dev-backend dev-frontend test-backend test-frontend security-scan docker-up docker-down

help:
	@echo "Cloud IAM Permission Analyzer - Available Commands"
	@echo "  make install-backend   Install Python dependencies"
	@echo "  make install-frontend  Install Node dependencies"
	@echo "  make dev-backend       Start FastAPI dev server"
	@echo "  make dev-frontend      Start Vite dev server"
	@echo "  make test-backend      Run Pytest suite"
	@echo "  make test-frontend     Run Vitest suite"
	@echo "  make security-scan     Run Bandit, pip-audit, and npm audit"
	@echo "  make docker-up         Build and start Docker Compose stack"
	@echo "  make docker-down       Stop Docker Compose stack"

install-backend:
	cd backend && pip install -r requirements.txt

install-frontend:
	cd frontend && npm ci

dev-backend:
	cd backend && uvicorn app.main:app --reload --port 8000

dev-frontend:
	cd frontend && npm run dev

test-backend:
	cd backend && pytest -v --cov=app

test-frontend:
	cd frontend && npm run test && npm run build

security-scan:
	cd backend && bandit -r app -ll
	cd backend && pip-audit -r requirements.txt || true
	cd frontend && npm audit --audit-level=high || true

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down
