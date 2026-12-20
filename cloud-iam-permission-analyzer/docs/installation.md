# Installation Guide

## Prerequisites
- Python 3.12+
- Node.js 20+ and npm
- PostgreSQL 16+ (for production; SQLite is supported for local dev and automated tests)
- Docker & Docker Compose (for containerized deployment)

## Local Setup
1. Run `bash scripts/setup.sh` (or follow README instructions for Windows PowerShell).
2. Run database migrations (PostgreSQL):
   ```bash
   cd backend
   alembic upgrade head
   python -m app.seed
   ```
3. Start backend and frontend dev servers.
