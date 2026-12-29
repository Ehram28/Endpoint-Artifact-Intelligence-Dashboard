# Backend API image for the live demo (Render free tier, see DEPLOY.md).
# Build context is backend/:
#   docker build -t eaid-backend backend/
#   docker run -p 8000:8000 -e DEMO_MODE=true eaid-backend
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY sample_data ./sample_data

# Non-root; /app must stay writable so DEMO_MODE can regenerate the
# binary sample evidence and create the SQLite DB under data/.
RUN useradd --create-home appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# Render injects $PORT; default to 8000 for local docker runs.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
