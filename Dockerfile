FROM python:3.10.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY pyproject.toml requirements.txt README.md SUBMISSION.md ./
COPY src/ ./src/
COPY tests/ ./tests/

CMD ["python", "-m", "src.cli", "--calls", "10000", "--shards", "8"]
