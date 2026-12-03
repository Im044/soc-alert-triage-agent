FROM python:3.12-slim
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser

COPY src ./src
COPY samples ./samples
USER appuser

ENTRYPOINT ["python", "-m", "src.cli"]
CMD ["--input", "samples/sample_alerts.jsonl"]
