# One image for the ingestor, the workers, the api and the tools;
# docker-compose.yml picks the command for each service.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY installguard ./installguard

# /data/staging is a named volume shared by the ingestor (read-write) and the
# workers and api (read-only); /data/inbox is the bind-mounted CSV inbox.
RUN mkdir -p /data/staging /data/inbox

CMD ["python", "-m", "installguard.worker"]
