FROM python:3.12-slim
# supercronic is a cron runner made for containers: same crontab syntax, keeps the environment
ADD --chmod=755 https://github.com/aptible/supercronic/releases/download/v0.2.33/supercronic-linux-amd64 /usr/local/bin/supercronic
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY installguard installguard
COPY cron-entry.sh .
ENV PYTHONUNBUFFERED=1
