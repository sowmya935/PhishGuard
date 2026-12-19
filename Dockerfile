FROM python:3.12-slim

WORKDIR /app

COPY app.py requirements.txt ./
COPY phishguard ./phishguard
COPY static ./static

ENV HOST=0.0.0.0
ENV PORT=5000
ENV PHISHGUARD_DB_PATH=/app/data/phishguard.db

EXPOSE 5000

CMD ["python", "app.py"]
