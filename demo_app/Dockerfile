FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY demo_app ./demo_app
RUN useradd --system --uid 10001 app
USER app
EXPOSE 8000
# DEMO_APP_ALLOW_REMOTE is set by docker-compose, inside the isolated network only.
CMD ["python", "-m", "demo_app"]
