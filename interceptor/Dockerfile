FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY common ./common
COPY detection ./detection
COPY response ./response
COPY interceptor ./interceptor
RUN useradd --system --uid 10001 app && mkdir /data && chown app /data
USER app
EXPOSE 8080
CMD ["python", "-m", "interceptor"]
