FROM python:3.13-slim-trixie AS api
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client-17 ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir 'psycopg[binary]==3.2.13' 'maxminddb==3.1.1' 'py-ip2region==3.0.6'
WORKDIR /app
COPY audit/ ./audit/
COPY controller.py backup_status.py ./
RUN install -d -m 700 -o 10001 -g 10001 /scratch
USER 10001:10001
CMD ["python", "-B", "-u", "controller.py", "--bind", "0.0.0.0"]
