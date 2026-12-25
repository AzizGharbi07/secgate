# Intentionally insecure sample Dockerfile for local `docker compose up` demo.
FROM python:latest
ENV SERVICE_API_SECRET=DemoOnlyLocalSecret_9xKm2PqR7vLn
ADD https://example.invalid/bootstrap.sh /tmp/bootstrap.sh
RUN chmod 777 /tmp/bootstrap.sh
USER root
