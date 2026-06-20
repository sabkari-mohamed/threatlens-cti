# ThreatLens — slim, non-root container image.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="ThreatLens" \
      org.opencontainers.image.description="CTI IOC enrichment, scoring, ATT&CK mapping & reports" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Install deps first for better layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App source.
COPY . .

# Train the bundled ML model at build time so the image is ready to use.
RUN python threatlens.py --train

# Run as a non-root user.
RUN useradd --create-home --uid 10001 analyst && chown -R analyst:analyst /app
USER analyst

ENTRYPOINT ["python", "threatlens.py"]
CMD ["--help"]
