FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/algebrainx/sap-security-scan"
LABEL org.opencontainers.image.licenses="MIT"

# git is used to honour .gitignore when the scanned folder is a repository
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system --add safe.directory '*'

RUN useradd --create-home --uid 10001 app

COPY sapscan.py /app/sapscan.py

WORKDIR /work
USER app
ENTRYPOINT ["python", "/app/sapscan.py"]
