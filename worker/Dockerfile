FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget ca-certificates unzip nmap \
    && rm -rf /var/lib/apt/lists/*

# Install subfinder v2.6.3
RUN wget -q https://github.com/projectdiscovery/subfinder/releases/download/v2.6.3/subfinder_2.6.3_linux_amd64.zip \
    -O /tmp/subfinder.zip && \
    cd /tmp && unzip subfinder.zip subfinder && \
    mv subfinder /usr/local/bin/subfinder && \
    chmod +x /usr/local/bin/subfinder && \
    rm /tmp/subfinder.zip

# Install nuclei v3.6.0 + bake templates into image for consistent, offline execution
RUN wget -q https://github.com/projectdiscovery/nuclei/releases/download/v3.6.0/nuclei_3.6.0_linux_amd64.zip \
    -O /tmp/nuclei.zip && \
    cd /tmp && unzip nuclei.zip nuclei && \
    mv nuclei /usr/local/bin/nuclei && \
    chmod +x /usr/local/bin/nuclei && \
    rm /tmp/nuclei.zip

# Download nuclei templates at build time so all worker replicas use the same
# template set and no network access is needed at scan time.
RUN nuclei -update-templates 2>/dev/null || true

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install httpx v1.3.9 AFTER pip, named pd-httpx to avoid collision with the
# Python httpx CLI installed by pip at /usr/local/bin/httpx.
RUN wget -q https://github.com/projectdiscovery/httpx/releases/download/v1.3.9/httpx_1.3.9_linux_amd64.zip \
    -O /tmp/httpx.zip && \
    cd /tmp && unzip httpx.zip httpx && \
    mv httpx /usr/local/bin/pd-httpx && \
    chmod +x /usr/local/bin/pd-httpx && \
    rm /tmp/httpx.zip

COPY src/ ./src
COPY tools/ ./tools

CMD ["uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000"]
