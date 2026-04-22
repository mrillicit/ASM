FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget ca-certificates unzip nmap curl \
    && curl -fsSL https://download.docker.com/linux/static/stable/$(uname -m)/docker-27.5.1.tgz \
    | tar xz --strip-components=1 -C /usr/local/bin docker/docker \
    && rm -rf /var/lib/apt/lists/*

# Install dnsx v1.2.1
RUN wget -q https://github.com/projectdiscovery/dnsx/releases/download/v1.2.1/dnsx_1.2.1_linux_amd64.zip \
    -O /tmp/dnsx.zip && \
    cd /tmp && unzip dnsx.zip dnsx && \
    mv dnsx /usr/local/bin/dnsx && \
    chmod +x /usr/local/bin/dnsx && \
    rm /tmp/dnsx.zip

# Install katana v1.5.0 (multi-arch: arm64 + amd64)
RUN ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && \
    wget -q "https://github.com/projectdiscovery/katana/releases/download/v1.5.0/katana_1.5.0_linux_${ARCH}.zip" \
    -O /tmp/katana.zip && \
    cd /tmp && unzip katana.zip katana && \
    mv katana /usr/local/bin/katana && \
    chmod +x /usr/local/bin/katana && \
    rm /tmp/katana.zip

# Install naabu v2.3.7 (multi-arch: arm64 + amd64)
RUN ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && \
    wget -q "https://github.com/projectdiscovery/naabu/releases/download/v2.3.7/naabu_2.3.7_linux_${ARCH}.zip" \
    -O /tmp/naabu.zip && \
    cd /tmp && unzip naabu.zip naabu && \
    mv naabu /usr/local/bin/naabu && \
    chmod +x /usr/local/bin/naabu && \
    rm /tmp/naabu.zip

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

# Install feroxbuster v2.13.1 (multi-arch: arm64 + amd64)
RUN ARCH=$(uname -m) && \
    if [ "$ARCH" = "aarch64" ]; then FNAME="aarch64-linux-feroxbuster"; \
    else FNAME="x86_64-linux-feroxbuster"; fi && \
    wget -q "https://github.com/epi052/feroxbuster/releases/download/v2.13.1/${FNAME}.zip" \
    -O /tmp/feroxbuster.zip && \
    cd /tmp && unzip feroxbuster.zip feroxbuster && \
    mv feroxbuster /usr/local/bin/feroxbuster && \
    chmod +x /usr/local/bin/feroxbuster && \
    rm /tmp/feroxbuster.zip

# Install dirb wordlists for feroxbuster content discovery
RUN apt-get update && apt-get install -y --no-install-recommends dirb && rm -rf /var/lib/apt/lists/*

# Install golang for assetfinder + subjack (Sprint 3 T1 binaries)
RUN apt-get update && apt-get install -y --no-install-recommends golang-go && rm -rf /var/lib/apt/lists/*

# Install assetfinder v0.1.1
RUN go install github.com/tomnomnom/assetfinder@v0.1.1 && \
    mv /root/go/bin/assetfinder /usr/local/bin/assetfinder

# Install subjack (no semver tags, use latest)
RUN go install github.com/haccer/subjack@latest && \
    mv /root/go/bin/subjack /usr/local/bin/subjack

# Install snallygaster (Python tool)
RUN pip3 install snallygaster --break-system-packages

# Install cloudscraper (Sprint 6 — CloudFlare origin IP discovery)
RUN pip3 install cloudscraper==1.2.71 --break-system-packages
COPY worker/cloudscraper-origin.py /usr/local/bin/cloudscraper-origin
RUN chmod +x /usr/local/bin/cloudscraper-origin

# Install altdns (Sprint 6 — permutation stage)
RUN wget -q https://github.com/infosec-au/altdns/archive/refs/heads/master.tar.gz \
         -O /tmp/altdns.tar.gz && \
    pip3 install /tmp/altdns.tar.gz --break-system-packages && \
    rm /tmp/altdns.tar.gz


# altdns wordlist
RUN mkdir -p /usr/share/wordlists && \
    wget -q https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt \
         -O /usr/share/wordlists/altdns-words.txt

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
COPY alembic.ini .
COPY migrations/ ./migrations

CMD ["uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000"]
