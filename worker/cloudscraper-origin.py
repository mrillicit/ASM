#!/usr/bin/env python3
"""
cloudscraper-origin: Attempt to discover the origin IP behind a CloudFlare-protected domain.

Usage: cloudscraper-origin <domain>

Outputs one JSON object per line:
  {"value": "<ip_or_domain>", "type": "ip"|"domain", "source": "<method>"}

Strategy:
  1. Fetch the domain via cloudscraper (bypasses CF JS challenge) — record resolved IP
  2. Check common non-proxied subdomains (direct., mail., ftp., cpanel., webmail.)
  3. Output any IPs found that are NOT Cloudflare ranges
"""
import ipaddress
import json
import socket
import sys

try:
    import cloudscraper
except ImportError:
    sys.stderr.write("cloudscraper not installed\n")
    sys.exit(1)

# Cloudflare IP ranges (IPv4) — skip any IP in these to avoid false positives
CF_RANGES = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]

def is_cloudflare(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in ipaddress.ip_network(r) for r in CF_RANGES)
    except ValueError:
        return False


def resolve(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def emit(value: str, source: str):
    print(json.dumps({"value": value, "type": "ip", "source": source}), flush=True)


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: cloudscraper-origin <domain>\n")
        sys.exit(1)

    domain = sys.argv[1].strip()
    # Strip scheme if passed as URL
    if "://" in domain:
        domain = domain.split("://", 1)[1].split("/")[0]

    found = set()

    # Strategy 1: direct DNS resolution
    ip = resolve(domain)
    if ip and not is_cloudflare(ip):
        found.add(ip)
        emit(ip, "direct_dns")

    # Strategy 2: cloudscraper HTTP fetch — get actual server IP from socket
    try:
        scraper = cloudscraper.create_scraper(browser={"browser": "chrome", "platform": "windows"})
        resp = scraper.get(f"https://{domain}", timeout=15, allow_redirects=True)
        # Extract IP from the underlying socket (may differ from DNS if CDN)
        # cloudscraper doesn't expose socket directly — use server headers as hint
        server_ip = resp.raw._connection.sock.getpeername()[0] if hasattr(resp.raw, '_connection') and resp.raw._connection else None
        if server_ip and not is_cloudflare(server_ip) and server_ip not in found:
            found.add(server_ip)
            emit(server_ip, "cloudscraper_socket")
        # Check for origin-revealing headers
        for hdr in ("X-Origin-IP", "X-Real-IP", "X-Forwarded-For", "CF-Connecting-IP", "True-Client-IP"):
            val = resp.headers.get(hdr, "").split(",")[0].strip()
            if val and not is_cloudflare(val) and val not in found:
                try:
                    ipaddress.ip_address(val)
                    found.add(val)
                    emit(val, f"header_{hdr}")
                except ValueError:
                    pass
    except Exception as e:
        sys.stderr.write(f"cloudscraper fetch failed: {e}\n")

    # Strategy 3: common non-proxied subdomains
    probe_subs = ["direct", "mail", "ftp", "cpanel", "webmail", "smtp", "pop", "imap"]
    for sub in probe_subs:
        host = f"{sub}.{domain}"
        ip = resolve(host)
        if ip and not is_cloudflare(ip) and ip not in found:
            found.add(ip)
            emit(ip, f"subdomain_{sub}")

    if not found:
        sys.stderr.write(f"No non-Cloudflare origin found for {domain}\n")
        sys.exit(0)


if __name__ == "__main__":
    main()
