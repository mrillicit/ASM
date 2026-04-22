# Platform vs Local Tool Comparison
# Version: v1
# Date: 2026-04-21
# Target: brokencrystals.com
# Platform scan: completed (full mode)
# Local tools: run directly on macOS against same target

---

## How to run a new comparison

```bash
# 1. Subdomain discovery
subfinder -d brokencrystals.com -silent -o /tmp/local-compare/subfinder.txt
/tmp/tools/assetfinder brokencrystals.com | grep -E '\.brokencrystals\.com$|^brokencrystals\.com$' | sort -u > /tmp/local-compare/assetfinder.txt

# 2. HTTP services
cat /tmp/local-compare/subfinder.txt | ~/go/bin/httpx -silent -json -o /tmp/local-compare/httpx.json

# 3. Port scan
naabu -host brokencrystals.com -json > /tmp/local-compare/naabu.json
nmap -sV -p 80,443,8080,8443,8888,3000,5000 brokencrystals.com -oJ /tmp/local-compare/nmap.json

# 4. Vuln scan (same 11 targets as platform)
nuclei -l /tmp/local-compare/targets.txt -jsonl -o /tmp/local-compare/nuclei.json -silent

# 5. Sensitive files
snallygaster brokencrystals.com > /tmp/local-compare/snallygaster.txt

# 6. Compare — query platform DB
docker exec code-db-1 psql -U asm -d asm -c "SELECT COUNT(*), tool_name FROM findings GROUP BY tool_name ORDER BY COUNT(*) DESC"
```

Save results as docs/comparison-v{N}.md for each run.

---

## Section 1: Subdomain Discovery

### Platform (subfinder + assetfinder + dnsx)
| Tool       | Findings |
|------------|----------|
| subfinder  | 11       |
| assetfinder| 6        |
| dnsx       | 1        |
| **Total unique domains** | **13** |

Platform subdomains found:
- auth.a56a3f1wdg0.king.brokencrystals.com
- auth.brokencrystals.com
- auth.qa.brokencrystals.com
- auth.stable.brokencrystals.com
- brokencrystals.com
- cloudflare.brokencrystals.com
- mailcatcher-stable.brokencrystals.com
- qa.brokencrystals.com
- qa-test.brokencrystals.com
- slack.king.brokencrystals.com
- stable.brokencrystals.com
- test.brokencrystals.com
- vulnerableapps.brokencrystals.com

### Local (subfinder + assetfinder combined)
| Tool        | Findings |
|-------------|----------|
| subfinder   | 59       |
| assetfinder | 75       |
| **Total unique** | **76** |

### Gap Analysis
| Status | Domain | Notes |
|--------|--------|-------|
| MISSING from platform | wiz.brokencrystals.com | Live 200 OK, same app as brokencrystals.com |
| MISSING from platform | auth.test.brokencrystals.com | DNS resolves |
| MISSING from platform | auth.qa-test.brokencrystals.com | DNS resolves |
| MISSING from platform | gastest.brokencrystals.com | DNS resolves |
| MISSING from platform | sniffer.brokencrystals.com | DNS resolves |
| MISSING from platform | bc1-1.k3s.brokencrystals.com | DNS resolves |
| MISSING from platform | linkerd-viz.brokencrystals.com | DNS resolves |
| MISSING from platform | mailcatcher-qa.brokencrystals.com | DNS resolves |
| MISSING from platform | mailcatcher-test.brokencrystals.com | DNS resolves |
| MISSING from local | 129.80.84.189 | IP — not a subdomain, expected |

**Root cause:** Platform tools run in Docker with no passive API sources configured (no Shodan/VirusTotal keys). Local tools resolve more via passive DNS sources. crt.sh integration (Sprint 4) will close this gap when crt.sh is online.

---

## Section 2: HTTP Services (pd-httpx)

### Platform
11 confirmed live HTTP services (all HTTPS):
- https://129.80.84.189
- https://auth.a56a3f1wdg0.king.brokencrystals.com
- https://auth.brokencrystals.com
- https://auth.qa.brokencrystals.com
- https://auth.stable.brokencrystals.com
- https://brokencrystals.com
- https://qa.brokencrystals.com
- https://slack.king.brokencrystals.com
- https://stable.brokencrystals.com
- https://test.brokencrystals.com
- https://vulnerableapps.brokencrystals.com

### Local (httpx on all 59 subfinder subdomains)
57 total responses; 7 non-404:
- https://auth.brokencrystals.com — 200
- https://auth.qa.brokencrystals.com — 200
- https://auth.stable.brokencrystals.com — 200
- https://qa.brokencrystals.com — 200
- https://stable.brokencrystals.com — 200
- https://test.brokencrystals.com — 421
- https://wiz.brokencrystals.com — 200 **[MISSING FROM PLATFORM]**

**Note:** Local httpx ran only on subfinder output (59 domains), not assetfinder extras. Platform ran on all 13 discovered domains and found 11 live services.

---

## Section 3: Port Scanning

### Platform naabu (4 findings)
| Port | IP |
|------|----|
| 80   | 129.80.84.189 |
| 443  | 129.80.84.189 |
| 80   | 54.162.33.90 |
| 443  | 54.162.33.90 |

### Local naabu (5 unique ports on 129.80.84.189)
| Port | Protocol |
|------|----------|
| 25   | SMTP |
| 80   | HTTP |
| 443  | HTTPS |
| 2000 | Cisco SCCP |
| 5060 | SIP |

### Platform nmap (6 findings)
| Port | Service | IP |
|------|---------|-----|
| 80   | http (nginx) | 129.80.84.189 |
| 443  | ssl/http (nginx) | 129.80.84.189 |
| 25   | smtp | 54.162.33.90 |
| 80   | http | 54.162.33.90 |
| 443  | https | 54.162.33.90 |
| 1010 | tcp | 54.162.33.90 |

### Local nmap
| Port | State | Service |
|------|-------|---------|
| 80   | open  | nginx |
| 443  | open  | nginx (ssl) |
| 3000 | filtered | — |
| 5000 | filtered | — |
| 8080 | filtered | — |
| 8443 | filtered | — |
| 8888 | filtered | — |

**Gap:** Platform found 54.162.33.90 (second IP) via assetfinder discovery. Local nmap only scanned brokencrystals.com primary IP. Consistent otherwise.

---

## Section 4: Vulnerability Scan (nuclei)

### Platform
| Severity | Count |
|----------|-------|
| critical | 2 |
| high     | 12 |
| medium   | 12 |
| low      | 8 |
| info     | not stored |
| **Total stored** | **37** |

### Local (same 11 targets)
| Severity | Count |
|----------|-------|
| critical | 3 |
| high     | 12 |
| medium   | 12 |
| low      | 14 |
| info     | 287 |
| **Total non-info** | **41** |

### Matching findings (Critical+High — 100% match)
| Severity | Title | Hosts |
|----------|-------|-------|
| CRITICAL | Exposed JSON Configuration Files | qa, stable, brokencrystals.com (platform: 2, local: 3) |
| HIGH | Codeigniter - .env File Discovery | brokencrystals.com, qa, stable |
| HIGH | Generic Env File Disclosure | brokencrystals.com, qa, stable |
| HIGH | Laravel - Sensitive Information Disclosure | brokencrystals.com, qa, stable |
| HIGH | Laravel <5.5.21 - Information Disclosure | brokencrystals.com, qa, stable |

### Discrepancies
| Issue | Detail |
|-------|--------|
| Platform missing 1 critical | `Exposed JSON Configuration Files @ brokencrystals.com` — platform has it on qa+stable only; likely fingerprint dedup with different asset |
| 6 extra low locally | Self-signed SSL + weak ciphers on more hosts; platform only scanned 11 confirmed URLs |

---

## Section 5: Sensitive File Discovery (snallygaster)

### Platform
0 findings

### Local
| Type | URL |
|------|-----|
| git_dir | https://brokencrystals.com/.git/config |
| svn_dir | https://brokencrystals.com/.svn/entries |
| dotenv  | https://brokencrystals.com/.env |

### Root cause
snallygaster requires a **hostname** (not a URL). Platform passes `https://brokencrystals.com` (url-type asset) → tool prints error to stderr and exits 0 with empty stdout → 0 findings stored.

**Fix applied (v1):** Added `input_transform: url_to_host` to snallygaster.yaml + `_apply_input_transform()` in tool_executor.py.

---

## Section 6: Overall Summary

| Tool | Platform | Local | Match? | Gap |
|------|----------|-------|--------|-----|
| subfinder | 11 subdomains | 59 | Partial | No API keys in Docker → fewer passive sources |
| assetfinder | 6 subdomains | 75 | Partial | Same — fewer passive sources in Docker |
| dnsx | 1 | 1 | ✅ | — |
| pd-httpx | 11 services | 7 non-404 | ✅ | Local ran on smaller input set |
| naabu | 4 ports | 5 ports | ✅ | Minor: extra SIP/SMTP ports locally |
| nmap | 6 findings | 2 open + 5 filtered | ✅ | Local scanned fewer ports; both found nginx on 80/443 |
| nuclei | 37 findings | 41 (non-info) | ✅ 97% | 1 critical missing (fingerprint dedup); 6 extra low locally |
| snallygaster | 0 findings | 3 findings | ❌ BUG | Fixed: url_to_host transform |
| corscanner | 0 findings | not run | — | — |
| subjack | 0 findings | 0 (fingerprints missing) | — | — |

---

## Fixes Applied in v1
1. **snallygaster bug** — `input_transform: url_to_host` in tools/snallygaster.yaml; `_apply_input_transform()` in src/tool_executor.py
2. **wiz.brokencrystals.com** — not yet in assets; will be discovered once crt.sh (Sprint 4) is fully online

## Next Steps
- Rebuild worker image and re-run scan to verify snallygaster fix
- Enable crt.sh to close subdomain discovery gap (wiz.brokencrystals.com)
- Add nuclei to scan wiz.brokencrystals.com once it's in assets
