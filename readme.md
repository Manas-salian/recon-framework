# Recon Framework — Walkthrough

## What Was Built

A self-contained bash recon framework at `recon/` that chains `subfinder → dnsx → httpx → naabu`, ingests JSON output into SQLite, and prints a summary.

## Directory Layout

```
recon/
├── db/              # SQLite database (created at runtime)
├── output/          # Raw tool outputs per run
└── recon.sh         # Main script (~350 lines)
```

## Key Features

| Feature | Details |
|---|---|
| **Two modes** | Sequential (default) and `--stream` (piped) |
| **SQLite schema** | 5 tables: `targets`, `subdomains`, `dns_records`, `http_services`, `open_ports` |
| **Performance** | WAL mode, `synchronous=NORMAL`, indexes on key columns |
| **DNS ingestion** | Handles A, AAAA, CNAME, MX, NS, TXT records |
| **Port matching** | Matches ports by hostname first, falls back to IP via `dns_records` |
| **Summary report** | Colored table with counts + cross-join of live services ↔ open ports |
| **Concurrency tunables** | `-st`, `-dt`, `-ht`, `-nr` flags |

## Usage

```bash
# Sequential mode (default)
./recon.sh -d example.com

# Streaming mode (faster)
./recon.sh -d example.com --stream

# Custom threads and output
./recon.sh -d example.com -st 100 -dt 300 -ht 200 -nr 2000 -o ./my_output -db ./my.db
```

## Simple HTML Dashboard

A lightweight dashboard is available at `dashboard.html`. It reads from `db/recon.db` and runs SQL in-browser using `sql.js`.

### Start the dashboard

Run from the project root:

```bash
python3 -m http.server 8000
```

Then open:

```text
http://localhost:8000/dashboard.html
```

### What it gives you

- Target selector (pulls domains from `targets` table)
- Ready-to-run useful preset queries
- Custom SQL editor so you can run any query
- Result table with row count and execution time

### Preset queries included

- Summary counts for selected target
- Live subdomains with open ports
- Non-standard ports (not 80/443)
- HTTP errors (`status_code >= 400`)
- Top technologies
- IPs hosting multiple subdomains
- Unique ports and frequency
- Custom query starter

## Verification

- ✅ `bash -n recon.sh` — syntax check passed
- ✅ Directory structure created (`db/`, `output/`)
- ✅ Script is executable (`chmod +x`)
- ⚠️ ShellCheck not installed on system — script follows `set -euo pipefail` best practices

## Post-Run Queries

### Overview & Stats

```sql
-- Full recon summary for a target
SELECT
  (SELECT COUNT(*) FROM subdomains WHERE target_id = t.id) AS subs,
  (SELECT COUNT(*) FROM dns_records dr JOIN subdomains s ON dr.subdomain_id = s.id WHERE s.target_id = t.id) AS dns,
  (SELECT COUNT(*) FROM http_services h JOIN subdomains s ON h.subdomain_id = s.id WHERE s.target_id = t.id) AS http,
  (SELECT COUNT(*) FROM open_ports p JOIN subdomains s ON p.subdomain_id = s.id WHERE s.target_id = t.id) AS ports
FROM targets t WHERE t.domain = 'indiamart.com';

-- Subdomains with NO DNS resolution (possibly stale/dangling)
SELECT s.subdomain FROM subdomains s
LEFT JOIN dns_records dr ON s.id = dr.subdomain_id
WHERE dr.id IS NULL;
```

### Attack Surface

```sql
-- All live subdomains with open ports
SELECT s.subdomain, h.status_code, h.title, p.port
FROM subdomains s
JOIN http_services h ON s.id = h.subdomain_id
JOIN open_ports p ON s.id = p.subdomain_id
ORDER BY s.subdomain, p.port;

-- Non-standard ports (not 80/443) — interesting services
SELECT s.subdomain, p.port
FROM open_ports p
JOIN subdomains s ON p.subdomain_id = s.id
WHERE p.port NOT IN (80, 443)
ORDER BY p.port;

-- High-value targets: HTTP 200 on non-standard ports
SELECT s.subdomain, h.url, h.status_code, h.title, p.port
FROM subdomains s
JOIN http_services h ON s.id = h.subdomain_id
JOIN open_ports p ON s.id = p.subdomain_id
WHERE h.status_code = 200 AND p.port NOT IN (80, 443);

-- Subdomains returning errors (403, 500, 502, etc.)
SELECT s.subdomain, h.url, h.status_code, h.title
FROM http_services h
JOIN subdomains s ON h.subdomain_id = s.id
WHERE h.status_code >= 400
ORDER BY h.status_code;

-- Subdomains with HTTP but no HTTPS (or vice versa)
SELECT s.subdomain,
  MAX(CASE WHEN h.url LIKE 'http://%' THEN 1 ELSE 0 END) AS has_http,
  MAX(CASE WHEN h.url LIKE 'https://%' THEN 1 ELSE 0 END) AS has_https
FROM http_services h
JOIN subdomains s ON h.subdomain_id = s.id
GROUP BY s.subdomain
HAVING has_http != has_https;
```

### Technology & Fingerprinting

```sql
-- Subdomains by tech stack
SELECT s.subdomain, h.tech
FROM subdomains s
JOIN http_services h ON s.id = h.subdomain_id
WHERE h.tech != ''
ORDER BY h.tech;

-- Count subdomains per technology
SELECT h.tech, COUNT(*) AS cnt
FROM http_services h
WHERE h.tech != ''
GROUP BY h.tech ORDER BY cnt DESC;

-- Find specific tech (e.g., WordPress, Nginx, React)
SELECT s.subdomain, h.url, h.tech
FROM http_services h
JOIN subdomains s ON h.subdomain_id = s.id
WHERE h.tech LIKE '%nginx%' COLLATE NOCASE;
```

### DNS Intel

```sql
-- All A records with their IPs (find shared hosting / CDNs)
SELECT s.subdomain, dr.value AS ip
FROM dns_records dr
JOIN subdomains s ON dr.subdomain_id = s.id
WHERE dr.record_type = 'A'
ORDER BY dr.value;

-- IPs hosting multiple subdomains (shared infra)
SELECT dr.value AS ip, COUNT(*) AS sub_count, GROUP_CONCAT(s.subdomain) AS subs
FROM dns_records dr
JOIN subdomains s ON dr.subdomain_id = s.id
WHERE dr.record_type = 'A'
GROUP BY dr.value HAVING sub_count > 1
ORDER BY sub_count DESC;

-- CNAME chains (find CDN / third-party services)
SELECT s.subdomain, dr.value AS cname_target
FROM dns_records dr
JOIN subdomains s ON dr.subdomain_id = s.id
WHERE dr.record_type = 'CNAME';

-- Unique ports across all hosts
SELECT DISTINCT port FROM open_ports ORDER BY port;

-- Port frequency (most common open ports)
SELECT port, COUNT(*) AS cnt
FROM open_ports GROUP BY port ORDER BY cnt DESC;
```

### Data Export

```sql
-- CSV-ready: full asset inventory
.mode csv
.headers on
SELECT s.subdomain, dr.value AS ip, h.url, h.status_code, h.title, h.tech, p.port
FROM subdomains s
LEFT JOIN dns_records dr ON s.id = dr.subdomain_id AND dr.record_type = 'A'
LEFT JOIN http_services h ON s.id = h.subdomain_id
LEFT JOIN open_ports p ON s.id = p.subdomain_id
ORDER BY s.subdomain;
```
