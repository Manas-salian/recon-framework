#!/usr/bin/env bash
# ============================================================================
# recon.sh — Streaming Recon Pipeline with SQLite Ingestion
# ============================================================================
# Pipeline: subfinder → dnsx → httpx → naabu → SQLite
#
# Usage:
#   ./recon.sh -d <domain> [options]
#
# Options:
#   -d   <domain>      Target domain (required)
#   -o   <dir>         Output directory       (default: ./output)
#   -db  <path>        SQLite database path    (default: ./db/recon.db)
#   --stream           Use streaming/piped mode instead of sequential
#   --ingest-only      Skip scanning, just ingest existing output files
#   -st  <n>           subfinder threads       (default: 50)
#   -dt  <n>           dnsx threads            (default: 200)
#   -ht  <n>           httpx threads           (default: 100)
#   -nr  <n>           naabu scan rate         (default: 1000)
#   -h, --help         Show this help
# ============================================================================

set -euo pipefail

# ── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ── Logging helpers ──────────────────────────────────────────────────────────
info()  { echo -e "${GREEN}[+]${RESET} $*"; }
warn()  { echo -e "${YELLOW}[!]${RESET} $*"; }
err()   { echo -e "${RED}[-]${RESET} $*" >&2; }
banner() {
    echo -e "${CYAN}${BOLD}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║              RECON FRAMEWORK — Pipeline + SQLite            ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${RESET}"
}

# ── Defaults ─────────────────────────────────────────────────────────────────
DOMAIN=""
OUTPUT_DIR="./output"
DB_PATH="./db/recon.db"
STREAM_MODE=false
INGEST_ONLY=false
SUBFINDER_THREADS=50
DNSX_THREADS=200
HTTPX_THREADS=100
NAABU_RATE=1000

# ── Usage ────────────────────────────────────────────────────────────────────
usage() {
    sed -n '/^# Usage:/,/^# ====/p' "$0" | grep -v '^# ====' | sed 's/^# //'
    exit 0
}

# ── Argument Parsing ─────────────────────────────────────────────────────────
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d)       DOMAIN="$2";            shift 2 ;;
            -o)       OUTPUT_DIR="$2";         shift 2 ;;
            -db)      DB_PATH="$2";            shift 2 ;;
            --stream)       STREAM_MODE=true;  shift   ;;
            --ingest-only)  INGEST_ONLY=true;  shift   ;;
            -st)      SUBFINDER_THREADS="$2";  shift 2 ;;
            -dt)      DNSX_THREADS="$2";       shift 2 ;;
            -ht)      HTTPX_THREADS="$2";      shift 2 ;;
            -nr)      NAABU_RATE="$2";         shift 2 ;;
            -h|--help) usage ;;
            *)
                err "Unknown option: $1"
                usage
                ;;
        esac
    done

    if [[ -z "$DOMAIN" ]]; then
        err "Target domain is required (-d <domain>)"
        exit 1
    fi
}

# ── Dependency Check ─────────────────────────────────────────────────────────
REQUIRED_TOOLS=(subfinder dnsx httpx naabu jq sqlite3)

check_deps() {
    local missing=()
    for tool in "${REQUIRED_TOOLS[@]}"; do
        if ! command -v "$tool" &>/dev/null; then
            missing+=("$tool")
        fi
    done

    if [[ ${#missing[@]} -gt 0 ]]; then
        err "Missing required tools: ${missing[*]}"
        err "Install them before running this script."
        exit 1
    fi
}

# ── SQLite Initialization ────────────────────────────────────────────────────
init_db() {
    local db_dir
    db_dir="$(dirname "$DB_PATH")"
    mkdir -p "$db_dir"

    info "Initializing database at ${DB_PATH}"

    sqlite3 "$DB_PATH" <<'SQL'
-- Performance pragmas
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

-- Targets
CREATE TABLE IF NOT EXISTS targets (
    id         INTEGER PRIMARY KEY,
    domain     TEXT UNIQUE NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Subdomains
CREATE TABLE IF NOT EXISTS subdomains (
    id            INTEGER PRIMARY KEY,
    target_id     INTEGER NOT NULL,
    subdomain     TEXT UNIQUE NOT NULL,
    discovered_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (target_id) REFERENCES targets(id)
);

-- DNS Records
CREATE TABLE IF NOT EXISTS dns_records (
    id            INTEGER PRIMARY KEY,
    subdomain_id  INTEGER NOT NULL,
    record_type   TEXT NOT NULL,
    value         TEXT NOT NULL,
    ttl           INTEGER,
    FOREIGN KEY (subdomain_id) REFERENCES subdomains(id)
);

-- HTTP Services
CREATE TABLE IF NOT EXISTS http_services (
    id            INTEGER PRIMARY KEY,
    subdomain_id  INTEGER NOT NULL,
    url           TEXT,
    status_code   INTEGER,
    title         TEXT,
    tech          TEXT,
    FOREIGN KEY (subdomain_id) REFERENCES subdomains(id)
);

-- Open Ports
CREATE TABLE IF NOT EXISTS open_ports (
    id            INTEGER PRIMARY KEY,
    subdomain_id  INTEGER NOT NULL,
    port          INTEGER NOT NULL,
    FOREIGN KEY (subdomain_id) REFERENCES subdomains(id)
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_subdomain      ON subdomains(subdomain);
CREATE INDEX IF NOT EXISTS idx_dns_subdomain   ON dns_records(subdomain_id);
CREATE INDEX IF NOT EXISTS idx_ports_port      ON open_ports(port);
CREATE INDEX IF NOT EXISTS idx_http_subdomain  ON http_services(subdomain_id);
CREATE INDEX IF NOT EXISTS idx_ports_subdomain ON open_ports(subdomain_id);
SQL

    info "Database initialized"
}

# ── Insert Target ────────────────────────────────────────────────────────────
insert_target() {
    info "Inserting target: ${DOMAIN}"
    sqlite3 "$DB_PATH" "INSERT OR IGNORE INTO targets (domain) VALUES ('${DOMAIN}');"
}

# ── Get target ID ────────────────────────────────────────────────────────────
get_target_id() {
    sqlite3 "$DB_PATH" "SELECT id FROM targets WHERE domain = '${DOMAIN}';"
}

# ── Get or create subdomain ID ───────────────────────────────────────────────
get_subdomain_id() {
    local sub="$1"
    local target_id="$2"
    # Insert if not exists, then return id
    sqlite3 "$DB_PATH" "INSERT OR IGNORE INTO subdomains (target_id, subdomain) VALUES (${target_id}, '${sub}');"
    sqlite3 "$DB_PATH" "SELECT id FROM subdomains WHERE subdomain = '${sub}';"
}

# ── Tool Runners ─────────────────────────────────────────────────────────────

run_subfinder() {
    info "Running subfinder on ${DOMAIN} (threads: ${SUBFINDER_THREADS})"
    subfinder -d "$DOMAIN" -silent -t "$SUBFINDER_THREADS" | tee "${OUTPUT_DIR}/subdomains.txt"
    local count
    count=$(wc -l < "${OUTPUT_DIR}/subdomains.txt" | tr -d ' ')
    info "subfinder found ${count} subdomains"
}

run_dnsx() {
    info "Running dnsx (threads: ${DNSX_THREADS})"
    dnsx -l "${OUTPUT_DIR}/subdomains.txt" -json -t "$DNSX_THREADS" \
        -a -aaaa -cname -mx -ns -txt \
        | tee "${OUTPUT_DIR}/dns.json"
    info "dnsx completed"
}

run_httpx() {
    info "Running httpx (threads: ${HTTPX_THREADS})"
    httpx -l "${OUTPUT_DIR}/subdomains.txt" -json -threads "$HTTPX_THREADS" \
        -status-code -title -tech-detect \
        | tee "${OUTPUT_DIR}/http.json"
    info "httpx completed"
}

run_naabu() {
    info "Running naabu (rate: ${NAABU_RATE})"
    naabu -l "${OUTPUT_DIR}/subdomains.txt" -json -rate "$NAABU_RATE" \
        | tee "${OUTPUT_DIR}/ports.json"
    info "naabu completed"
}

# ── Streaming Pipeline ───────────────────────────────────────────────────────
run_stream_pipeline() {
    info "Running streaming pipeline: subfinder → dnsx → httpx"

    subfinder -d "$DOMAIN" -silent -t "$SUBFINDER_THREADS" \
        | tee "${OUTPUT_DIR}/subdomains.txt" \
        | dnsx -json -t "$DNSX_THREADS" -a -aaaa -cname -mx -ns -txt \
        | tee "${OUTPUT_DIR}/dns.json" \
        | jq -r '.host // empty' \
        | httpx -json -threads "$HTTPX_THREADS" -status-code -title -tech-detect \
        | tee "${OUTPUT_DIR}/http.json"

    info "Streaming pipeline completed"

    # naabu runs separately — needs the resolved host list
    info "Running naabu separately (rate: ${NAABU_RATE})"
    naabu -l "${OUTPUT_DIR}/subdomains.txt" -json -rate "$NAABU_RATE" \
        | tee "${OUTPUT_DIR}/ports.json"
    info "naabu completed"
}

# ── Ingestion Functions ──────────────────────────────────────────────────────

ingest_subdomains() {
    local target_id="$1"
    local file="${OUTPUT_DIR}/subdomains.txt"

    if [[ ! -s "$file" ]]; then
        warn "No subdomains file found, skipping ingestion"
        return
    fi

    info "Ingesting subdomains into database..."
    local count=0

    while IFS= read -r sub; do
        [[ -z "$sub" ]] && continue
        # Sanitize: remove whitespace, lowercase
        sub="$(echo "$sub" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
        sqlite3 "$DB_PATH" "INSERT OR IGNORE INTO subdomains (target_id, subdomain) VALUES (${target_id}, '${sub}');"
        count=$((count + 1))
    done < "$file"

    info "Ingested ${count} subdomains"
}

ingest_dns() {
    local target_id="$1"
    local file="${OUTPUT_DIR}/dns.json"

    if [[ ! -s "$file" ]]; then
        warn "No DNS results found, skipping ingestion"
        return
    fi

    info "Ingesting DNS records into database..."
    local count=0

    while IFS= read -r line; do
        [[ -z "$line" ]] && continue

        local host
        host="$(echo "$line" | jq -r '.host // empty')"
        [[ -z "$host" ]] && continue

        # Ensure subdomain exists
        local sub_id
        sub_id="$(get_subdomain_id "$host" "$target_id")"
        [[ -z "$sub_id" ]] && continue

        local ttl
        ttl="$(echo "$line" | jq -r '.ttl // "null"')"

        # A records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'A', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.a[]? // empty')

        # AAAA records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'AAAA', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.aaaa[]? // empty')

        # CNAME records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'CNAME', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.cname[]? // empty')

        # MX records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'MX', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.mx[]? // empty')

        # NS records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'NS', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.ns[]? // empty')

        # TXT records
        while IFS= read -r val; do
            [[ -z "$val" || "$val" == "null" ]] && continue
            # Escape single quotes for SQLite
            val="${val//\'/\'\'}"
            sqlite3 "$DB_PATH" "INSERT INTO dns_records (subdomain_id, record_type, value, ttl) VALUES (${sub_id}, 'TXT', '${val}', ${ttl});"
            count=$((count + 1))
        done < <(echo "$line" | jq -r '.txt[]? // empty')

    done < "$file"

    info "Ingested ${count} DNS records"
}

ingest_http() {
    local target_id="$1"
    local file="${OUTPUT_DIR}/http.json"

    if [[ ! -s "$file" ]]; then
        warn "No HTTP results found, skipping ingestion"
        return
    fi

    info "Ingesting HTTP services into database..."
    local count=0

    while IFS= read -r line; do
        [[ -z "$line" ]] && continue

        # Extract the host from the URL or input field
        local host url status_code title tech
        host="$(echo "$line" | jq -r '.input // .host // empty')"
        url="$(echo "$line" | jq -r '.url // empty')"
        status_code="$(echo "$line" | jq -r '.status_code // "null"')"
        title="$(echo "$line" | jq -r '.title // empty')"
        tech="$(echo "$line" | jq -r '(.tech // []) | join(", ")')"

        [[ -z "$host" ]] && continue

        # Ensure subdomain exists
        local sub_id
        sub_id="$(get_subdomain_id "$host" "$target_id")"
        [[ -z "$sub_id" ]] && continue

        # Escape single quotes
        title="${title//\'/\'\'}"
        url="${url//\'/\'\'}"
        tech="${tech//\'/\'\'}"

        sqlite3 "$DB_PATH" "INSERT INTO http_services (subdomain_id, url, status_code, title, tech) VALUES (${sub_id}, '${url}', ${status_code}, '${title}', '${tech}');"
        count=$((count + 1))

    done < "$file"

    info "Ingested ${count} HTTP services"
}

ingest_ports() {
    local target_id="$1"
    local file="${OUTPUT_DIR}/ports.json"

    if [[ ! -s "$file" ]]; then
        warn "No port scan results found, skipping ingestion"
        return
    fi

    info "Ingesting open ports into database..."
    local count=0

    while IFS= read -r line; do
        [[ -z "$line" ]] && continue

        local host port ip
        host="$(echo "$line" | jq -r '.host // empty')"
        ip="$(echo "$line" | jq -r '.ip // empty')"
        port="$(echo "$line" | jq -r '.port // empty')"

        [[ -z "$port" ]] && continue

        # Try to match by host first, then by IP via dns_records
        local sub_id=""
        if [[ -n "$host" ]]; then
            sub_id="$(get_subdomain_id "$host" "$target_id")"
        fi

        # If no host match, try to find subdomain by IP in dns_records
        if [[ -z "$sub_id" && -n "$ip" ]]; then
            sub_id="$(sqlite3 "$DB_PATH" "SELECT subdomain_id FROM dns_records WHERE value = '${ip}' LIMIT 1;")"
        fi

        [[ -z "$sub_id" ]] && continue

        sqlite3 "$DB_PATH" "INSERT OR IGNORE INTO open_ports (subdomain_id, port) VALUES (${sub_id}, ${port});"
        count=$((count + 1))

    done < "$file"

    info "Ingested ${count} open ports"
}

# ── Summary Report ───────────────────────────────────────────────────────────
print_summary() {
    echo ""
    echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════════╗${RESET}"
    echo -e "${CYAN}${BOLD}║                    RECON SUMMARY                            ║${RESET}"
    echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════════╝${RESET}"
    echo ""
    echo -e "  ${BOLD}Target:${RESET}             ${DOMAIN}"

    local sub_count dns_count http_count port_count
    sub_count="$(sqlite3 "$DB_PATH"  "SELECT COUNT(*) FROM subdomains  WHERE target_id = (SELECT id FROM targets WHERE domain = '${DOMAIN}');")"
    dns_count="$(sqlite3 "$DB_PATH"  "SELECT COUNT(*) FROM dns_records  dr JOIN subdomains s ON dr.subdomain_id = s.id WHERE s.target_id = (SELECT id FROM targets WHERE domain = '${DOMAIN}');")"
    http_count="$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM http_services hs JOIN subdomains s ON hs.subdomain_id = s.id WHERE s.target_id = (SELECT id FROM targets WHERE domain = '${DOMAIN}');")"
    port_count="$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM open_ports   op JOIN subdomains s ON op.subdomain_id = s.id WHERE s.target_id = (SELECT id FROM targets WHERE domain = '${DOMAIN}');")"

    echo -e "  ${BOLD}Subdomains found:${RESET}   ${sub_count}"
    echo -e "  ${BOLD}DNS records:${RESET}        ${dns_count}"
    echo -e "  ${BOLD}Live HTTP services:${RESET} ${http_count}"
    echo -e "  ${BOLD}Open ports:${RESET}         ${port_count}"
    echo ""

    # Cross-join: live subdomains with open ports
    local cross_results
    cross_results="$(sqlite3 -header -column "$DB_PATH" \
        "SELECT s.subdomain, h.status_code, h.title, p.port
         FROM subdomains s
         JOIN http_services h ON s.id = h.subdomain_id
         JOIN open_ports p    ON s.id = p.subdomain_id
         WHERE s.target_id = (SELECT id FROM targets WHERE domain = '${DOMAIN}')
         LIMIT 20;"
    )"

    if [[ -n "$cross_results" ]]; then
        echo -e "  ${BOLD}Live subdomains with open ports (top 20):${RESET}"
        echo ""
        echo "$cross_results" | sed 's/^/    /'
        echo ""
    fi

    echo -e "  ${BOLD}Database:${RESET} ${DB_PATH}"
    echo -e "  ${BOLD}Output:${RESET}   ${OUTPUT_DIR}/"
    echo ""
}

# ── Main ─────────────────────────────────────────────────────────────────────
main() {
    banner
    parse_args "$@"
    check_deps

    mkdir -p "$OUTPUT_DIR"

    # Database setup
    init_db
    insert_target
    local target_id
    target_id="$(get_target_id)"

    info "Target ID: ${target_id} | Domain: ${DOMAIN}"
    echo ""

    # ── Run tools ────────────────────────────────────────────────────────
    if [[ "$INGEST_ONLY" == true ]]; then
        info "Mode: INGEST-ONLY (skipping scans, using existing output files)"
    elif [[ "$STREAM_MODE" == true ]]; then
        info "Mode: STREAMING"
        echo ""
        run_stream_pipeline
    else
        info "Mode: SEQUENTIAL"
        echo ""
        run_subfinder
        echo ""
        run_dnsx
        echo ""
        run_httpx
        echo ""
        run_naabu
    fi

    echo ""
    info "All scans complete — starting ingestion"
    echo ""

    # ── Ingest results ───────────────────────────────────────────────────
    ingest_subdomains "$target_id"
    ingest_dns        "$target_id"
    ingest_http       "$target_id"
    ingest_ports      "$target_id"

    # ── Summary ──────────────────────────────────────────────────────────
    print_summary

    info "Done! Query your results: sqlite3 ${DB_PATH}"
}

main "$@"
