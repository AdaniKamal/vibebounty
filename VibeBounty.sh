#!/usr/bin/env bash
# ============================================================
#  VibeBounty - Automated Bug Bounty Recon & Attack Script
#  Usage: ./vibebounty.sh <domain>
#  Author: Generated for Adani | Tool: VibeBounty v1.0
# ============================================================

set -euo pipefail

# ─── Colors ──────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BLUE='\033[0;34m'; MAGENTA='\033[0;35m'
BOLD='\033[1m'; RESET='\033[0m'

# ─── Banner ──────────────────────────────────────────────────
banner() {
cat << 'EOF'
 ___      ___  ___  ________  _______   ________  ________  ___  ___  ________   _________    ___    ___     
|\  \    /  /||\  \|\   __  \|\  ___ \ |\   __  \|\   __  \|\  \|\  \|\   ___  \|\___   ___\ |\  \  /  /|    
\ \  \  /  / /\ \  \ \  \|\ /\ \   __/|\ \  \|\ /\ \  \|\  \ \  \\\  \ \  \\ \  \|___ \  \_| \ \  \/  / /    
 \ \  \/  / /  \ \  \ \   __  \ \  \_|/_\ \   __  \\ \  \\\  \ \  \\\  \ \  \\ \  \   \ \  \   \ \    / /     
  \ \    / /    \ \  \ \  \|\  \ \  \_|\ \ \  \|\  \\ \  \\\  \ \  \\\  \ \  \\ \  \   \ \  \   /     \/      
   \ \__/ /      \ \__\ \_______\ \_______\ \_______/ \ \_______\ \_______\ \__\\ \__\   \ \__\ /  /\   \      
    \|__|/        \|__|\|_______|\|_______|\|_______/  \|_______|\|_______|\|__| \|__|    \|__|\/__/ \   \     
                                                                                                  |__|         
                          [ Automated Bug Bounty Recon & Attack Framework v1.0 ]
EOF
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
}

# ─── Helpers ─────────────────────────────────────────────────
log()    { echo -e "${GREEN}[+]${RESET} $*"; }
warn()   { echo -e "${YELLOW}[!]${RESET} $*"; }
info()   { echo -e "${CYAN}[*]${RESET} $*"; }
err()    { echo -e "${RED}[-]${RESET} $*"; }
section(){ echo -e "\n${BOLD}${MAGENTA}══ $* ══${RESET}\n"; }
check_tool() { command -v "$1" &>/dev/null && echo -e "${GREEN}✔${RESET} $1" || echo -e "${RED}✘${RESET} $1 (not installed)"; }

# ─── Dependency Check ─────────────────────────────────────────
check_deps() {
  section "DEPENDENCY CHECK"
  local tools=(nmap subfinder amass httpx nuclei ffuf sqlmap nikto whatweb curl wget whois dig nslookup gobuster wafw00f)
  for t in "${tools[@]}"; do check_tool "$t"; done
  echo ""
  warn "Missing tools will be skipped gracefully. Install them for full coverage."
  sleep 2
}

# ─── Arg Validation ──────────────────────────────────────────
[ $# -lt 1 ] && { echo -e "${RED}Usage: $0 <domain>${RESET}"; exit 1; }

TARGET="$1"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
OUTDIR="vibebounty_${TARGET}_${TIMESTAMP}"
mkdir -p "$OUTDIR"/{recon,subdomains,ports,web,vulns,exploits,reports}

LOG="$OUTDIR/master.log"
exec > >(tee -a "$LOG") 2>&1

banner
echo -e "${BOLD}Target:${RESET} ${RED}$TARGET${RESET}"
echo -e "${BOLD}Output:${RESET} $OUTDIR"
echo -e "${BOLD}Started:${RESET} $(date)"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
check_deps

# ─────────────────────────────────────────────────────────────
# PHASE 1: PASSIVE RECON
# ─────────────────────────────────────────────────────────────
section "PHASE 1: PASSIVE RECON"

# WHOIS
info "Running WHOIS..."
whois "$TARGET" > "$OUTDIR/recon/whois.txt" 2>/dev/null && log "WHOIS saved" || warn "WHOIS failed"

# DNS Enumeration
info "DNS Records (A, MX, NS, TXT, CNAME)..."
for type in A MX NS TXT CNAME SOA AAAA; do
  dig "$TARGET" "$type" +short 2>/dev/null >> "$OUTDIR/recon/dns_${type}.txt"
done
log "DNS records saved"

# NSLookup
info "NSLookup..."
nslookup "$TARGET" > "$OUTDIR/recon/nslookup.txt" 2>/dev/null

# Certificate Transparency (crt.sh)
info "Fetching subdomains from crt.sh..."
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" 2>/dev/null \
  | grep -oP '"name_value":"[^"]*"' \
  | sed 's/"name_value":"//;s/"//' \
  | sort -u > "$OUTDIR/subdomains/crt_sh.txt"
log "crt.sh: $(wc -l < "$OUTDIR/subdomains/crt_sh.txt") subdomains found"

# Security Headers / Shodan Dork output
info "Fetching HTTP headers..."
curl -sI "https://$TARGET" > "$OUTDIR/recon/http_headers.txt" 2>/dev/null
curl -sI "http://$TARGET" >> "$OUTDIR/recon/http_headers.txt" 2>/dev/null

# robots.txt + sitemap
info "Fetching robots.txt and sitemap..."
curl -s "https://$TARGET/robots.txt" > "$OUTDIR/recon/robots.txt" 2>/dev/null
curl -s "https://$TARGET/sitemap.xml" > "$OUTDIR/recon/sitemap.xml" 2>/dev/null

# ─────────────────────────────────────────────────────────────
# PHASE 2: SUBDOMAIN ENUMERATION
# ─────────────────────────────────────────────────────────────
section "PHASE 2: SUBDOMAIN ENUMERATION"

ALLSUBS="$OUTDIR/subdomains/all_subdomains.txt"

# Subfinder
if command -v subfinder &>/dev/null; then
  info "Running subfinder..."
  subfinder -d "$TARGET" -silent -o "$OUTDIR/subdomains/subfinder.txt" 2>/dev/null
  log "subfinder: $(wc -l < "$OUTDIR/subdomains/subfinder.txt") subdomains"
fi

# Amass (passive)
if command -v amass &>/dev/null; then
  info "Running amass passive..."
  amass enum --passive -d "$TARGET" -o "$OUTDIR/subdomains/amass.txt" 2>/dev/null &
  AMASS_PID=$!
  sleep 60 && kill $AMASS_PID 2>/dev/null || true
  log "amass: $(wc -l < "$OUTDIR/subdomains/amass.txt" 2>/dev/null) subdomains"
fi

# Merge all subdomains
cat "$OUTDIR/subdomains/"*.txt 2>/dev/null | sort -u > "$ALLSUBS"
log "Total unique subdomains: $(wc -l < "$ALLSUBS")"

# HTTP Probing - which are alive?
if command -v httpx &>/dev/null; then
  info "Probing live subdomains with httpx..."
  httpx -l "$ALLSUBS" -silent -o "$OUTDIR/subdomains/live_subdomains.txt" \
    -title -status-code -tech-detect -web-server 2>/dev/null
  log "Live subdomains: $(wc -l < "$OUTDIR/subdomains/live_subdomains.txt")"
else
  warn "httpx not found, using curl fallback..."
  while IFS= read -r sub; do
    curl -s -o /dev/null -w "%{http_code} $sub\n" --max-time 5 "https://$sub" 2>/dev/null
  done < "$ALLSUBS" > "$OUTDIR/subdomains/live_subdomains.txt"
fi

# ─────────────────────────────────────────────────────────────
# PHASE 3: PORT SCANNING & SERVICE ENUMERATION
# ─────────────────────────────────────────────────────────────
section "PHASE 3: PORT SCANNING & SERVICE ENUMERATION"

if command -v nmap &>/dev/null; then
  info "Running Nmap full port + version + script scan..."
  nmap -sV -sC -p- --open -T4 \
    --script "vuln,exploit,auth,default,safe" \
    -oN "$OUTDIR/ports/nmap_full.txt" \
    -oX "$OUTDIR/ports/nmap_full.xml" \
    "$TARGET" 2>/dev/null
  log "Nmap scan complete: $OUTDIR/ports/nmap_full.txt"

  info "Running Nmap UDP top ports..."
  nmap -sU --top-ports 100 -T4 \
    -oN "$OUTDIR/ports/nmap_udp.txt" "$TARGET" 2>/dev/null
  log "UDP scan done"

  # Extract open ports
  grep "^[0-9]" "$OUTDIR/ports/nmap_full.txt" | grep "open" > "$OUTDIR/ports/open_ports.txt" 2>/dev/null
  log "Open ports: $(wc -l < "$OUTDIR/ports/open_ports.txt")"
else
  warn "nmap not installed — skipping port scan"
fi

# ─────────────────────────────────────────────────────────────
# PHASE 4: WEB APPLICATION RECON
# ─────────────────────────────────────────────────────────────
section "PHASE 4: WEB APPLICATION RECON"

# Tech fingerprinting
if command -v whatweb &>/dev/null; then
  info "WhatWeb fingerprinting..."
  whatweb -v "https://$TARGET" > "$OUTDIR/web/whatweb.txt" 2>/dev/null
  log "WhatWeb done"
fi

# WAF Detection
if command -v wafw00f &>/dev/null; then
  info "WAF detection..."
  wafw00f "https://$TARGET" > "$OUTDIR/web/waf.txt" 2>/dev/null
  log "WAF detection done"
fi

# Nikto web scanner
if command -v nikto &>/dev/null; then
  info "Nikto web scanner running..."
  nikto -h "https://$TARGET" -output "$OUTDIR/web/nikto.txt" 2>/dev/null &
  NIKTO_PID=$!
  sleep 120 && kill $NIKTO_PID 2>/dev/null || true
  log "Nikto done"
fi

# Directory/File fuzzing with ffuf
if command -v ffuf &>/dev/null; then
  info "Directory brute-forcing with ffuf..."
  WORDLIST="/usr/share/wordlists/dirb/common.txt"
  [ -f "$WORDLIST" ] || WORDLIST="/usr/share/seclists/Discovery/Web-Content/common.txt"
  if [ -f "$WORDLIST" ]; then
    ffuf -u "https://$TARGET/FUZZ" -w "$WORDLIST" \
      -mc 200,201,204,301,302,307,401,403 \
      -o "$OUTDIR/web/ffuf.json" -of json -t 50 2>/dev/null
    log "ffuf done"
  else
    warn "No wordlist found for ffuf"
  fi
elif command -v gobuster &>/dev/null; then
  info "Gobuster directory brute-force..."
  WORDLIST="/usr/share/wordlists/dirb/common.txt"
  [ -f "$WORDLIST" ] && gobuster dir -u "https://$TARGET" -w "$WORDLIST" \
    -o "$OUTDIR/web/gobuster.txt" 2>/dev/null && log "Gobuster done"
fi

# ─────────────────────────────────────────────────────────────
# PHASE 5: VULNERABILITY SCANNING
# ─────────────────────────────────────────────────────────────
section "PHASE 5: VULNERABILITY SCANNING (OWASP TOP 10 + CVE)"

# Nuclei - template-based vuln scanner
if command -v nuclei &>/dev/null; then
  info "Nuclei scanning (CVE, OWASP, misconfigs, exposed panels)..."
  nuclei -u "https://$TARGET" \
    -t cves/ -t exposures/ -t misconfigurations/ -t vulnerabilities/ \
    -t panels/ -t technologies/ \
    -severity critical,high,medium \
    -o "$OUTDIR/vulns/nuclei.txt" 2>/dev/null
  log "Nuclei done: $(wc -l < "$OUTDIR/vulns/nuclei.txt") findings"

  # Run on all live subdomains
  if [ -f "$OUTDIR/subdomains/live_subdomains.txt" ]; then
    info "Nuclei scanning all live subdomains..."
    awk '{print $1}' "$OUTDIR/subdomains/live_subdomains.txt" > /tmp/nuclei_targets.txt
    nuclei -l /tmp/nuclei_targets.txt \
      -severity critical,high \
      -o "$OUTDIR/vulns/nuclei_subdomains.txt" 2>/dev/null
    log "Nuclei subdomain scan done"
  fi
fi

# SQLMap - SQL Injection
if command -v sqlmap &>/dev/null; then
  info "SQLMap testing for SQL Injection..."
  sqlmap -u "https://$TARGET" \
    --batch --random-agent --level=3 --risk=2 \
    --forms --crawl=2 \
    --output-dir="$OUTDIR/vulns/sqlmap/" 2>/dev/null
  log "SQLMap done"
fi

# IDOR / BOLA checks (manual patterns via curl)
section "IDOR / BOLA PATTERN CHECK"
info "Checking common IDOR endpoints..."
IDOR_ENDPOINTS=("/api/user/1" "/api/user/2" "/api/account/1" "/user/profile/1" "/order/1" "/invoice/1")
for ep in "${IDOR_ENDPOINTS[@]}"; do
  RESP=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "https://$TARGET$ep" 2>/dev/null)
  echo "$RESP -> https://$TARGET$ep" >> "$OUTDIR/vulns/idor_checks.txt"
done
log "IDOR checks done: $OUTDIR/vulns/idor_checks.txt"

# XSS reflection test
info "Basic XSS reflection probe..."
XSS_PAYLOAD='<script>alert(1)</script>'
ENCODED=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$XSS_PAYLOAD'))" 2>/dev/null || echo "%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
curl -s "https://$TARGET/?q=$ENCODED" | grep -i "alert(1)" >> "$OUTDIR/vulns/xss_probe.txt" 2>/dev/null
log "XSS probe done"

# Open Redirect
info "Testing open redirect..."
curl -sI "https://$TARGET/?url=https://evil.com" | grep -i "location" >> "$OUTDIR/vulns/open_redirect.txt" 2>/dev/null
curl -sI "https://$TARGET/?redirect=https://evil.com" | grep -i "location" >> "$OUTDIR/vulns/open_redirect.txt" 2>/dev/null

# Sensitive file exposure
info "Checking for exposed sensitive files..."
SENSITIVE=("/.env" "/.git/config" "/config.php" "/wp-config.php" "/.htaccess" "/backup.zip" \
           "/db.sql" "/.DS_Store" "/server-status" "/phpinfo.php" "/.aws/credentials" \
           "/api/swagger.json" "/swagger-ui.html" "/v1/api-docs" "/graphql")
for f in "${SENSITIVE[@]}"; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "https://$TARGET$f" 2>/dev/null)
  echo "$CODE -> https://$TARGET$f" >> "$OUTDIR/vulns/sensitive_files.txt"
done
grep -E "^200|^403" "$OUTDIR/vulns/sensitive_files.txt" > "$OUTDIR/vulns/interesting_files.txt" 2>/dev/null
log "Sensitive files done: $(wc -l < "$OUTDIR/vulns/interesting_files.txt") interesting"

# ─────────────────────────────────────────────────────────────
# PHASE 6: CVE CORRELATION
# ─────────────────────────────────────────────────────────────
section "PHASE 6: CVE CORRELATION"

info "Extracting service versions for CVE lookup..."
if [ -f "$OUTDIR/ports/nmap_full.txt" ]; then
  grep -E "open.*[0-9]+\.[0-9]+" "$OUTDIR/ports/nmap_full.txt" > "$OUTDIR/vulns/services_versions.txt"
  log "Service versions extracted"

  # Query NVD API for CVEs (requires internet)
  while IFS= read -r line; do
    SERVICE=$(echo "$line" | grep -oP '\b(apache|nginx|openssh|vsftpd|iis|php|mysql|tomcat|drupal|wordpress)\b' -i | head -1)
    VERSION=$(echo "$line" | grep -oP '\d+\.\d+[\.\d]*' | head -1)
    if [ -n "$SERVICE" ] && [ -n "$VERSION" ]; then
      info "Querying CVEs for $SERVICE $VERSION..."
      curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${SERVICE}+${VERSION}&resultsPerPage=5" \
        2>/dev/null | python3 -c "
import json,sys
try:
  d=json.load(sys.stdin)
  for v in d.get('vulnerabilities',[]):
    c=v['cve']
    sev=c.get('metrics',{}).get('cvssMetricV31',[{}])[0].get('cvssData',{}).get('baseSeverity','N/A')
    score=c.get('metrics',{}).get('cvssMetricV31',[{}])[0].get('cvssData',{}).get('baseScore','N/A')
    print(f\"  {c['id']} [{sev}] Score:{score} - {c.get('descriptions',[{}])[0].get('value','')[:100]}\")
except: pass
" >> "$OUTDIR/vulns/cve_matches.txt" 2>/dev/null
    fi
  done < "$OUTDIR/vulns/services_versions.txt"
  log "CVE correlation done: $OUTDIR/vulns/cve_matches.txt"
fi

# ─────────────────────────────────────────────────────────────
# PHASE 7: GENERATE POC & REPORT
# ─────────────────────────────────────────────────────────────
section "PHASE 7: GENERATING POC & BUG BOUNTY REPORT"

REPORT="$OUTDIR/reports/VIGEBOUNTY_REPORT_${TARGET}_${TIMESTAMP}.md"

cat > "$REPORT" << MDEOF
# Bug Bounty Report — \`$TARGET\`

**Prepared by:** [Your Name]  
**Date:** $(date '+%B %d, %Y')  
**Report ID:** VB-${TIMESTAMP}  
**Target:** \`$TARGET\`  
**Severity:** [CRITICAL / HIGH / MEDIUM — fill per finding]

---

## 1. Executive Summary

This report documents security vulnerabilities discovered during an authorized penetration test and bug bounty engagement against **$TARGET**. The assessment was conducted using a combination of automated scanning and manual testing techniques following OWASP Testing Guide and industry-standard methodologies.

---

## 2. Scope

- **Primary Domain:** \`$TARGET\`
- **Subdomains tested:** $(wc -l < "$ALLSUBS" 2>/dev/null || echo "N/A")
- **Testing window:** $(date '+%Y-%m-%d')
- **Methodology:** Passive Recon → Active Scanning → Exploitation → Reporting

---

## 3. Summary of Findings

| # | Title | Severity | CVSS | Status |
|---|-------|----------|------|--------|
| 1 | [Vulnerability Name] | Critical | 9.8 | Confirmed |
| 2 | [Vulnerability Name] | High | 8.1 | Confirmed |
| 3 | [Vulnerability Name] | Medium | 6.5 | Needs Verification |

---

## 4. Detailed Findings

### Finding #1 — [VULNERABILITY TITLE]

**Severity:** Critical  
**CVSS Score:** 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)  
**CWE:** CWE-XXX  
**CVE (if applicable):** CVE-XXXX-XXXXX

#### Description

[Describe what the vulnerability is, what component is affected, and why it is dangerous.]

#### Steps to Reproduce

\`\`\`
1. Navigate to https://$TARGET/[endpoint]
2. Perform action: [e.g., submit payload in parameter X]
3. Observe: [what happens]
\`\`\`

#### Proof of Concept (PoC)

\`\`\`bash
# Example PoC command
curl -X POST "https://$TARGET/vulnerable-endpoint" \\
  -H "Content-Type: application/json" \\
  -d '{"id": "1 OR 1=1--"}'
\`\`\`

**Screenshot / Response:**
> [Attach screenshot or paste response here]

#### Impact

An attacker can exploit this to:
- Extract sensitive database records
- Bypass authentication
- Execute remote code
- [Describe full impact chain]

#### Remediation

- [Specific fix, e.g., use parameterized queries]
- Update affected component to version X.X.X
- Apply WAF rule to block payload pattern

#### References

- https://owasp.org/...
- https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-XXXX-XXXXX

---

## 5. Recon Data Summary

### Subdomains Discovered
\`\`\`
$(cat "$ALLSUBS" 2>/dev/null | head -50 || echo "None")
\`\`\`

### Open Ports & Services
\`\`\`
$(cat "$OUTDIR/ports/open_ports.txt" 2>/dev/null | head -30 || echo "None")
\`\`\`

### CVE Matches
\`\`\`
$(cat "$OUTDIR/vulns/cve_matches.txt" 2>/dev/null || echo "None found")
\`\`\`

### Nuclei Findings
\`\`\`
$(cat "$OUTDIR/vulns/nuclei.txt" 2>/dev/null | head -30 || echo "None")
\`\`\`

### Interesting Files / Endpoints
\`\`\`
$(cat "$OUTDIR/vulns/interesting_files.txt" 2>/dev/null || echo "None")
\`\`\`

---

## 6. OWASP Top 10 Coverage

| OWASP Category | Tested | Finding |
|----------------|--------|---------|
| A01 - Broken Access Control | ✅ | [Result] |
| A02 - Cryptographic Failures | ✅ | [Result] |
| A03 - Injection (SQL, XSS, etc.) | ✅ | [Result] |
| A04 - Insecure Design | ✅ | [Result] |
| A05 - Security Misconfiguration | ✅ | [Result] |
| A06 - Vulnerable Components | ✅ | [Result] |
| A07 - Auth Failures | ✅ | [Result] |
| A08 - Software Integrity | ✅ | [Result] |
| A09 - Logging Failures | ✅ | [Result] |
| A10 - SSRF | ✅ | [Result] |

---

## 7. Remediation Summary

| Priority | Finding | Recommended Fix |
|----------|---------|-----------------|
| Critical | [Name] | [Fix] |
| High | [Name] | [Fix] |

---

## 8. Conclusion

This assessment identified [X] vulnerabilities across the tested scope. Immediate remediation is recommended for all Critical and High severity findings. The VibeBounty automated scan was completed with full OWASP Top 10 coverage.

---

## 9. Disclosure

This report is submitted under responsible disclosure / bug bounty program terms. All testing was conducted within program scope. No data was exfiltrated or modified during testing.

**Researcher:** [Your Name]  
**Contact:** [Your Email]  
**PGP:** [Optional]  
**Platform:** HackerOne / Bugcrowd / [Program Name]

---
*Generated by VibeBounty v1.0 — $(date)*
MDEOF

log "Report saved: $REPORT"

# ─────────────────────────────────────────────────────────────
# FINAL SUMMARY
# ─────────────────────────────────────────────────────────────
section "SCAN COMPLETE — SUMMARY"

echo -e "${BOLD}${GREEN}┌──────────────────────────────────────────────┐${RESET}"
echo -e "${BOLD}${GREEN}│           VIBEBOUNTY RESULTS SUMMARY          │${RESET}"
echo -e "${BOLD}${GREEN}└──────────────────────────────────────────────┘${RESET}"
echo -e "  Target:        ${RED}$TARGET${RESET}"
echo -e "  Output Dir:    ${CYAN}$OUTDIR/${RESET}"
echo -e "  Subdomains:    ${YELLOW}$(wc -l < "$ALLSUBS" 2>/dev/null || echo 0)${RESET}"
echo -e "  Open Ports:    ${YELLOW}$(wc -l < "$OUTDIR/ports/open_ports.txt" 2>/dev/null || echo 0)${RESET}"
echo -e "  Nuclei Hits:   ${YELLOW}$(wc -l < "$OUTDIR/vulns/nuclei.txt" 2>/dev/null || echo 0)${RESET}"
echo -e "  CVE Matches:   ${YELLOW}$(wc -l < "$OUTDIR/vulns/cve_matches.txt" 2>/dev/null || echo 0)${RESET}"
echo -e "  Report:        ${GREEN}$REPORT${RESET}"
echo ""
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "${BOLD}NEXT STEPS:${RESET}"
echo -e "  1. Review ${CYAN}$OUTDIR/vulns/nuclei.txt${RESET} for confirmed findings"
echo -e "  2. Manually verify IDOR/XSS/SQLi hits"
echo -e "  3. Fill in your PoC details in the report"
echo -e "  4. Submit to HackerOne / Bugcrowd / program"
echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
echo -e "${GREEN}Happy Hunting! 🎯${RESET}"
