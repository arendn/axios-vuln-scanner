#!/bin/zsh
# ============================================================================
# axios Supply Chain Compromise Scanner — macOS (zsh)
# Scans JS projects for indicators of the axios@1.14.1 / axios@0.30.4 attack
# Usage: ./scan-axios-macos.sh [/path/to/code/directory]
#
# Covers IOCs from StepSecurity, Socket, Snyk, and Datadog advisories as of
# 2026-03-31. This is a triage helper — findings are classified into three
# severity tiers. A clean result does NOT rule out compromise; the malware
# self-deletes key artifacts after execution.
#
# NOTE: This script is zsh-specific. Pipeline right-hand sides run in the
# current shell in zsh, so variable mutations inside find|while loops are
# visible to the caller. Do not port to bash/sh without addressing this.
# ============================================================================

set -euo pipefail

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

CODE_DIR="${1:-$HOME/code}"

# Configurable scan depth. Increase if your repo tree is deeper.
# Set to empty string to remove the limit entirely.
MAX_DEPTH=8

DEPTH_FLAG=()
if [[ -n "$MAX_DEPTH" ]]; then
    DEPTH_FLAG=(-maxdepth "$MAX_DEPTH")
fi

# Severity tracking
CONFIRMED=()    # Host-level IOC: RAT on disk, active C2, RAT process
EXPOSURE=()     # Evidence the dropper ran or was resolved: directory presence, lockfile hit
WEAK_SIGNAL=()  # Circumstantial: shell history matches (may be from investigation)

echo ""
echo "${BOLD}═══════════════════════════════════════════════════════════════${RESET}"
echo "${BOLD}  axios Supply Chain Compromise Scanner (macOS)${RESET}"
echo "${BOLD}═══════════════════════════════════════════════════════════════${RESET}"
echo ""
echo "Scanning projects in: ${BOLD}${CODE_DIR}${RESET}"
if [[ -n "$MAX_DEPTH" ]]; then
    echo "Max directory depth: ${MAX_DEPTH} (increase MAX_DEPTH in script if needed)"
fi
echo "Date: $(date)"
echo ""

if [[ ! -d "$CODE_DIR" ]]; then
    echo "${RED}ERROR: Directory not found: ${CODE_DIR}${RESET}"
    echo "Usage: $0 [/path/to/code/directory]"
    exit 1
fi

# --------------------------------------------------------------------------
# 1. Check for macOS RAT artifact and staging files
# --------------------------------------------------------------------------
echo "${BOLD}[1/6] Checking for macOS RAT and staging artifacts...${RESET}"

RAT_PATH="/Library/Caches/com.apple.act.mond"
if [[ -f "$RAT_PATH" ]]; then
    echo "${RED}  ✗ CONFIRMED — RAT binary found at ${RAT_PATH}${RESET}"
    ls -la "$RAT_PATH"
    file "$RAT_PATH" 2>/dev/null || true
    CONFIRMED+=("RAT binary: ${RAT_PATH}")
else
    echo "${GREEN}  ✓ No RAT binary at ${RAT_PATH}${RESET}"
fi

# Staging script in $TMPDIR (campaign ID 6202033)
# 6202033 is the campaign identifier passed to _entry() in the decoded
# installer. Its presence as a file means the dropper wrote it.
TMPDIR_ACTUAL="${TMPDIR:-/tmp}"
TMPDIR_SCRIPT="${TMPDIR_ACTUAL}/6202033"
if [[ -f "$TMPDIR_SCRIPT" ]]; then
    echo "${RED}  ✗ EXPOSURE — staging script found at ${TMPDIR_SCRIPT}${RESET}"
    ls -la "$TMPDIR_SCRIPT"
    EXPOSURE+=("Staging script: ${TMPDIR_SCRIPT}")
else
    echo "${GREEN}  ✓ No staging script at ${TMPDIR_SCRIPT}${RESET}"
fi

if [[ -f "/tmp/6202033" ]] && [[ "/tmp/6202033" != "$TMPDIR_SCRIPT" ]]; then
    echo "${RED}  ✗ EXPOSURE — staging script found at /tmp/6202033${RESET}"
    EXPOSURE+=("Staging script: /tmp/6202033")
fi

# Linux RAT artifact (relevant if running in containers)
if [[ -f "/tmp/ld.py" ]]; then
    echo "${RED}  ✗ CONFIRMED — Linux RAT payload found at /tmp/ld.py${RESET}"
    CONFIRMED+=("RAT payload: /tmp/ld.py")
fi
echo ""

# --------------------------------------------------------------------------
# 2. Check for active C2 connections (IP-based, no DNS dependency)
# --------------------------------------------------------------------------
echo "${BOLD}[2/6] Checking for active C2 connections...${RESET}"

if lsof -i TCP@142.11.206.73 2>/dev/null | grep -q .; then
    echo "${RED}  ✗ CONFIRMED — Active connection to C2 IP 142.11.206.73${RESET}"
    lsof -i TCP@142.11.206.73 2>/dev/null
    CONFIRMED+=("Active C2 connection to 142.11.206.73")
else
    echo "${GREEN}  ✓ No active connections to C2 IP (142.11.206.73)${RESET}"
fi
echo ""

# --------------------------------------------------------------------------
# 3. Check for RAT processes
# --------------------------------------------------------------------------
echo "${BOLD}[3/6] Checking for RAT processes...${RESET}"

# com.apple.act.mond is the RAT binary — strong confirmed signal.
# sfrclak and 6202033 can also appear as argv in investigation activity
# (e.g. curl to test C2 reachability), so they are exposure-level unless
# paired with a disk artifact or live network IOC.
PROC_HIT=false

if pgrep -f "com.apple.act.mond" > /dev/null 2>&1; then
    echo "${RED}  ✗ CONFIRMED — RAT process 'com.apple.act.mond':${RESET}"
    pgrep -fl "com.apple.act.mond"
    PROC_HIT=true
    CONFIRMED+=("RAT process: com.apple.act.mond")
fi

for pattern in "sfrclak" "6202033"; do
    if pgrep -f "$pattern" > /dev/null 2>&1; then
        echo "${YELLOW}  ⚠ EXPOSURE — Process matching '${pattern}':${RESET}"
        pgrep -fl "$pattern"
        echo "${YELLOW}    (Could be investigation activity — verify context)${RESET}"
        PROC_HIT=true
        EXPOSURE+=("Suspicious process: ${pattern}")
    fi
done

if [[ "$PROC_HIT" == "false" ]]; then
    echo "${GREEN}  ✓ No known RAT processes detected${RESET}"
fi
echo ""

# --------------------------------------------------------------------------
# 4. Scan node_modules for malicious packages
# --------------------------------------------------------------------------
echo "${BOLD}[4/6] Scanning node_modules for malicious packages...${RESET}"

# Preflight: check for node — needed for reliable version extraction of
# secondary packages. plain-crypto-js uses directory presence (no node needed).
HAS_NODE=false
if command -v node > /dev/null 2>&1; then
    HAS_NODE=true
else
    echo "${YELLOW}  ⚠ node not found in PATH — secondary package version checks${RESET}"
    echo "${YELLOW}    will use grep (less reliable). package-lock.json parsing in${RESET}"
    echo "${YELLOW}    step 5 will also be skipped.${RESET}"
    echo ""
fi

# plain-crypto-js: any version in node_modules is suspicious — it is never
# a legitimate axios dependency. The dropper replaces 4.2.1's manifest with
# one reporting 4.2.0, so version checks on the installed directory are
# unreliable. Directory presence alone is the signal.
#
# For @qqbrowser/openclaw-qbot and @shadanai/openclaw, we check for the
# specific known-bad versions only, per current advisories.
SECONDARY_BAD_VERSIONS=(
    "@qqbrowser/openclaw-qbot:0.0.130"
    "@shadanai/openclaw:2026.3.31-1"
    "@shadanai/openclaw:2026.3.31-2"
)

NM_HIT=false
find "$CODE_DIR" "${DEPTH_FLAG[@]}" \
    -path '*/node_modules/*/node_modules' -prune -o \
    -type d -name "node_modules" -print0 2>/dev/null | while IFS= read -r -d '' nm_dir; do

    PROJECT_DIR="$(dirname "$nm_dir")"

    # plain-crypto-js — directory presence alone is the indicator
    pcs_path="${nm_dir}/plain-crypto-js"
    if [[ -d "$pcs_path" ]]; then
        echo "${RED}  ✗ EXPOSURE — ${PROJECT_DIR}${RESET}"
        echo "${RED}    plain-crypto-js found in node_modules${RESET}"

        if [[ -f "${pcs_path}/package.json" ]]; then
            REPORTED_VER=$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' \
                "${pcs_path}/package.json" 2>/dev/null | head -1)
            echo "${YELLOW}    Reported version: ${REPORTED_VER} (may be spoofed to 4.2.0 by cleanup)${RESET}"
        fi

        if [[ -f "${pcs_path}/setup.js" ]]; then
            echo "${RED}    setup.js (dropper) STILL PRESENT — pre-cleanup state${RESET}"
        else
            echo "${YELLOW}    setup.js absent (dropper likely already executed and self-deleted)${RESET}"
        fi

        EXPOSURE+=("plain-crypto-js directory: ${PROJECT_DIR}")
        NM_HIT=true
    fi

    # Secondary packages — check specific known-bad versions only
    for entry in "${SECONDARY_BAD_VERSIONS[@]}"; do
        pkg="${entry%%:*}"
        bad_ver="${entry##*:}"
        pkg_path="${nm_dir}/${pkg}"

        if [[ -d "$pkg_path" ]] && [[ -f "${pkg_path}/package.json" ]]; then
            INSTALLED_VER=""
            if [[ "$HAS_NODE" == "true" ]]; then
                INSTALLED_VER=$(node -e '
                    const fs = require("fs");
                    try {
                        const p = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
                        process.stdout.write(p.version || "");
                    } catch {}
                ' "${pkg_path}/package.json" 2>/dev/null || true)
            else
                # Fallback: grep for version field (less reliable but better
                # than silently skipping)
                INSTALLED_VER=$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' \
                    "${pkg_path}/package.json" 2>/dev/null | \
                    head -1 | sed 's/.*"\([^"]*\)"$/\1/' || true)
            fi

            if [[ "$INSTALLED_VER" == "$bad_ver" ]]; then
                echo "${RED}  ✗ EXPOSURE — ${PROJECT_DIR}${RESET}"
                echo "${RED}    ${pkg}@${bad_ver} found in node_modules${RESET}"
                EXPOSURE+=("${pkg}@${bad_ver}: ${PROJECT_DIR}")
                NM_HIT=true
            fi
        fi
    done
done

if [[ "$NM_HIT" == "false" ]]; then
    echo "${GREEN}  ✓ No known malicious packages found in node_modules${RESET}"
fi
echo ""

# --------------------------------------------------------------------------
# 5. Scan lockfiles for compromised versions (stanza-aware where possible)
# --------------------------------------------------------------------------
echo "${BOLD}[5/6] Scanning lockfiles for compromised versions...${RESET}"

# Node availability was checked in step 4 (HAS_NODE variable).
# package-lock.json parsing requires node; a warning was already printed
# in step 4 if node is missing.

LOCK_HIT=false

# --- package-lock.json (JSON — properly parsed via node) -------------------
if [[ "$HAS_NODE" == "true" ]]; then
    find "$CODE_DIR" -name "package-lock.json" -not -path "*/node_modules/*" \
        "${DEPTH_FLAG[@]}" -print0 2>/dev/null | while IFS= read -r -d '' lockfile; do

        HITS=$(node -e '
const fs = require("fs");
let data;
try { data = JSON.parse(fs.readFileSync(process.argv[1], "utf8")); }
catch { process.exit(0); }

const badAxios = new Set(["1.14.1", "0.30.4"]);
const badPkgs = {
    "plain-crypto-js": null,
    "@qqbrowser/openclaw-qbot": new Set(["0.0.130"]),
    "@shadanai/openclaw": new Set(["2026.3.31-1", "2026.3.31-2"]),
};
const hits = new Set();

function check(name, ver) {
    if (name === "axios" && badAxios.has(ver)) hits.add("axios@" + ver);
    if (name in badPkgs) {
        const allowed = badPkgs[name];
        if (allowed === null || allowed.has(ver)) hits.add(name + "@" + ver);
    }
}

// lockfileVersion 2/3: packages map
for (const [key, info] of Object.entries(data.packages || {})) {
    const name = info.name || key.split("node_modules/").pop();
    check(name, info.version || "");
}

// lockfileVersion 1: nested dependencies
function walkDeps(deps) {
    for (const [name, info] of Object.entries(deps || {})) {
        check(name, info.version || "");
        walkDeps(info.dependencies);
    }
}
walkDeps(data.dependencies);

if (hits.size) console.log([...hits].sort().join("\n"));
' "$lockfile" 2>/dev/null || true)

        if [[ -n "$HITS" ]]; then
            echo "${RED}  ✗ EXPOSURE — ${lockfile}${RESET}"
            echo "$HITS" | while IFS= read -r hit; do
                echo "${RED}    → ${hit}${RESET}"
            done
            EXPOSURE+=("Lockfile: ${lockfile}")
            LOCK_HIT=true
        fi
    done
fi

# --- yarn.lock (stanza-aware awk) ------------------------------------------
find "$CODE_DIR" -name "yarn.lock" -not -path "*/node_modules/*" \
    "${DEPTH_FLAG[@]}" -print0 2>/dev/null | while IFS= read -r -d '' lockfile; do

    HITS=$(awk '
        /^"?axios@/ { in_axios=1; next }
        /^"?plain-crypto-js@/ { in_bad=1; pkg="plain-crypto-js"; next }
        /^"?@qqbrowser\/openclaw-qbot@/ { in_bad=1; pkg="@qqbrowser/openclaw-qbot"; next }
        /^"?@shadanai\/openclaw@/ { in_bad=1; pkg="@shadanai/openclaw"; next }
        /^[^ \t]/ { in_axios=0; in_bad=0; next }
        in_axios && /version "1\.14\.1"/ { print "axios@1.14.1"; in_axios=0 }
        in_axios && /version "0\.30\.4"/ { print "axios@0.30.4"; in_axios=0 }
        in_bad && /version "/ {
            match($0, /version "([^"]+)"/, m)
            if (m[1]) {
                if (pkg == "plain-crypto-js") print pkg "@" m[1]
                else if (pkg == "@qqbrowser/openclaw-qbot" && m[1] == "0.0.130") print pkg "@" m[1]
                else if (pkg == "@shadanai/openclaw" && (m[1] == "2026.3.31-1" || m[1] == "2026.3.31-2")) print pkg "@" m[1]
            }
            in_bad=0
        }
    ' "$lockfile" 2>/dev/null || true)

    if [[ -n "$HITS" ]]; then
        echo "${RED}  ✗ EXPOSURE — ${lockfile}${RESET}"
        echo "$HITS" | while IFS= read -r hit; do
            echo "${RED}    → ${hit}${RESET}"
        done
        EXPOSURE+=("Lockfile: ${lockfile}")
        LOCK_HIT=true
    fi
done

# --- pnpm-lock.yaml (grep-based — not fully stanza-aware) -----------------
# NOTE: This uses line-level matching, not YAML-aware parsing. It checks for
# axios at bad versions or known-bad package names in the same line. This can
# miss cases where the package name and version are on separate lines, or
# produce false positives in unusual pnpm-lock layouts. Treat hits as
# exposure evidence requiring manual verification.
find "$CODE_DIR" -name "pnpm-lock.yaml" -not -path "*/node_modules/*" \
    "${DEPTH_FLAG[@]}" -print0 2>/dev/null | while IFS= read -r -d '' lockfile; do

    HITS=$(grep -E \
        '(axios@.*(1\.14\.1|0\.30\.4)|/axios/(1\.14\.1|0\.30\.4)|plain-crypto-js|@qqbrowser/openclaw-qbot@.*0\.0\.130|@shadanai/openclaw@.*(2026\.3\.31-1|2026\.3\.31-2))' \
        "$lockfile" 2>/dev/null | grep -v "^#" || true)

    if [[ -n "$HITS" ]]; then
        echo "${YELLOW}  ⚠ EXPOSURE (grep-based, verify manually) — ${lockfile}${RESET}"
        echo "$HITS" | while IFS= read -r hit; do
            echo "${YELLOW}    → $(echo "$hit" | sed 's/^[[:space:]]*//')${RESET}"
        done
        EXPOSURE+=("Lockfile (grep): ${lockfile}")
        LOCK_HIT=true
    fi
done

# --- bun.lock / bun.lockb -------------------------------------------------
# NOTE: Text bun.lock is checked with grep, not a JSON parser. Binary
# bun.lockb requires the bun CLI to decode. Both are best-effort and should
# be verified manually if they produce hits.
find "$CODE_DIR" \( -name "bun.lock" -o -name "bun.lockb" \) \
    -not -path "*/node_modules/*" "${DEPTH_FLAG[@]}" -print0 2>/dev/null | \
    while IFS= read -r -d '' lockfile; do

    if [[ "$lockfile" == *.lockb ]]; then
        if command -v bun > /dev/null 2>&1; then
            HITS=$(cd "$(dirname "$lockfile")" && bun ./bun.lockb 2>/dev/null | \
                grep -E '(axios.*(1\.14\.1|0\.30\.4)|plain-crypto-js|@qqbrowser/openclaw-qbot.*0\.0\.130|@shadanai/openclaw.*(2026\.3\.31-1|2026\.3\.31-2))' || true)
            if [[ -n "$HITS" ]]; then
                echo "${YELLOW}  ⚠ EXPOSURE (bun decode, verify manually) — ${lockfile}${RESET}"
                echo "$HITS" | while IFS= read -r hit; do
                    echo "${YELLOW}    → ${hit}${RESET}"
                done
                EXPOSURE+=("Lockfile (bun): ${lockfile}")
                LOCK_HIT=true
            fi
        else
            echo "${YELLOW}  ⚠ Cannot scan ${lockfile} — binary format requires bun CLI${RESET}"
        fi
    else
        HITS=$(grep -E \
            '("axios".*"(1\.14\.1|0\.30\.4)"|plain-crypto-js|@qqbrowser/openclaw-qbot.*0\.0\.130|@shadanai/openclaw.*(2026\.3\.31-1|2026\.3\.31-2))' \
            "$lockfile" 2>/dev/null || true)
        if [[ -n "$HITS" ]]; then
            echo "${YELLOW}  ⚠ EXPOSURE (grep-based, verify manually) — ${lockfile}${RESET}"
            echo "$HITS" | while IFS= read -r hit; do
                echo "${YELLOW}    → $(echo "$hit" | sed 's/^[[:space:]]*//')${RESET}"
            done
            EXPOSURE+=("Lockfile (grep): ${lockfile}")
            LOCK_HIT=true
        fi
    fi
done

if [[ "$LOCK_HIT" == "false" ]]; then
    echo "${GREEN}  ✓ No compromised versions found in lockfiles${RESET}"
fi
echo ""

# --------------------------------------------------------------------------
# 6. Check shell history for C2 indicators
# --------------------------------------------------------------------------
echo "${BOLD}[6/6] Checking shell history for C2 indicators...${RESET}"

HISTORY_HIT=false
C2_PATTERNS=(
    "packages.npm.org/product0"
    "packages.npm.org/product1"
    "packages.npm.org/product2"
    "sfrclak.com"
    "142.11.206.73"
)

for histfile in ~/.zsh_history ~/.bash_history; do
    if [[ -f "$histfile" ]]; then
        for pattern in "${C2_PATTERNS[@]}"; do
            if grep -Fq -- "$pattern" "$histfile" 2>/dev/null; then
                echo "${YELLOW}  ⚠ C2 indicator '${pattern}' found in ${histfile}${RESET}"
                echo "${YELLOW}    (May be from investigation activity — verify context)${RESET}"
                HISTORY_HIT=true
                WEAK_SIGNAL+=("Shell history: ${pattern} in ${histfile}")
            fi
        done
    fi
done

if [[ "$HISTORY_HIT" == "false" ]]; then
    echo "${GREEN}  ✓ No C2 indicators found in shell history${RESET}"
fi
echo ""

# --------------------------------------------------------------------------
# Summary — tiered severity
# --------------------------------------------------------------------------
echo "${BOLD}═══════════════════════════════════════════════════════════════${RESET}"

if (( ${#CONFIRMED[@]} > 0 )); then
    echo "${RED}${BOLD}  CONFIRMED COMPROMISE — host-level IOC detected${RESET}"
    echo ""
    for finding in "${CONFIRMED[@]}"; do
        echo "${RED}  • ${finding}${RESET}"
    done
    echo ""
    echo "  ${BOLD}Immediate actions:${RESET}"
    echo "  1. ${RED}Isolate this machine from the network${RESET}"
    echo "  2. Do NOT attempt to clean in place — assume full compromise"
    echo "  3. Rotate ALL credentials accessible on this machine:"
    echo "     npm tokens, AWS keys, SSH keys, GPG keys, cloud credentials,"
    echo "     GitHub/GitLab tokens, .env secrets, database passwords,"
    echo "     any API keys in environment or config files"
    echo "  4. Review access logs for services these credentials could reach"
    echo "  5. Rebuild from a known-good state (fresh OS install or image)"
    echo "  6. After rebuild: pin axios to any version other than 1.14.1"
    echo "     or 0.30.4, and use --ignore-scripts in CI/CD"
    echo ""
    echo "  ${BOLD}Network containment:${RESET}"
    echo "  echo '0.0.0.0 sfrclak.com' | sudo tee -a /etc/hosts"
    echo ""

elif (( ${#EXPOSURE[@]} > 0 )); then
    echo "${YELLOW}${BOLD}  EXPOSURE EVIDENCE — dropper may have executed${RESET}"
    echo ""
    for finding in "${EXPOSURE[@]}"; do
        echo "${YELLOW}  • ${finding}${RESET}"
    done
    echo ""
    echo "  These findings indicate the malicious package was resolved or"
    echo "  installed, but do not prove the dropper successfully ran on"
    echo "  this host. However, the dropper executes within 2 seconds of"
    echo "  npm install and self-deletes, so absence of host-level IOCs"
    echo "  does not mean the dropper did not run."
    echo ""
    echo "  ${BOLD}Recommended actions:${RESET}"
    echo "  1. Determine whether npm install ran during the exposure window"
    echo "     (roughly 00:21–03:29 UTC on 2026-03-31)"
    echo "  2. If it did: treat as confirmed compromise — isolate, rotate"
    echo "     all credentials, rebuild from clean state"
    echo "  3. If lockfile-only (no install ran): update lockfile to a safe"
    echo "     axios version and remove plain-crypto-js references"
    echo "  4. Use --ignore-scripts in CI/CD npm installs going forward"
    echo ""

elif (( ${#WEAK_SIGNAL[@]} > 0 )); then
    echo "${CYAN}${BOLD}  WEAK SIGNALS — circumstantial indicators found${RESET}"
    echo ""
    for finding in "${WEAK_SIGNAL[@]}"; do
        echo "${CYAN}  • ${finding}${RESET}"
    done
    echo ""
    echo "  These findings may be artifacts of investigation activity"
    echo "  (e.g. searching for IOCs, curling C2 to test reachability)"
    echo "  rather than evidence of compromise. Verify context before"
    echo "  escalating."
    echo ""

else
    echo "${YELLOW}${BOLD}  NO KNOWN INDICATORS FOUND${RESET}"
    echo ""
    echo "  ${BOLD}This does not rule out compromise.${RESET} The malware self-deletes"
    echo "  its dropper and replaces its own manifest after execution."
    echo "  If this machine ran npm install during the exposure window"
    echo "  (roughly 00:21–03:29 UTC on 2026-03-31) with an unpinned"
    echo "  axios dependency, it may still have been affected."
    echo ""
    echo "  Precautionary steps:"
    echo "  • Verify axios is not pinned to 1.14.1 or 0.30.4"
    echo "  • Use --ignore-scripts in CI/CD npm installs"
    echo "  • Block C2 domain as a precaution:"
    echo "    echo '0.0.0.0 sfrclak.com' | sudo tee -a /etc/hosts"
fi

# Show exposure/weak alongside confirmed if both present
if (( ${#CONFIRMED[@]} > 0 && ${#EXPOSURE[@]} > 0 )); then
    echo "  ${BOLD}Additional exposure evidence:${RESET}"
    for finding in "${EXPOSURE[@]}"; do
        echo "  • ${finding}"
    done
    echo ""
fi
if (( ${#CONFIRMED[@]} > 0 && ${#WEAK_SIGNAL[@]} > 0 )) || \
   (( ${#EXPOSURE[@]} > 0 && ${#WEAK_SIGNAL[@]} > 0 )); then
    echo "  ${BOLD}Weak signals also observed:${RESET}"
    for finding in "${WEAK_SIGNAL[@]}"; do
        echo "  • ${finding}"
    done
    echo ""
fi

echo "${BOLD}═══════════════════════════════════════════════════════════════${RESET}"
echo ""
