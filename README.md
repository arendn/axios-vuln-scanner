# axios Supply Chain Compromise Scanner (macOS)

Triage script for the [axios npm supply chain attack](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan) discovered on March 30, 2026.

A compromised maintainer account was used to publish `axios@1.14.1` and `axios@0.30.4` to npm. Both versions inject a hidden dependency (`plain-crypto-js@4.2.1`) that drops a cross-platform remote access trojan via a `postinstall` hook. The malicious versions were live for roughly 3 hours (~00:21–03:29 UTC on 2026-03-31) before npm pulled them.

This script scans your local JS projects for known indicators of compromise. It is a **triage helper, not a definitive detector** — the malware self-deletes its dropper and replaces its own manifest after execution, so a clean scan does not rule out compromise.

## Usage

```bash
chmod +x scan-axios-macos.sh
./scan-axios-macos.sh /path/to/your/code
```

Default scan path is `$HOME/code` if no argument is provided. The script is read-only — it does not modify, write, or delete anything on your machine.

## What it checks

| Step | Check | Method |
|------|-------|--------|
| 1 | macOS RAT binary (`/Library/Caches/com.apple.act.mond`), staging script (`$TMPDIR/6202033`), Linux payload (`/tmp/ld.py`) | File existence |
| 2 | Active connections to C2 IP `142.11.206.73` | `lsof` (IP-based, no DNS dependency) |
| 3 | Processes matching known RAT patterns | `pgrep` |
| 4 | `plain-crypto-js`, `@qqbrowser/openclaw-qbot@0.0.130`, `@shadanai/openclaw@2026.3.31-{1,2}` in `node_modules` | Directory/version check |
| 5 | Lockfiles resolving to `axios@1.14.1` or `axios@0.30.4` | Stanza-aware parsing (package-lock.json, yarn.lock) or grep-based (pnpm-lock.yaml, bun.lock/bun.lockb) |
| 6 | C2 indicators in shell history | Fixed-string grep |

## Severity tiers

Findings are classified into three tiers with different recommended actions:

**CONFIRMED** — Host-level IOC detected (RAT binary on disk, active C2 connection, `com.apple.act.mond` process). Isolate the machine, rotate all credentials, rebuild from a known-good state.

**EXPOSURE** — Evidence the malicious package was resolved or installed (`plain-crypto-js` directory in `node_modules`, bad axios version in a lockfile, staging script on disk, `sfrclak`/`6202033` process). Determine whether `npm install` ran during the exposure window. If it did, treat as confirmed.

**WEAK SIGNAL** — Circumstantial indicator (C2 strings in shell history). May be from investigation activity. Verify context before escalating.

**NO KNOWN INDICATORS FOUND** — No indicators detected, but this does not rule out compromise. The malware is designed to erase its own traces.

## Requirements

- **zsh** — the script uses zsh-specific pipeline behavior (right-hand side runs in the current shell). Do not run under bash or sh.
- **node** — required for stanza-aware `package-lock.json` parsing and secondary package version extraction. If missing, the script warns and falls back to grep where possible.
- **bun** (optional) — required to decode binary `bun.lockb` files. Text `bun.lock` files are scanned without it.

Standard macOS tools (`find`, `grep`, `pgrep`, `lsof`, `awk`) are used for everything else.

## Parser precision

Not all lockfile formats are parsed with equal precision:

| Format | Method | Precision |
|--------|--------|-----------|
| `package-lock.json` | Parsed via `node -e` with `JSON.parse` | Stanza-aware, reliable |
| `yarn.lock` | Parsed via `awk` with stanza tracking | Stanza-aware, reliable |
| `pnpm-lock.yaml` | Line-level `grep` | Best-effort — verify hits manually |
| `bun.lock` (text) | Line-level `grep` | Best-effort — verify hits manually |
| `bun.lockb` (binary) | `bun ./bun.lockb` piped to `grep` | Best-effort — verify hits manually |

## Configuration

Two variables at the top of the script can be adjusted:

```bash
MAX_DEPTH=8   # Max find depth. Increase for deeply nested repos.
              # Set to empty string to remove the limit.

CODE_DIR="${1:-$HOME/code}"  # Default scan path if no argument given.
```

## IOC coverage

Based on advisories from StepSecurity, Socket, Snyk, Datadog, and Huntress as of 2026-03-31:

| IOC | Source |
|-----|--------|
| `axios@1.14.1`, `axios@0.30.4` | All sources |
| `plain-crypto-js@4.2.1` | All sources |
| `sfrclak.com:8000` / `142.11.206.73` | All sources |
| `/Library/Caches/com.apple.act.mond` | StepSecurity, Datadog |
| `$TMPDIR/6202033` | Datadog, Huntress |
| `/tmp/ld.py` | StepSecurity |
| `packages.npm.org/product{0,1,2}` | Socket, StepSecurity |
| `@qqbrowser/openclaw-qbot@0.0.130` | Socket |
| `@shadanai/openclaw@2026.3.31-{1,2}` | Socket |

## Limitations

- The malware self-deletes `setup.js` and replaces `plain-crypto-js/package.json` with a clean stub reporting version `4.2.0`. A machine that installed during the exposure window may show no file-level indicators.
- `pnpm-lock.yaml` and `bun.lock` scanning is grep-based, not parser-based. Hits from these formats should be verified manually.
- The script only covers macOS host-level artifacts. For Docker containers or AWS environments, a separate scanner is needed.
- Process and history checks can produce false positives from investigation activity (searching for IOCs, curling the C2 to test reachability).

## If you find indicators

**CONFIRMED:** Isolate the machine immediately. Do not attempt to clean in place. Rotate all credentials that were accessible on the machine (npm tokens, AWS keys, SSH keys, cloud credentials, GitHub tokens, `.env` secrets, database passwords). Rebuild from a known-good state.

**EXPOSURE:** Determine whether `npm install` actually ran during the exposure window. If it did, treat as confirmed. If the hit is lockfile-only and no install ran, update the lockfile to a safe axios version and remove `plain-crypto-js` references.

Regardless of findings, consider blocking the C2 domain:

```bash
echo '0.0.0.0 sfrclak.com' | sudo tee -a /etc/hosts
```

## References

- [StepSecurity — axios Compromised on npm](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan)
- [GitHub Issue #10604](https://github.com/axios/axios/issues/10604)

## License

MIT
