# IR-02 Runbook: Alert-channel credential leak (Telegram token / SMTP password)

Severity: High. Owner: Security lead; incident commander = release owner.

## Detection inputs (R5 self-monitoring + triggers)
- `config-audit.log` `config_file_changed_external` on `alerts.json` /
  alert config, `receiver_start` digest changes.
- Automated triggers: `IR-02` in `csi/incident_triggers.py` (alert-config
  audit edit -> open this runbook); CI `gitleaks git/dir` with `.gitleaks.toml`
  in `.github/workflows/security.yml` plus `tests/test_security.py` redaction
  tests; weekly Security/Dependabot drift run. CLI trigger exit 1 opens this.
- Signals: unexpected Telegram/SMTP sends, provider token revocation notice,
  secrets appearing in logs/console/error bodies, leaked screenshot/repo.

## Detect
1. Confirm trigger/leak source (gitleaks report, audit entry, provider
   notice). Do not paste the secret into tickets; record only its fingerprint.
2. Identify exposure scope: which credential (Telegram bot token, SMTP
   password), where exposed (history, log, file, device), who could read it.
3. Check alert log/console for unauthorized sends or config edits while
   receiver was running; capture current config digests, not plaintext.

## Contain
- Revoke/rotate immediately: Telegram `/revoke` via BotFather (new token),
  SMTP password reset/disable account; update env/gitignored alerts file;
  restart receiver so new config loads (receiver never hot-reloads).
- Block outbound misuse: restrict bot/SMTP credentials permissions, allowlist
  receiver IP if provider supports; keep alerts disabled or move to a clean
  private channel until verified.
- If repo history leaked, treat as public: rotate first, then purge history;
  re-run gitleaks over all history and tree.

## Eradicate
- Remove secret from working tree/history, add/adjust `gitleaks` allowlist
  only for synthetic test keys, ensure `.gitignore`/env examples have no real
  secrets; keep `repr=False`/redaction; run Bandit/Semgrep/pip-audit/npm audit
  and the full security test suite; add regression test if code caused leak.

## Recover
- Restart receiver with rotated credentials; verify fake SMTP STARTTLS and
  fake Telegram HTTPS paths in `tools/live_validation.py`; send one test alert
  to the private channel (no live secret in logs); confirm `config-audit.log`
  records the new receiver start digest; monitor 24h for unexpected sends.
- Update `docs/RISK_REGISTER.md` RR-08/RR-10 review dates; close incident only
  with leak-source and rotation evidence.

## Postmortem template (within 3 business days)
- Incident ID/date, credential type, exposure channel, dwell time.
- Detection trigger (gitleaks/audit/provider) and time-to-detect/rotate.
- Root cause (committed secret, log leak, alert edit, device compromise).
- Actions: rotation proof (fingerprints only), history purge, tests added,
  process/DoD updates, owners and dates; update risk register.
