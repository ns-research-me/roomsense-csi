# NIST SSDF (SP 800-218 v1.1) Framework Gap Table

Chosen framework: **NIST Secure Software Development Framework (SSDF) v1.1**
(42 active practices/tasks: PO 13, PS 4, PW 16, RV 9). This table maps 100% of
the active practices to RoomSense's current state, required action, and owner
so an external reviewer can orient in minutes. It is a gap table, not a claim
of full compliance: `Partial`/`Gap` rows are owned actions tracked alongside
`docs/RISK_REGISTER.md`.

Owners are roles (the project currently has a small maintainer team; see
`PO.2.1`). Evidence paths are in this repo or the Round 1-6 audit package;
`QUARTERLY_REAUDIT.md`, `GAME_DAY_CALENDAR.md`, `SECURITY_METRICS.md`, and
`RISK_REGISTER.md` are the standing program artifacts.

## Active practices (42/42 mapped)

| ID | Requirement (SSDF summary) | Current state | Evidence | Action | Owner |
|---|---|---|---|---|---|
| PO.1.1 | Document security requirements for development infrastructure/process | Partial | CI/security workflows, DoD, game-day calendar, risk register | Adopt/document dev-endpoint + CI baseline (MFA, least-priv tokens, runner hardening) | Security lead |
| PO.1.2 | Document security requirements for the software | Met | SECURITY.md, threat model v6, DoD, threat mapping, runbooks | Maintain and review each round/quarter | Security lead |
| PO.1.3 | Communicate security requirements to third-party component providers | Partial | Pinned deps/lockfiles, Dependabot, advisory policy in EVOLVABILITY.md | Add supplier/component security criteria for PlatformIO packages and major upgrades | Security lead |
| PO.2.1 | Define/review SDLC roles and responsibilities | Partial | Owner column in this table + risk register/runbooks; single-maintainer project | Formalize a short RACI and review quarterly | Project owner |
| PO.2.2 | Provide role-based secure-development training | Gap | DEVELOPER_SECURITY_GUIDE.md onboarding content; game days | Create role-based onboarding/training checklist (secure coding, runbooks, hardware consent) | Security lead |
| PO.2.3 | Obtain management/authorizing commitment to secure development | Gap | Audit reports + DoD; no signed charter artifact | Publish project security charter/commitment with review cadence | Project owner |
| PO.3.1 | Define toolchain/tools used to mitigate risks | Met | Bandit, Semgrep, pip-audit, npm audit, cppcheck, gitleaks, mutation gate, fuzz/differential/soak | Keep pinned; add tool review at quarterly | Security lead |
| PO.3.2 | Deploy/operate/maintain tools per recommended practices | Partial | SHA-pinned actions, pinned tool versions, Dependabot; local execution | Run scheduled jobs on credentialed GitHub CI; record results | Release owner |
| PO.3.3 | Configure tools to generate artifacts/audit trail | Met | Line/multilens ledgers, metrics artifact, game-day reports, audit evidence, risk register | Archive evidence per release/quarter | Security lead |
| PO.4.1 | Define criteria/KPIs and track throughout SDLC | Met | AQS scorecard, SECURITY_METRICS.md (bugs/KLOC, MTTR, mutation, families, CI/soak, detection), runbook triggers | Regenerate metrics each round/quarter and review trends | Security lead |
| PO.4.2 | Gather/protect information supporting criteria | Met | Ledgers, evidence, redacted logs/audit trail; CI artifacts | Consider signed release/evidence archive | Release owner |
| PO.5.1 | Separate/protect development environments | Partial | Local/offline build; secrets gitignored; loopback receiver; no staging/prod split | Document environment separation and secret provisioning | Operations maintainer |
| PO.5.2 | Secure/harden development endpoints | Gap | No endpoint hardening config in repo | Document endpoint baseline (updates, disk encryption, MFA, restricted keys) | Operations maintainer |
| PS.1.1 | Store code/config with least privilege | Partial | Read-only workflow permissions, `persist-credentials:false`; repo settings external | Enable branch protection, MFA, least-priv repo access | Repo admin |
| PS.2.1 | Provide integrity verification information to acquirers | Partial | Git commits, 27-patch series, verified tree hash; no signed releases/checksums | Publish signed release hashes/patches | Release owner |
| PS.3.1 | Securely archive release files/supporting data | Partial | Audit package + patches + ledgers in dated folder | Archive a hashed handoff bundle per release with read-only retention | Release owner |
| PS.3.2 | Collect/share provenance data (e.g., SBOM) | Partial | Pinned requirements, package-lock, PlatformIO pin; no SBOM artifact | Generate CycloneDX/SBOM per release | Release owner |
| PW.1.1 | Use risk modeling (threat/attack modeling/surface mapping) | Met | Threat model v1-v6, physical/network/human mapping, failure-mode honesty, personas | Update model on new surfaces/quarterly | Security lead |
| PW.1.2 | Track security requirements, risks, design decisions | Met | Living risk register (owners+review dates), triage table, DoD, runbooks | Review register each quarter/trigger; fail-closed check | Security lead |
| PW.1.3 | Use standardized security features/services where appropriate | Met | HMAC-SHA256, TLS verified contexts, CSP, stdlib crypto/JSON, React escaping | Maintain; no custom crypto | Maintainer |
| PW.2.1 | Independent and/or automated design review against security requirements | Partial | Automated gates + independent audit rounds + handoff package; human peer reviewer not separate | External reviewer walkthrough via handoff package; record sign-off | Project owner |
| PW.4.1 | Acquire/maintain well-secured third-party components | Partial | Exact pins, lockfiles, pip/npm audits, Dependabot, checksum tooling | Add SBOM + cache/vendor PlatformIO packages for high-assurance builds | Maintainer |
| PW.4.2 | Create/maintain in-house components securely | Met | DoD, tests, mutation gate, catalogs, code review checks | Maintain | Maintainer |
| PW.4.4 | Reuse existing well-secured software instead of duplicating | Met | Stdlib/numpy/pyserial/React/Vite; no custom crypto; minimal deps | Maintain; evaluate reuse at design review | Maintainer |
| PW.5.1 | Follow secure coding practices appropriate to languages | Met | DEVELOPER_SECURITY_GUIDE.md (input validation, escaping, secrets, numeric/state invariants) + tests | Maintain and update on new surfaces | Maintainer |
| PW.6.1 | Use compiler/interpreter/build tools with security features | Partial | Pinned Python/Node/PlatformIO; offline build validation; firmware compile | Document/enable explicit compiler hardening flags where supported | Firmware maintainer |
| PW.6.2 | Define/implement approved build-tool configurations | Met | Pinned toolchain, lockfiles, SHA actions, `build_offline.py`, PlatformIO config | Keep reproducible build config under review | Release owner |
| PW.7.1 | Determine/use code review and/or analysis | Met | SAST + mutation gate + differential + audit rounds + source-safety tests | Keep automated gates required; external review periodically | Maintainer |
| PW.7.2 | Perform review/analysis and triage all issues | Met | Triage table 0 untriaged; SAST reconciliation; round findings | Maintain zero untriaged; update triage on every finding | Security lead |
| PW.8.1 | Determine testing types needed for vulnerabilities | Met | Unit/fuzz/state matrix/differential/catalog/SAST/soak/scale/game-day/hardware rehearsal | Review coverage quarterly; add surfaces | Security lead |
| PW.8.2 | Scope, design, perform, document testing and triage issues | Met | Test suites, evidence JSON/logs, ledgers, Round 1-6 reports, game-day reports | Keep evidence and reports per round/quarter | Security lead |
| PW.9.1 | Define secure baseline/default settings | Met | Auth fail-closed live mode, loopback HTTP, CSP default-src none, alerts off by default, config audit/watch | Re-verify defaults each round/quarter | Maintainer |
| PW.9.2 | Implement/document default settings for administrators | Met | SECURITY.md, README, .env.example, alerts.example, runbooks, hardware campaign | Add consolidated admin config reference if surface grows | Maintainer |
| RV.1.1 | Gather vulnerability information from users/public sources | Partial | pip-audit/npm audit/Dependabot, weekly Security workflow; no public reporting channel | Set up advisory monitoring/private disclosure channel; review quarterly | Security lead |
| RV.1.2 | Review/analyze/test code to find undetected vulnerabilities | Met | Nightly fuzz, SAST, state matrix, differential, catalogs, meta-audit, scale, game days | Continue schedule; audit logs/evidence | Security lead |
| RV.1.3 | Vulnerability disclosure and remediation policy | Partial | SECURITY.md + EVOLVABILITY patch SLAs; no public program/contact workflow | Publish disclosure contact/process and remediation SLAs | Security lead |
| RV.2.1 | Analyze each vulnerability to plan response | Met | Triage table, consequence-ranked failure-mode honesty, risk register, findings | Add explicit severity/CVSS field to triage rows | Security lead |
| RV.2.2 | Plan/implement risk responses | Met | Fixed findings with re-tests; accepted risks with owner/review date; risk check gate | Review overdue risks automatically; quarterly | Security lead |
| RV.3.1 | Analyze identified vulnerabilities for root cause | Met | Triage root cause column, findings root-cause layers, postmortem template | Continue | Security lead |
| RV.3.2 | Analyze root causes over time for patterns | Met | Metrics by class/bug density/MTTR, regression-growth policy, game-day trends | Review trends each round/quarter | Security lead |
| RV.3.3 | Review for similar vulnerabilities/eradicate class | Met | Class-wide fixes, Semgrep/source-safety guards, catalog families, mutation score | Extend families/tests for each new bug class | Maintainer |
| RV.3.4 | Review/update SDLC process to prevent recurrence | Met | R4 standing regime, R5 evolvability/self-monitor, R6 calendar/framework/metrics/runbooks/risk/handoff; DoD updated | Execute quarterly re-audit and update process | Project owner |

## Moved/legacy SSDF IDs (5/5 mapped to replacements)

| Legacy ID | Status in SSDF v1.1 | Mapped active ID |
|---|---|---|
| PW.3.1 | Moved to PO.1.3 | PO.1.3 |
| PW.3.2 | Moved to PW.4.4 | PW.4.4 |
| PW.4.3 | Moved to PW.1.3 | PW.1.3 |
| PW.4.5 | Moved to PW.4.1/PW.4.4 | PW.4.1, PW.4.4 |
| PW.5.2 | Demoted to PW.5.1 example | PW.5.1 |

## Program linkage

- **Quarterly re-audit** (`QUARTERLY_REAUDIT.md`) checks this table and the
  risk register; **game days** (`GAME_DAY_CALENDAR.md`) exercise the controls;
  **metrics** (`SECURITY_METRICS.md`) track the trend; **handoff** reproduces
  the evidence cold. `tests/test_round6.py` asserts all 42 active IDs are
  present with owner/state/action and the 5 legacy IDs are mapped.
