# Wazuh 5.x Detection-as-Code

![validate-content](https://github.com/sriramveeravalli17/wazuh5-detection-as-code/actions/workflows/validate.yml/badge.svg)

Detection engineering on **Wazuh 5.0**, the release that moved detection from the manager
to the indexer: YAML decoders in the engine, Sigma-style rules run by Security Analytics
detectors, and content managed through **Draft → Test → Custom** spaces instead of
`local_rules.xml`.

This repo keeps that content in git, checks it offline and in CI, and documents how it
gets promoted into a running lab. It is the 5.x companion of my 4.x project,
[wazuh-siem-soc-platform](https://github.com/sriramveeravalli17/wazuh-siem-soc-platform).

## What's inside

| | |
|---|---|
| **2 custom integrations** | `linux-auth-hardening` (9 rules) and `fail2ban` (decoder + rule) |
| **MITRE ATT&CK mapping** | every rule carries `tactic` / `technique` ids and `attack.*` tags |
| **Fixtures** | 13 Log test cases: raw line, location, decoded fields, expected rule (incl. negatives) |
| **Offline validator** | schema, engine limits, condition logic and a small Sigma evaluator |
| **CI** | GitHub Actions runs the validator on every push |
| **Agent setup** | idempotent script that enables auditd and adds the needed `localfile` blocks |
| **Docs** | architecture, content lifecycle, engine gotchas, 4.x → 5.x cheat sheet |

## Architecture

```mermaid
flowchart LR
    A[Agent<br/>auth.log, audit.log,<br/>syslog, fail2ban.log] --> B[Engine decoders<br/>system-auth, auditd,<br/>fail2ban]
    B --> C[(wazuh-events-v5-*)]
    C --> D[Detectors<br/>custom rules]
    D --> E[(wazuh-findings-v5-*)]
    E --> F[Dashboard<br/>Threat Hunting / MITRE]
    G[git + CI] -->|Draft → Test → Custom| D
    G -->|Draft → Test → Custom| B
```

Details: [docs/architecture.md](docs/architecture.md)

## Detections

| Rule | Level | ATT&CK | Source |
|---|---|---|---|
| SSH login as root accepted | high | T1078.003 | system-auth |
| SSH attempt for a non-existent user | low | T1110.001 | system-auth |
| SSH MaxAuthTries exceeded | medium | T1110.001 | system-auth |
| Failed root login recorded by auditd | medium | T1110 | auditd |
| Interactive root shell through sudo | medium | T1548.003 | system-auth |
| Local user created with a login shell | medium | T1136.001 | system-auth |
| User added to a privileged group (sudo, wheel, docker, lxd...) | high | T1098 | system-auth |
| Root password changed | medium | T1098 | system-auth |
| USB mass storage device connected | low | T1052.001, T1091 | linux (kernel) |
| Fail2ban banned an address | low | T1110 | fail2ban (custom decoder) |

Each rule pins `wazuh.integration.name`, so it only evaluates events from the decoder it was
written for, whichever detector it is attached to.

## Screenshots

| | |
|---|---|
| **Overview**<br/>![Overview](screenshots/01-overview.jpg) | **Ruleset management**<br/>![Ruleset management](screenshots/02-ruleset-management.jpg) |
| **Decoders (standard space)**<br/>![Decoders](screenshots/03-decoders.jpg) | **Rules (standard space)**<br/>![Rules](screenshots/04-rules.jpg) |
| **Log test: auditd USER_LOGIN decoded**<br/>![Log test](screenshots/05-log-test.jpg) | **Detectors (one per integration)**<br/>![Detectors](screenshots/06-detectors.jpg) |
| **KVDBs (lookup tables)**<br/>![KVDBs](screenshots/07-kvdbs.jpg) | |

## Repository layout

```
integrations/
  linux-auth-hardening/
    integration.yml          # manifest: what the integration ships
    rules/*.yml              # one Sigma-style rule per file
    tests/fixtures.yml       # Log test cases
  fail2ban/
    integration.yml
    decoders/fail2ban.yml    # engine decoder (no stock fail2ban decoder in 5.0)
    rules/fail2ban-ban.yml
    tests/fixtures.yml
scripts/
  validate_content.py        # offline checks + fixture runner (used by CI)
  setup-agent-sources.sh     # auditd + localfile setup on a Linux agent
config/
  agent-localfiles.xml       # the localfile blocks the content depends on
docs/
  architecture.md
  content-lifecycle.md
  engine-notes.md
  migration-4x-to-5x.md
.github/workflows/validate.yml
```

## Quick start

```bash
git clone https://github.com/sriramveeravalli17/wazuh5-detection-as-code.git
cd wazuh5-detection-as-code
pip install pyyaml
python3 scripts/validate_content.py
# checked 10 rules and 13 fixture cases
# all checks passed
```

On each Linux agent:

```bash
sudo ./scripts/setup-agent-sources.sh
```

Then follow [docs/content-lifecycle.md](docs/content-lifecycle.md) to create the
integrations in the Draft space, promote them to Test, run the fixtures in Log test,
promote to Custom and attach a detector.

## Validation status

| Item | Status |
|---|---|
| Decoded fields in `linux-auth-hardening/tests/fixtures.yml` | captured from Log test on Wazuh 5.0 (standard decoders) |
| Rule logic against those fields | passes the offline evaluator and CI |
| Rules in the Custom space + detector | next step |
| `decoder/fail2ban/0` | written, Log test pending in the Test space |
| End-to-end findings from enrolled agents | agents being enrolled |

## Lessons learned

The full list is in [docs/engine-notes.md](docs/engine-notes.md). The short version:

- **Check the standard decoders first.** 5.0 ships 500+ of them. Most of what I needed was a
  rule on fields `system-auth` and `auditd` already produce, not a new decoder.
- **Regex fails quietly.** Backslash escapes, mid-pattern anchors and trailing `-` in a
  character class save fine and never match. Character classes (`[.]`, `[[]`) work.
- **Fields have types.** `regex_extract()` gives text; numeric fields need `parse_long()`.
- **Only `attack.*` tags, only ASCII, 1000 characters per value.** The validator enforces these.
- **Keep counting out of rules.** Single-event rules plus a monitor on findings are easier to
  test than threshold logic inside a rule.
- **A rule that passes Log test can still never fire** if the agent does not collect the file
  or the detector reads a different index. Check the data path first.

## Roadmap

- [ ] Promote both integrations to Custom and run them on a dedicated detector
- [ ] Alerting monitor for SSH brute force volume on the findings index
- [ ] Port the Docker, FIM and Windows packs from the 4.x project
- [ ] Script the Draft upload through the Security Analytics API instead of the editor
- [ ] ATT&CK Navigator layer generated from the rule files

## License

MIT
