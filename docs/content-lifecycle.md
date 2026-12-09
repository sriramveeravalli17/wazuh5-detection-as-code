# Content lifecycle: git → Draft → Test → Custom → detector

```mermaid
flowchart LR
    G[git<br/>integrations/*] -->|validate_content.py| V{CI green?}
    V -- no --> G
    V -- yes --> D[Draft space<br/>paste YAML in the editor]
    D -->|Promote| T[Test space]
    T -->|Log test with fixtures| L{fields + rule<br/>as expected?}
    L -- no --> G
    L -- yes --> C[Custom space]
    C --> DT[Detector<br/>custom rules only]
    DT --> F[(findings)]
```

## Steps

1. **Write in git.** One folder per integration: `integration.yml`, `decoders/`, `rules/`,
   `tests/fixtures.yml`.
2. **Validate offline.** `python3 scripts/validate_content.py` checks the schema, the engine
   limits and runs every fixture against the rules. CI runs the same script on each push.
3. **Create the integration in Draft.** Ruleset management → space **Draft** → create the
   integration first. The decoder editor keeps *Create decoder* disabled until an
   integration is chosen.
4. **Paste decoders, then rules.** Decoders need a root decoder set on the space
   (Overview → Actions → Edit → Settings).
5. **Promote Draft → Test.** The Draft space cannot be tested.
6. **Log test.** Set *Location* to the file the agent reads (`/var/log/auth.log`,
   `/var/log/audit/audit.log`...), paste only the raw line (no labels, no prefixes) and
   compare the normalized JSON with `expect_fields` in the fixture. Pick the integration
   under *Detection* to see which rule matches.
7. **Promote Test → Custom.**
8. **Detector.** Create a detector on the right `wazuh-events-v5-*` index with the custom
   rules. A detector cannot mix Standard and Custom rules, so custom content gets its own
   detector.

## Thresholds

Rules are single-event. Counting (for example "20 `ssh-invalid-user` findings from one
`source.ip` in 5 minutes") is done on the findings index with an alerting monitor, which
keeps the rules simple and testable with one line each.
