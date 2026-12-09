# Wazuh 5.x engine and Security Analytics: notes from the lab

Things that cost me time while moving content to 5.x. Most of them fail **silently**:
the rule saves, passes review, and never matches.

## Regex in rules

| Pattern | What happens | Use instead |
|---|---|---|
| backslash escapes (`\.`, `\[`, `\d`) | silently never matches | character classes: `[.]`, `[[]`, `[0-9]` |
| case-insensitive flag (`(?i)`, `\|i`) | rejected or ignored | list both cases, or match on a normalized field |
| `^` / `$` in the middle of a pattern | ignored | anchors only at the very start / end |
| empty alternative `(a\|)` | never matches | `(a)?` |
| trailing `-` in a character class `[a-z-]` | breaks the class | put `-` first: `[-a-z]` |
| nested `not` inside `not` | rejected | rewrite with De Morgan |

## Validation limits

- Any field value over **1000 characters** is rejected.
- A condition with more than **32 parentheses** or **128 boolean operators** is rejected.
- Non-ASCII anywhere in a rule (even a right-to-left override character you are trying to
  detect) is rejected by Security Analytics.
- Only `attack.*` tags are accepted; custom tags make the rule fail to save.
- A detector has a maximum number of rules (raised from 200 to 1000 in my setup); big
  packs need several detectors.

`scripts/validate_content.py` checks the ones that can be checked offline.

## Decoders

- `regex_extract()` returns **text**. Writing it straight into a numeric field
  (`process.pid`, `source.port`) fails; extract into a `_tmp.*` field and convert with
  `parse_long()`.
- Temporary fields start with `_` (`_tmp.verb`) and are dropped before indexing.
- Decoders chain through `parents`. Syslog sources hang off `decoder/syslog/0`, which
  already splits out `host.hostname`, `process.name`, `process.pid` and `message`.
- A standard decoder usually already exists (500+ ship with 5.0). Check Log test first;
  most of my "custom decoders" from 4.x turned out to be rules on fields the standard
  decoders already produce.

## Log test

- Paste only the raw line. Any label or timestamp prefix you add changes the decoder path.
- *Location* matters: decoders and integrations key off `wazuh.protocol.location`.
- The JSON output is the contract for the rules. I copy the fields I rely on into
  `tests/fixtures.yml` so a decoder change upstream shows up as a failing test.

## Rules that pass tests but never fire

A rule can match in Log test and still never fire in production when:
- the agent does not collect that file (no `localfile`),
- the event lands in a category index the detector does not read,
- the event is unclassified and unclassified indexing is off.

Check the data path before tuning the rule.
