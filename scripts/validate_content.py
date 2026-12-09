#!/usr/bin/env python3
"""
Offline checks for Wazuh 5.x detection content, run before anything is pushed to the
Draft space (and in CI on every push).

1. Schema    - required keys, level/status values, UUID ids that are unique, MITRE ids.
2. Engine    - limits that make the Wazuh 5 indexer reject or silently ignore a rule:
               non-ASCII text, values over 1000 characters, more than 32 parentheses or
               128 boolean operators in a condition, non attack.* tags.
3. Logic     - every identifier used in `condition` exists, integrations reference real files.
4. Fixtures  - a small Sigma evaluator runs every tests/fixtures.yml case against the rules
               of its integration and checks that exactly the expected rule fires.

The evaluator only covers what this repo uses (equals, lists, contains, startswith,
endswith, and/or/not/parentheses). The real check is Log test on the dashboard; this
catches mistakes before that step.

Usage: python3 scripts/validate_content.py [integrations_dir]
"""
import re
import sys
import uuid
from pathlib import Path

import yaml

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
MAX_VALUE_LEN = 1000
MAX_PARENS = 32
MAX_OPERATORS = 128

errors: list[str] = []


def err(where, msg):
    errors.append(f"{where}: {msg}")


def walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k)
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_strings(v)


# ---------------------------------------------------------------- schema + engine limits
def check_rule(path: Path, rule: dict, integration: str, seen_ids: dict):
    where = str(path)
    for key in ("id", "level", "status", "logsource", "metadata", "detection", "tags", "mitre"):
        if key not in rule:
            err(where, f"missing key '{key}'")
    try:
        uuid.UUID(str(rule.get("id")))
    except ValueError:
        err(where, "id is not a UUID")
    rid = rule.get("id")
    if rid in seen_ids:
        err(where, f"duplicate id {rid} (also in {seen_ids[rid]})")
    seen_ids[rid] = where
    if rule.get("level") not in LEVELS:
        err(where, f"level must be one of {sorted(LEVELS)}")
    if rule.get("status") not in STATUSES:
        err(where, f"status must be one of {sorted(STATUSES)}")
    if rule.get("logsource", {}).get("product") != integration:
        err(where, f"logsource.product must be the integration name '{integration}'")
    meta = rule.get("metadata", {})
    for key in ("title", "description", "author", "date"):
        if not meta.get(key):
            err(where, f"metadata.{key} is empty")
    for tag in rule.get("tags", []):
        if not tag.startswith("attack."):
            err(where, f"tag '{tag}' rejected: the dashboard only accepts attack.* tags")
    mitre = rule.get("mitre", {})
    for tid in mitre.get("tactic", {}).get("id", []):
        if not re.fullmatch(r"TA\d{4}", tid):
            err(where, f"bad tactic id {tid}")
    for tid in mitre.get("technique", {}).get("id", []) + mitre.get("subtechnique", {}).get("id", []):
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", tid):
            err(where, f"bad technique id {tid}")
    for s in walk_strings(rule):
        if not s.isascii():
            err(where, f"non-ASCII text is rejected by Security Analytics: {s[:40]!r}")
        if len(s) > MAX_VALUE_LEN:
            err(where, f"value longer than {MAX_VALUE_LEN} characters")

    det = rule.get("detection", {})
    cond = det.get("condition", "")
    if cond.count("(") > MAX_PARENS:
        err(where, f"condition has more than {MAX_PARENS} parentheses")
    if len(re.findall(r"\b(and|or|not)\b", cond)) > MAX_OPERATORS:
        err(where, f"condition has more than {MAX_OPERATORS} operators")
    for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cond):
        if name not in ("and", "or", "not") and name not in det:
            err(where, f"condition uses '{name}' but detection has no such block")


# ---------------------------------------------------------------- Sigma evaluator
def field_matches(event: dict, key: str, expected) -> bool:
    field, *mods = key.split("|")
    value = event.get(field)
    if value is None:
        return False
    values = value if isinstance(value, list) else [value]
    wants = expected if isinstance(expected, list) else [expected]
    mod = mods[0] if mods else None
    if mod == "all":
        return all(str(w) in map(str, values) for w in wants)

    def one(v, w):
        v, w = str(v), str(w)
        if mod is None:
            return v == w
        if mod == "contains":
            return w in v
        if mod == "startswith":
            return v.startswith(w)
        if mod == "endswith":
            return v.endswith(w)
        raise ValueError(f"modifier '{mod}' not supported by the offline evaluator")

    return any(one(v, w) for v in values for w in wants)


def block_matches(event: dict, block) -> bool:
    if isinstance(block, list):  # list of maps = OR
        return any(block_matches(event, b) for b in block)
    return all(field_matches(event, k, v) for k, v in block.items())


def rule_matches(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    names = {k: block_matches(event, v) for k, v in det.items() if k != "condition"}
    expr = re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                  lambda m: m.group(0) if m.group(0) in ("and", "or", "not") else str(names[m.group(0)]),
                  det["condition"])
    return bool(eval(expr, {"__builtins__": {}}, {}))  # expr only holds True/False/and/or/not/()


# ---------------------------------------------------------------- main
def main(root: Path):
    seen_ids: dict = {}
    total_rules = total_cases = 0
    for manifest in sorted(root.glob("*/integration.yml")):
        idir = manifest.parent
        name = idir.name
        spec = yaml.safe_load(manifest.read_text())
        if spec.get("title") != name:
            err(str(manifest), f"title must match the folder name '{name}'")
        rules = {}
        for rel in spec.get("rules", []):
            p = idir / rel
            if not p.exists():
                err(str(manifest), f"rule file {rel} not found")
                continue
            r = yaml.safe_load(p.read_text())
            check_rule(p, r, name, seen_ids)
            rules[p.stem] = r
        for rel in spec.get("decoders", []):
            p = idir / rel
            if not p.exists():
                err(str(manifest), f"decoder file {rel} not found")
                continue
            d = yaml.safe_load(p.read_text())
            for key in ("name", "parents", "metadata", "normalize"):
                if key not in d:
                    err(str(p), f"decoder missing '{key}'")
            if not re.fullmatch(r"decoder/[a-z0-9-]+/\d+", str(d.get("name", ""))):
                err(str(p), "decoder name must look like decoder/<name>/<version>")
        on_disk = {p.stem for p in (idir / "rules").glob("*.yml")}
        for orphan in on_disk - set(rules):
            err(str(idir), f"rules/{orphan}.yml is not listed in integration.yml")
        total_rules += len(rules)

        fx = idir / "tests" / "fixtures.yml"
        if not fx.exists():
            err(str(idir), "no tests/fixtures.yml")
            continue
        for case in yaml.safe_load(fx.read_text()):
            total_cases += 1
            event = {k: v for k, v in case["expect_fields"].items()}
            hits = sorted(n for n, r in rules.items() if "detection" in r and rule_matches(r, event))
            want = [case["expect_rule"]] if case.get("expect_rule") else []
            if hits != want:
                err(f"{fx} [{case['name']}]", f"expected {want or 'no match'}, got {hits or 'no match'}")

    print(f"checked {total_rules} rules and {total_cases} fixture cases")
    if errors:
        print(f"\n{len(errors)} problem(s):")
        for e in errors:
            print("  -", e)
        sys.exit(1)
    print("all checks passed")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "integrations"))
