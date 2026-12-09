# 4.x → 5.x migration cheat sheet

| 4.x | 5.x |
|---|---|
| `/var/ossec/etc/rules/local_rules.xml` | no rule files on the manager; rules are documents in `wazuh-threatintel-rules` |
| XML decoders in `/var/ossec/etc/decoders/` | YAML decoders in `wazuh-threatintel-decoders`, edited in Ruleset management |
| `wazuh-logtest` on the manager | Log test page (Ruleset management → Log test) |
| rule IDs 100000-120000 | UUIDs; title + integration identify the rule |
| `<if_sid>`, `<if_matched_sid>`, `frequency` | single-event Sigma rules; counting moves to monitors on findings |
| `<group>` | `tags` (`attack.*` only) + `mitre` block |
| alert level 0-15 | `informational`, `low`, `medium`, `high`, `critical` |
| CDB lists | KVDBs |
| `wazuh-alerts-4.x-*` | `wazuh-events-v5-*` (events) and `wazuh-findings-v5-*` (findings) |
| `/var/ossec/etc/ossec.conf` on the manager | `/var/wazuh-manager/etc/wazuh-manager.conf` (agent side is still `ossec.conf`) |

## Converting a 4.x rule

4.x:

```xml
<rule id="100510" level="10">
  <if_sid>5715</if_sid>
  <user>^root$</user>
  <description>SSH login as root accepted</description>
  <mitre><id>T1078.003</id></mitre>
</rule>
```

5.x (see `integrations/linux-auth-hardening/rules/ssh-root-login-accepted.yml`):

```yaml
level: high
logsource:
  product: linux-auth-hardening
detection:
  condition: selection
  selection:
    wazuh.integration.name: system-auth
    process.name|startswith: sshd
    event.action: logged-in
    event.outcome: success
    user.name: root
tags: [attack.initial-access, attack.t1078, attack.t1078.003]
```

The `if_sid 5715` parent becomes explicit field conditions, because there is no rule
chaining: the decoder's `event.action` does the job the parent rule used to do.
