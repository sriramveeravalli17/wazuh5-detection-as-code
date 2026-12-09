# Architecture

Wazuh 5.x moved detection out of the manager. The manager's engine only **normalizes**
events; **detection** runs on the indexer as scheduled Security Analytics detectors.

```mermaid
flowchart LR
    subgraph Endpoint
        A[Wazuh agent<br/>localfile, FIM, SCA, inventory]
    end
    subgraph Manager["Manager - engine"]
        B[Root decoder<br/>decoder/core-wazuh-message/0]
        C[Integration decoders<br/>system-auth, auditd, fail2ban...]
        D[Enrichment<br/>GeoIP, IOC KVDBs]
    end
    subgraph Indexer
        E[(wazuh-events-v5-*<br/>by category)]
        F[Detectors<br/>Sigma-style rules]
        G[(wazuh-findings-v5-*)]
        H[(wazuh-threatintel-rules<br/>-decoders / -kvdbs)]
    end
    I[Dashboard<br/>Threat Hunting, MITRE, Ruleset management, Log test]

    A -- 1514/tcp --> B --> C --> D --> E
    E --> F --> G --> I
    H -. content .-> C
    H -. content .-> F
    I -. Draft / Test / Custom .-> H
```

| Stage | Where | What it does | 4.x equivalent |
|---|---|---|---|
| Collect | agent | `localfile`, FIM, SCA, syscollector | same |
| Normalize | manager engine | YAML decoders map raw text to ECS/WCS fields (`source.ip`, `user.name`, `event.action`) | XML decoders in `/var/ossec/etc/decoders` |
| Enrich | manager engine | GeoIP, IOC lookups from KVDBs into `wazuh.threat.*` | CDB lists |
| Index | indexer | one index family per category; unclassified events are not indexed by default | `wazuh-alerts-*` (only alerts) |
| Detect | indexer | detectors run rules on a schedule and write findings | `analysisd` + `local_rules.xml` |

Two consequences shaped this repo:

1. **Rules see fields, not text.** A rule is only as good as the decoder in front of it,
   so every fixture records the decoded fields, not just the raw line.
2. **Content is data in the indexer.** There is no rule file on the manager to edit or
   back up, so the source of truth has to live in git and be pushed through the
   Draft → Test → Custom spaces.

## Lab layout

| VM | Role |
|---|---|
| manager | Wazuh 5 manager + engine |
| indexer | single-node indexer: content indices, events, detectors, findings |
| dashboard | Ruleset management, Log test, Threat Hunting |

The three components run as separate VMs on a Rocky Linux KVM hypervisor, on an isolated
lab network. Agents are being enrolled next; until then all content is validated through
Log test with the fixtures in `integrations/*/tests/`.
