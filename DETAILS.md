# Atlantis-NEXUS Technical Details

## Scope

Atlantis-NEXUS is a local-first defensive security suite for a home network,
small lab, or another network the operator is authorized to monitor. It is
active development software, not a production-hardened monitoring product.

Automated detections create proposals. They do not block addresses by
themselves unless a per-source autopilot has been explicitly enabled in the
human-gate configuration. Autopilot is off by default.

## Runtime components

| Component | Role |
| --- | --- |
| Rust core | Terminal menu, localhost API, encrypted memory, task manager, and orchestration |
| Python modules | Network scans, honeypots, traffic analysis, threat intelligence, anomaly detection, and the local AI assistant |
| React interface | Optional browser interface for the localhost API |
| Ollama | Local model runtime required by the Rust core at startup |
| `data/` | Local runtime state, logs, baselines, queues, model files, and generated secret files |

The API binds to `127.0.0.1:8080`. The React development interface is a
separate Vite process and normally uses `http://localhost:5173`.

## Module notes

- **Vigia** scans the local network and can save a validated device baseline.
- **Radar** tracks local-network device observations.
- **ARP Detective** trusts only validated Vigia baseline mappings. Unknown ARP
  replies are observed without being trusted. A known-device MAC mismatch is
  HIGH severity; a gateway MAC mismatch is CRITICAL.
- **Defender** manages iptables rules for manual actions and approved
  proposals. It requires a working iptables setup and sufficient privileges.
- **Honeypots** provide fake SSH, HTTP, FTP, and SMB services and log
  connection and credential attempts. Their logs can contain sensitive data.
- **Zombie** is a heuristic file scanner with quarantine support. It is not a
  signature antivirus.
- **Traffic Analyzer** applies connection and packet heuristics and can
  correlate addresses with threat intelligence. Detections propose blocks
  through the human gate.
- **Threat Intel** stores indicators from Feodo Tracker, SSL Blacklist, Tor
  exit nodes, and URLhaus. Feed volume and availability vary. Tor exits are
  intelligence records, not automatic block proposals. URLhaus requires a
  free abuse.ch Auth-Key.
- **Anomaly Detection** trains an Isolation Forest on Atlantis event logs.
  Features include event timing and type, severity, ports, connection counts,
  byte ratios, and per-device history. The score is relative and depends on
  the quality of the local training corpus.
- **IA Cerebro** uses one configured Ollama model. Safe Mode is chat without
  actions. Active Mode answers from Atlantis data and rejects numeric claims
  that are absent from its data context. Chat block and unblock requests become
  human-gate proposals.
- **Memory** encrypts its device and event records with AES-256-GCM. Other
  logs, queues, baselines, and state files are local plaintext unless a module
  explicitly encrypts them.

## Configuration and secrets

- Brain model: `ATLANTIS_BRAIN_MODEL`, then `data/brain_config.json`, then
  `nemotron-heretic:latest`.
- Memory key: `ATLANTIS_MEMORY_KEY`, then `data/.memory_key`.
- API token: `ATLANTIS_API_TOKEN`, then `data/.api_token`.
- URLhaus key: `ABUSE_AUTH_KEY`, then `data/.abuse_auth_key`.
- Human gate: `data/gate_config.json` and `data/trust_list.json`.

Generated secret files use owner-only permissions and are ignored by Git.
Never commit them or local runtime data.

## Network behavior

Atlantis is local-first, not fully offline. Threat-intel updates, package
installation, model downloads, and network scans make outbound connections.

Starting the web interface also starts the advanced honeypots, traffic
analyzer, and a threat-intel update. The advanced honeypots use HTTP port
8081, FTP port 21, and SMB port 445. The SSH honeypot uses ports 2222-2224.

## Privileges and degraded mode

Raw sockets, packet capture, firewall changes, and ports below 1024 normally
require elevated privileges. In proot, containers, or other restricted
environments, iptables, ARP capture, and low ports may be unavailable.
Affected modules can fail or run in a degraded mode while the API, memory,
dashboard, brain, and unprivileged scans may still work.

## Reopening notes

Atlantis-NEXUS was dormant after April 2026 and was reopened in December 2026
to settle known debt instead of rewriting it from scratch.

- Phase 0 verified that the Rust core, Python environment, and local Ollama
  model still ran.
- Phase 1 removed hardcoded secrets, fixed recent-event ordering, and unified
  the license and version.
- Phase 2 added the human gate for automated block proposals.
- Phase 3 replaced decorative model routing with one configured brain, added
  numeric validation for Active Mode, and routed chat actions through the
  gate.
- Phase 4 verified live threat-intel feeds, replaced weak anomaly features,
  hardened ARP baseline trust, and rewrote the README to match real behavior.
- Phase 5 is portfolio cleanup: honest technical details, a recordable demo,
  and publication of the reopened work.

## Known limits

- Threat-intel indicators can be stale, incomplete, or wrong.
- Anomaly detection quality depends on a real local event corpus.
- Heuristic detection can produce false positives and false negatives.
- The API is designed for localhost and should not be exposed through port
  forwarding or a reverse proxy without a separate security review.
- Protect the whole `data/` directory, including plaintext logs and queues.

## Development checks

    cargo test
    cargo build

Last updated: December 2026.
