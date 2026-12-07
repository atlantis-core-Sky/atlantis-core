![Atlantis-NEXUS Logo](docs/images/logo.png)

# Atlantis-NEXUS

Atlantis-NEXUS is a local-first defensive security suite for a home lab or a
network you are authorized to monitor. A Rust core orchestrates Python defense
modules, exposes a localhost API, and can use a local Ollama model for chat and
data-grounded answers. A separate React interface can talk to that API.

It is active development software, not a production-hardened security product
and not a replacement for an antivirus, firewall appliance, or professional
monitoring service.

## Human gate

Automated detections do not block IP addresses by themselves. They create
block or unblock proposals in a queue. A human approves or rejects each
proposal from the terminal menu or the token-guarded API.

Per-source autopilot exists in the gate configuration, but it is off by
default. Manual defender actions and direct API defender calls are separate
from automated proposals and still change firewall state when invoked.

## What it does

- **Vigia and Radar** scan and track devices on the local network.
- **ARP Detective** compares ARP replies with the validated Vigia baseline.
  Unknown replies are observed, not trusted. A known-device MAC mismatch is
  HIGH severity; a gateway MAC mismatch is CRITICAL.
- **Defender** manages iptables rules for manual actions and approved
  proposals. It needs sufficient privileges and a working iptables setup.
- **Honeypots** provide fake SSH, HTTP, FTP, and SMB services and log
  connection and credential attempts.
- **Zombie** is a heuristic file scanner with quarantine support. It is not a
  signature antivirus and does not prove that a file is safe or malicious.
- **Traffic Analyzer** applies connection and packet heuristics, correlates
  addresses with threat intelligence, and proposes blocks through the gate.
- **Threat Intel** stores indicators from Feodo Tracker, SSL Blacklist, Tor
  exit nodes, and URLhaus. Feed volume and availability vary. Tor exits are
  stored as intelligence and are not proposed merely for being Tor exits.
  URLhaus needs a free abuse.ch Auth-Key.
- **Anomaly Detection** trains an Isolation Forest on Atlantis event logs
  using event, connection, byte-ratio, port-history, port-entropy, and
  per-device history features. Its score is relative, not a probability and
  not a zero-day guarantee.
- **IA Cerebro** provides Safe Mode chat without actions and Active Mode
  answers grounded in Atlantis data. Active Mode rejects numeric claims that
  are not present in its data context. Chat block and unblock requests become
  human-gate proposals; scans are read-only.
- **Memory** stores its device and event records with AES-256-GCM. Other logs,
  queues, baselines, and state files under `data/` are local plaintext unless a
  module explicitly encrypts them.

Atlantis is local-first, not fully offline. Threat-intel updates, package
installation, model downloads, and network scans make outbound connections.

## Architecture

- `src/` contains the Rust core, localhost API, encrypted memory, task
  manager, and orchestration layer.
- `scripts/defensa/` contains the Python defense modules.
- `atlantis-ui/` contains the optional React interface.
- `data/` contains local runtime state, logs, baselines, queues, model files,
  and generated secret files. Runtime secrets are ignored by Git.
- The API binds to `127.0.0.1:8080`.
- Ollama is expected on its local port, `11434`.

## Requirements

- Linux or WSL. The installer assumes an apt-based system.
- Python 3.10 or newer recommended, with `pip` and `venv`.
- A current stable Rust toolchain. The project uses Rust edition 2021 and
  does not declare a minimum `rust-version`.
- Node.js and npm for the optional React interface.
- Ollama running locally with at least one installed model. The Rust core
  exits during startup if Ollama is unreachable.
- `nmap`, `tcpdump`, `arp-scan`, and `iptables` for the relevant modules.
- Elevated privileges for raw sockets, firewall changes, and ports below 1024.

## Installation

    git clone https://github.com/atlantis-core-Sky/atlantis-core.git
    cd atlantis-core
    chmod +x install.sh
    ./install.sh

The installer uses `sudo apt-get` for system tools, installs Rust through
rustup if Cargo is missing, creates `atlantis-venv`, installs Python
dependencies, builds the Rust core in release mode, installs frontend
dependencies, and creates runtime data directories.

It does not install Python, Node.js, npm, Ollama, or an Ollama model.

## Running

    source atlantis-venv/bin/activate
    cargo run

The core asks whether to start the web interface. Answering no opens the
terminal menu. Answering yes starts the advanced honeypots, traffic analyzer,
and a threat-intel update, then runs the API in the foreground at
`http://127.0.0.1:8080`.

That web startup uses HTTP port 8081, FTP port 21, and SMB port 445 for the
advanced honeypots. Ports 21 and 445 normally require elevated privileges and
can expose fake services to the local network.

The React interface is separate. In another terminal:

    cd atlantis-ui
    VITE_ATLANTIS_API_TOKEN=your-local-token npm run dev

Then open `http://localhost:5173`. The Vite token must match the API token.
Vite environment values are visible to the browser, so use this only locally.

## Configuration

- Brain model: `ATLANTIS_BRAIN_MODEL`, then `data/brain_config.json`, then the
  built-in default `nemotron-heretic:latest`. If the configured model is not
  installed, IA Cerebro warns and falls back to an installed model when one is
  available.
- Memory key: `ATLANTIS_MEMORY_KEY` as base64 for 32 bytes, then
  `data/.memory_key`. If neither exists, Atlantis generates the file with
  owner-only permissions.
- API token: `ATLANTIS_API_TOKEN`, then `data/.api_token`. If neither exists,
  Atlantis generates the file with owner-only permissions.
- URLhaus: `ABUSE_AUTH_KEY`, then `data/.abuse_auth_key`. Without a key,
  URLhaus contributes no indicators.
- Human gate: `data/gate_config.json` controls per-source autopilot, which is
  off by default. `data/trust_list.json` contains targets that automated
  sources must not propose for blocking.

Never commit generated secret files or local runtime data.

## Safety and limits

- Run Atlantis only on systems and networks you own or are authorized to
  monitor.
- Honeypot logs can contain attempted usernames and passwords. Treat them as
  sensitive data.
- Firewall changes can lock out legitimate devices or the operator. Review
  every proposal before approving it.
- In proot, containers, or other restricted environments, iptables, raw
  sockets, ARP capture, and ports below 1024 may be unavailable. Affected
  modules can fail or run in a degraded mode.
- Threat-intel indicators can be stale, incomplete, or wrong. An indicator is
  evidence to review, not proof of malicious activity.
- Anomaly detection quality depends on the size and quality of the local event
  corpus used for training.
- The API is designed for localhost. Do not expose it through port forwarding
  or a reverse proxy without a separate security review.
- Protect the whole `data/` directory. Encrypted memory does not make every
  Atlantis log or state file encrypted.

## Development status

Atlantis-NEXUS is version 0.3.0 and is being reopened and hardened in phases.
Interfaces, module behavior, and runtime files may change.

Basic checks:

    cargo test
    cargo build

## Documentation

- [Technical details](DETAILS.md)
- [Human-gate demo](DEMO.md)

## License

MIT
