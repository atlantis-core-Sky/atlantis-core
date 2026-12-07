# Atlantis-NEXUS Demo

This demo shows the human gate: an automated detection can propose a block,
but the Defender does not move until a human approves it.

Use a TEST-NET-3 address that has not been decided before. The example below
uses `203.0.113.223`; choose another unused `203.0.113.x` address for repeat
recordings. If the status is `already_decided`, choose another address.

Do not show API tokens, memory keys, Auth-Keys, private addresses, or real
pending proposals while recording.

## Preparation

    source atlantis-venv/bin/activate
    cargo test
    cargo build
    IP=203.0.113.223

## 1. Create a proposal

    python3 scripts/defensa/proposals.py --propose "$IP" --source demo --reason "Recordable human-gate demo" --json

Expected result: the proposal is `pending` and includes a proposal ID.

## 2. Show the pending queue

    python3 scripts/defensa/proposals.py --list --status pending --json | grep -B 2 -A 2 "$IP"

Expected result: only the demo proposal is shown, waiting for a human
decision. The filter keeps unrelated pending proposals off camera.

## 3. Prove the Defender did not move

    grep -c "$IP" data/defensa/defender.log || true

Expected result: `0`, or no match if the log does not exist yet.

## 4. Reject the demo proposal

Copy the proposal ID from step 1:

    ID=prop-YYYYMMDDHHMMSS-xxxxxx
    python3 scripts/defensa/proposals.py --reject "$ID" --json
    python3 scripts/defensa/proposals.py --list --status rejected --json | grep -B 2 -A 2 "$IP"
    grep -c "$IP" data/defensa/defender.log || true

Expected result: the proposal is `rejected`, and the Defender log still has
no entry for the demo address.

## Optional approval path on a PC

Run this only on a machine with working iptables and sufficient privileges.
Use a second unused TEST-NET-3 address:

    IP2=203.0.113.224
    python3 scripts/defensa/proposals.py --propose "$IP2" --source demo --reason "Recordable human-gate approval demo" --json

Copy the new proposal ID, approve it, and verify the rule:

    ID2=prop-YYYYMMDDHHMMSS-xxxxxx
    python3 scripts/defensa/proposals.py --approve "$ID2" --json
    sudo iptables -S | grep "$IP2"

Then propose and approve the unblock, and verify the rule is gone:

    python3 scripts/defensa/proposals.py --propose-unblock "$IP2" --source demo --reason "Clean up human-gate demo" --json
    ID3=prop-YYYYMMDDHHMMSS-xxxxxx
    python3 scripts/defensa/proposals.py --approve "$ID3" --json
    sudo iptables -S | grep "$IP2" || true

On a phone proot or another restricted environment, approval can invoke the
Defender while the iptables rule still fails to land. Record that as degraded
mode, not as a successful block.
