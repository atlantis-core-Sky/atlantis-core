#!/usr/bin/env python3
"""
proposals.py - The human gate for automated blocks (Phase 2).

Every automated module in Atlantis used to block IPs on its own.
Now automated triggers only PROPOSE a block here; a human approves
or rejects each proposal, and only approvals reach the Defender.

Queue:  data/pending_actions.json   (JSON array, whole-file load/save)
Trust:  data/trust_list.json        ({"ips": [...], "macs": [...]})
Config: data/gate_config.json       ({"autopilot": {"<source>": false}})

Autopilot is OFF by default for every source. If a source's autopilot
is explicitly enabled, its proposals execute immediately - and are
still recorded here, so the audit trail is complete either way.

CLI (house contract: --json):
    proposals.py --propose IP --reason "..." --source detective_arp [--json]
    proposals.py --list [--status pending] [--json]
    proposals.py --approve ID [--json]
    proposals.py --reject ID [--json]
"""

import argparse
import json
import sys
import uuid
from datetime import datetime
from pathlib import Path

BASE_PATH = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_PATH / "data"
QUEUE_FILE = DATA_DIR / "pending_actions.json"
TRUST_FILE = DATA_DIR / "trust_list.json"
CONFIG_FILE = DATA_DIR / "gate_config.json"


def _load_json(path, default):
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def _save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def load_queue():
    q = _load_json(QUEUE_FILE, [])
    return q if isinstance(q, list) else []


def is_trusted(ip):
    trust = _load_json(TRUST_FILE, {})
    return ip in trust.get("ips", [])


def autopilot_enabled(source):
    cfg = _load_json(CONFIG_FILE, {})
    return bool(cfg.get("autopilot", {}).get(source, False))


def _execute(action, ip):
    """Run the Defender for real. Returns (ok, detail)."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from el_defensor import DefenderController
        controller = DefenderController(verbose=False, json_output=True)
        if action == "unblock_ip":
            ok = bool(controller.unblock_ip(ip))
        else:
            ok = bool(controller.block_ip(ip))
        return ok, "defender executed" if ok else "defender reported failure"
    except Exception as e:
        return False, f"defender error: {e}"


def propose_action(action, ip, reason, source):
    """The funnel: every automated block/unblock request lands here first."""
    now = datetime.now().isoformat()
    if action == "block_ip" and is_trusted(ip):
        return {"status": "skipped_trusted", "target": ip, "source": source,
                "reason": reason, "timestamp": now}
    queue = load_queue()
    decided = None
    for existing in queue:
        if existing.get("action") == action and existing.get("target") == ip:
            if existing.get("status") == "pending":
                dup = dict(existing)
                dup["status"] = "already_pending"
                return dup
            if existing.get("status") in ("approved", "rejected"):
                decided = existing
    if decided is not None:
        # A human decision sticks: automated sources do not re-propose it.
        dup = dict(decided)
        dup["decided_status"] = decided.get("status")
        dup["status"] = "already_decided"
        return dup
    proposal = {
        "id": "prop-" + datetime.now().strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6],
        "timestamp": now,
        "action": action,
        "target": ip,
        "reason": reason,
        "source": source,
        "status": "pending",
    }
    if autopilot_enabled(source):
        ok, detail = _execute(action, ip)
        proposal["status"] = "approved"
        proposal["decided_at"] = datetime.now().isoformat()
        proposal["decided_by"] = f"autopilot:{source}"
        proposal["execution"] = {"ok": ok, "detail": detail}
    queue.append(proposal)
    _save_json(QUEUE_FILE, queue)
    return proposal


def propose_block(ip, reason, source):
    return propose_action("block_ip", ip, reason, source)


def propose_unblock(ip, reason, source):
    return propose_action("unblock_ip", ip, reason, source)


def list_proposals(status=None):
    q = load_queue()
    if status:
        q = [p for p in q if p.get("status") == status]
    return q


def _decide(proposal_id, approve, decided_by="human"):
    queue = load_queue()
    for p in queue:
        if p.get("id") == proposal_id:
            if p.get("status") != "pending":
                return {"error": f"proposal {proposal_id} is not pending (status: {p.get('status')})"}
            p["decided_at"] = datetime.now().isoformat()
            p["decided_by"] = decided_by
            if approve:
                ok, detail = _execute(p.get("action", "block_ip"), p["target"])
                p["status"] = "approved"
                p["execution"] = {"ok": ok, "detail": detail}
            else:
                p["status"] = "rejected"
            _save_json(QUEUE_FILE, queue)
            return p
    return {"error": f"proposal {proposal_id} not found"}


def approve_proposal(proposal_id):
    return _decide(proposal_id, True)


def reject_proposal(proposal_id):
    return _decide(proposal_id, False)


def main():
    parser = argparse.ArgumentParser(description="Atlantis human gate: block/unblock proposals")
    parser.add_argument("--propose", metavar="IP", help="Propose blocking this IP")
    parser.add_argument("--propose-unblock", metavar="IP", help="Propose unblocking this IP")
    parser.add_argument("--reason", default="", help="Why this action is proposed")
    parser.add_argument("--source", default="manual", help="Module proposing the action")
    parser.add_argument("--list", action="store_true", help="List proposals")
    parser.add_argument("--status", default=None, help="Filter --list by status")
    parser.add_argument("--approve", metavar="ID", help="Approve a proposal (executes the block)")
    parser.add_argument("--reject", metavar="ID", help="Reject a proposal")
    parser.add_argument("--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if args.propose:
        result = propose_block(args.propose, args.reason, args.source)
    elif args.propose_unblock:
        result = propose_unblock(args.propose_unblock, args.reason, args.source)
    elif args.approve:
        result = approve_proposal(args.approve)
    elif args.reject:
        result = reject_proposal(args.reject)
    elif args.list:
        result = list_proposals(args.status)
    else:
        parser.print_help()
        return 0

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
