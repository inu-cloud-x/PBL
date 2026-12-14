"""Collect one episode before any subsequent chain reset."""

import json
import sys
import time
from pathlib import Path

from detector.collectors.live import approvals, audit, transfers
from services.kcg_logging import get_logger

ROOT = Path(__file__).resolve().parents[1]
log = get_logger("episode_collector")


def main() -> None:
    episode_id, start, end = sys.argv[1:4]
    state = json.loads((ROOT / ".runtime/chain-state.json").read_text())
    log.info("episode collection started episode_id=%s chain_execution_id=%s", episode_id, state["chain_execution_id"])
    audit_events = audit(state, episode_id, start, end)
    if "--delay-approval" in sys.argv[4:]:
        chain_events = transfers(state, episode_id)
        time.sleep(2)
        approval_events = approvals(state, episode_id)
    else:
        approval_events = approvals(state, episode_id)
        chain_events = transfers(state, episode_id)
    events = audit_events + chain_events + approval_events
    target = ROOT / ".runtime/episodes" / episode_id / "events.jsonl"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
    log.info("normalized events stored episode_id=%s path=%s audit=%d approval=%d transfer=%d",
             episode_id, target, len(audit_events), len(approval_events), len(chain_events))
    print(json.dumps({"episode_id": episode_id, "chain_execution_id": state["chain_execution_id"],
                      "counts": {k: sum(e["kind"] == k for e in events)
                                 for k in ("audit", "approval", "transfer")}}))


if __name__ == "__main__":
    main()
