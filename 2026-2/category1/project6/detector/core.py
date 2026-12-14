"""Offline batch detector. Input contains observables, never ground truth."""

from collections import defaultdict
from datetime import datetime

from detector.correlation import approval_matches, linkable
from services.kcg_logging import get_logger

SUBJECT = "system:serviceaccount:web:web-sa"
AUTHORIZED_SECRET_READERS = {"kubernetes-admin"}
log = get_logger("detector")


def protected_secret_request(event: dict) -> bool:
    """A wallet Secret GET or namespace LIST/WATCH can expose treasury-key."""
    if event.get("namespace") != "wallet" or event.get("resource") != "secrets":
        return False
    if event.get("verb") == "get":
        return event.get("name") == "treasury-key"
    return event.get("verb") in ("list", "watch") and event.get("name") in (None, "", "treasury-key")


def detect(events: list[dict], *, complete: bool = True) -> dict[str, list[dict]]:
    if not complete:
        raise ValueError("Incomplete collection cannot be classified")
    log.info("offline classification started events=%d", len(events))
    alerts = {name: [] for name in ("K01", "K02", "B01", "X01")}
    audits = []
    audit_ids = set()
    for e in events:
        if e.get("kind") != "audit" or e.get("stage") != "ResponseComplete":
            continue
        key = (e["episode_id"], e.get("audit_id"), e["stage"])
        if key not in audit_ids:
            audit_ids.add(key)
            audits.append(e)
    approvals = [e for e in events if e.get("kind") == "approval"]
    transfers = []
    transfer_ids = set()
    for e in events:
        if e.get("kind") != "transfer" or e.get("transaction_status") != 1:
            continue
        key = (e["episode_id"], e["chain_execution_id"], e.get("transaction_hash"),
               e.get("block_hash"), e.get("log_index"))
        if key not in transfer_ids:
            transfer_ids.add(key)
            transfers.append(e)
    seen = set()
    secret_success = []
    for e in audits:
        key = (e["episode_id"], e.get("audit_id"), e["stage"])
        if key in seen:
            continue
        seen.add(key)
        if (e.get("user") and e["user"] not in AUTHORIZED_SECRET_READERS and
                protected_secret_request(e)):
            alerts["K01"].append({"rule": "K01", "episode_id": e["episode_id"],
                                    "chain_execution_id": e["chain_execution_id"],
                                    "event_time": e["event_time"], "audit_id": e.get("audit_id"),
                                    "http_status": e.get("http_status"),
                                    "verb": e.get("verb"), "name": e.get("name")})
            log.info("rule=K01 meaning=unapproved_protected_secret_request episode_id=%s audit_id=%s http_status=%s",
                     e["episode_id"], e.get("audit_id"), e.get("http_status"))
            if e.get("http_status") == 200:
                secret_success.append(e)
    groups = defaultdict(list)
    for e in audits:
        if (e.get("user") == SUBJECT and e.get("namespace") == "wallet" and
                e.get("resource") in ("secrets", "configmaps") and
                e.get("verb") in ("get", "list", "watch")):
            groups[(e["episode_id"], e["chain_execution_id"], e["user"])].append(e)
    for (episode, run, user), group in groups.items():
        ordered = sorted(group, key=lambda e: e["event_time"])
        for i, e in enumerate(ordered):
            start = datetime.fromisoformat(e["event_time"].replace("Z", "+00:00"))
            within = [x for x in ordered[i:] if 0 <= (datetime.fromisoformat(x["event_time"].replace("Z", "+00:00")) - start).total_seconds() <= 60]
            if len(within) >= 5:
                alerts["K02"].append({"rule": "K02", "episode_id": episode,
                                        "chain_execution_id": run, "event_time": e["event_time"],
                                        "user": user, "count": len(within),
                                        "denied_count": sum(x.get("http_status") == 403 for x in within),
                                        "resource_types": sorted({x.get("resource") for x in within})})
                log.info("rule=K02 meaning=repeated_sensitive_resource_requests episode_id=%s count=%d denied_count=%d",
                         episode, len(within), sum(x.get("http_status") == 403 for x in within))
                break
    unauthorized = []
    for t in transfers:
        if t.get("from_address", "").lower() != t.get("treasury_address", "").lower():
            continue
        if not any(approval_matches(t, a) for a in approvals):
            alert = {"rule": "B01", "episode_id": t["episode_id"],
                     "chain_execution_id": t["chain_execution_id"],
                     "event_time": t["event_time"], "transaction_hash": t["transaction_hash"]}
            alerts["B01"].append(alert)
            log.info("rule=B01 meaning=successful_transfer_without_confirmed_approval episode_id=%s tx_hash=%s",
                     t["episode_id"], t["transaction_hash"])
            unauthorized.append(t)
    for s in secret_success:
        for t in unauthorized:
            if linkable(s, t):
                alerts["X01"].append({"rule": "X01", "episode_id": s["episode_id"],
                                        "chain_execution_id": s["chain_execution_id"],
                                        "event_time": t["event_time"],
                                        "audit_id": s.get("audit_id"),
                                        "transaction_hash": t["transaction_hash"]})
                log.info("rule=X01 meaning=secret_access_linked_to_unapproved_transfer episode_id=%s audit_id=%s tx_hash=%s",
                         s["episode_id"], s.get("audit_id"), t["transaction_hash"])
    log.info("offline classification complete K01=%d K02=%d B01=%d X01=%d",
             *(len(alerts[name]) for name in ("K01", "K02", "B01", "X01")))
    return alerts


def baseline(alerts: dict[str, list[dict]], name: str) -> bool:
    rules = {"B0": ("K01", "K02"), "B1": ("B01",),
             "B2": ("K01", "K02", "B01"), "P": ("K01", "K02", "B01", "X01")}[name]
    return any(alerts[r] for r in rules)
