"""Identity, time, and approval correlation on normalized events only."""

from datetime import datetime


def seconds(a: str, b: str) -> float:
    return abs((datetime.fromisoformat(a.replace("Z", "+00:00")) -
                datetime.fromisoformat(b.replace("Z", "+00:00"))).total_seconds())


def approval_matches(transfer: dict, approval: dict, grace: int = 30) -> bool:
    if approval.get("kind") != "approval" or approval.get("approval_status") != "confirmed":
        return False
    fields = ("episode_id", "chain_execution_id", "chain_id", "token_contract",
              "transaction_hash", "treasury_address", "recipient", "amount")
    if any(str(transfer.get(field)).lower() != str(approval.get(field)).lower() for field in fields):
        return False
    # The approval must describe the same transaction time and, if collected
    # after the chain event, arrive within the collection grace window.
    event_gap = seconds(transfer["event_time"], approval["event_time"])
    observed_gap = (datetime.fromisoformat(approval["observed_at"].replace("Z", "+00:00")) -
                    datetime.fromisoformat(transfer["observed_at"].replace("Z", "+00:00"))).total_seconds()
    return event_gap <= grace and observed_gap <= grace


def linkable(secret: dict, transfer: dict, window: int = 600) -> bool:
    secret_time = datetime.fromisoformat(secret["event_time"].replace("Z", "+00:00"))
    transfer_time = datetime.fromisoformat(transfer["event_time"].replace("Z", "+00:00"))
    return (secret["episode_id"] == transfer["episode_id"] and
            secret["chain_execution_id"] == transfer["chain_execution_id"] and
            secret.get("treasury_address", "").lower() == transfer.get("treasury_address", "").lower() and
            secret.get("http_status") == 200 and
            secret.get("resource") == "secrets" and
            secret.get("namespace") == "wallet" and
            ((secret.get("verb") == "get" and secret.get("name") == "treasury-key") or
             (secret.get("verb") in ("list", "watch") and
              secret.get("name") in (None, "", "treasury-key"))) and
            # Anvil block timestamps have whole-second precision while audit
            # timestamps carry microseconds. Allow only this rounding slack.
            -1 <= (transfer_time - secret_time).total_seconds() <= window)
