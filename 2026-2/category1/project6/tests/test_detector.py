"""Rule invariants, including chain reset collisions and collection failure."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from detector.core import baseline, detect

T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def stamp(offset=0):
    return (T + timedelta(seconds=offset)).isoformat()


def event(kind, **changes):
    value = {"kind": kind, "episode_id": "episode-1", "chain_execution_id": "run-1",
             "chain_id": 31337, "event_time": stamp(), "observed_at": stamp(), "ingested_at": stamp()}
    value.update(changes)
    return value


def secret(status=403, **changes):
    value = event("audit", audit_id="audit-1", stage="ResponseComplete",
                 user="system:serviceaccount:web:web-sa", verb="get", namespace="wallet",
                 resource="secrets", name="treasury-key", http_status=status,
                 treasury_address="0xtreasury")
    value.update(changes)
    return value


def transfer(**changes):
    value = event("transfer", token_contract="0xtoken", transaction_hash="0xhash",
                 treasury_address="0xtreasury", from_address="0xtreasury",
                 recipient="0xrecipient", amount="100", transaction_status=1)
    value.update(changes)
    return value


def approval(**changes):
    value = event("approval", token_contract="0xtoken", transaction_hash="0xhash",
                 treasury_address="0xtreasury", recipient="0xrecipient", amount="100",
                 approval_status="confirmed")
    value.update(changes)
    return value


def test_duplicate_audit_stage():
    a = secret()
    assert len(detect([a, deepcopy(a)])["K01"]) == 1


@pytest.mark.parametrize("status", [403, 200])
def test_secret_access(status):
    assert detect([secret(status)])["K01"][0]["http_status"] == status


def test_operator_read():
    a = secret(200)
    a["user"] = "kubernetes-admin"
    assert not detect([a])["K01"]


@pytest.mark.parametrize("verb", ["list", "watch"])
def test_namespace_secret_enumeration_without_object_name(verb):
    alerts = detect([secret(200, verb=verb, name=None)])
    assert alerts["K01"] and alerts["K01"][0]["verb"] == verb


def test_other_service_account_secret_access():
    assert detect([secret(403, user="system:serviceaccount:batch:reader")])["K01"]


def test_operator_secret_list_allowed():
    assert not detect([secret(200, user="kubernetes-admin", verb="list", name=None)])["K01"]


def test_repeated_enumeration_threshold():
    four = [secret(audit_id=str(i), event_time=stamp(i)) for i in range(4)]
    assert not detect(four)["K02"]
    assert detect(four + [secret(audit_id="4", event_time=stamp(4))])["K02"]


def test_exact_approval():
    assert not detect([transfer(), approval()])["B01"]


def test_missing_approval():
    assert detect([transfer()])["B01"]


def test_same_hash_different_chain_execution():
    assert detect([transfer(chain_execution_id="run-2"), approval()])["B01"]


@pytest.mark.parametrize("field,value", [("recipient", "0xother"), ("amount", "101")])
def test_mismatched_approval(field, value):
    a = approval()
    a[field] = value
    assert detect([transfer(), a])["B01"]


def test_approval_grace():
    assert not detect([transfer(), approval(event_time=stamp(29), observed_at=stamp(29))])["B01"]
    assert detect([transfer(), approval(event_time=stamp(29), observed_at=stamp(31))])["B01"]
    assert detect([transfer(), approval(event_time=stamp(31))])["B01"]


def test_a4_link():
    alerts = detect([secret(200), transfer(event_time=stamp(10))])
    assert all(alerts[r] for r in ("K01", "B01", "X01"))
    assert baseline(alerts, "B2") == baseline(alerts, "P")


def test_block_timestamp_second_precision():
    s = secret(200, event_time=stamp(10.25))
    t = transfer(event_time=stamp(10))
    assert detect([s, t])["X01"]


def test_direct_transfer_no_link():
    assert not detect([transfer()])["X01"]


def test_cross_episode_no_link():
    assert not detect([secret(200), transfer(episode_id="episode-2")])["X01"]


def test_incomplete_collection_rejected():
    with pytest.raises(ValueError):
        detect([], complete=False)


def test_unconfirmed_approval_rejected():
    assert detect([transfer(), approval(approval_status="signed")])["B01"]
