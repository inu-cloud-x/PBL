# E2 — artifact approval

Run `python3 scripts/deploy_client.py exec e2` with signed test artifacts and copy `.state/work/e2.json` to `evaluation/raw/e2.json`. Nine negative cases plus one approved A case are exercised under B0/B2/B3/B4. The retained-type tamper changes the serialized channel name from A to B; the normal SDK can initialize it and query B's actual ledger. D2 rejects its hash against the original signed manifest. The original measured artifacts are retained under `evaluation/raw/measured-artifacts/`.
