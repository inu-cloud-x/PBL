# E3 — real Pod admission and lifecycle

Before webhook registration: `python3 scripts/evaluate.py manual`. After registration and protected deployment: `python3 scripts/evaluate.py full`. Both operate exclusively in newly created project namespaces. Coverage snapshots contain raw runtime observations and Pod UIDs. Rejected requests are separate from Running Pod coverage. Correct B4 templates are tested before introducing a changed startup configuration. The outage and invalid-policy tests restore their project configuration in finally blocks.
