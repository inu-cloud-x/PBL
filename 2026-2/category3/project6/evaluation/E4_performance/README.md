# E4 — actual performance

Manual configurations are measured by `python3 scripts/evaluate.py performance B0 B2 B3 B4` before admission registration, followed by `python3 scripts/evaluate.py performance B5` after registration. Each repeat uses a fresh Pod/JVM at the same CPU/memory limits and runs internal timers over real transactions. Direct loopback HTTP invocation avoids an API-proxy query-forwarding failure observed in this cluster. API invocation time is excluded from internal transaction timings.

Three repeats/configuration; 5 warm-up and 30 measured restorations each; 20 measured committed transfers plus 20 interleaved queries/run. Raw arrays include outliers. `../raw/benchmark-B*-*.json` contains measurements; `scripts/generate_figures.py` aggregates them without substituting predictions or dropping slow results. Pod Ready timestamps, application startup and deployment wall time are kept as different quantities. Memory is an end-of-workload cgroup snapshot, not a peak.
