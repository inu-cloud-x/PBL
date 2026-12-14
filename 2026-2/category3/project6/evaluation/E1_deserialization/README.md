# E1 — benign object filtering

Run `python3 scripts/e1_baselines.py` from the project root after building the runner and preparing the reviewed policy. B0 is a separate baseline Pod; B1/B2 use the hardened runner. `baseline/B*.log` and `../raw/e1-B*.json` preserve actual results. The unauthorized-filter rejection metric counts native REJECTED callbacks, not a post-read ClassCastException. No RCE test is included.
