"""Subset of DemoToken ABI used by host integration checks."""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
TOKEN_ABI = json.loads((ROOT / "blockchain/out/DemoToken.sol/DemoToken.json").read_text())["abi"]
