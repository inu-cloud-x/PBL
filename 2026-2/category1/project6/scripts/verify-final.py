#!/usr/bin/env python3
"""Read-only final gate: local evidence, deliverables, and project-only cluster."""

import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from defense.report import frozen_cp4, summarize as defense_summary  # noqa: E402
from evaluation.report import summarize as detection_summary  # noqa: E402


def command(argv: list[str], *, kube: bool = False) -> subprocess.CompletedProcess:
    import os
    env = {**os.environ, "KUBECONFIG": str(ROOT / ".runtime/kubeconfig")} if kube else None
    return subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=45)


def require(test: bool, label: str) -> None:
    if not test:
        raise RuntimeError(label)
    print(f"PASS {label}")


def local_links() -> None:
    content = (ROOT / "README.md").read_text()
    for link in re.findall(r"\]\(([^)]+)\)", content):
        if link.startswith(("https://", "http://", "mailto:")):
            continue
        path = link.split("#", 1)[0]
        if path:
            require((ROOT / path).exists(), f"README link {path}")


def cluster() -> None:
    context = command(["kubectl", "config", "current-context"], kube=True)
    require(context.returncode == 0 and context.stdout.strip() == "kind-kubechainguard", "dedicated context")
    node = command(["kubectl", "get", "nodes", "-o", "json"], kube=True)
    require(node.returncode == 0 and all(any(c.get("type") == "Ready" and c.get("status") == "True"
                                              for c in item["status"]["conditions"])
                                          for item in json.loads(node.stdout)["items"]), "dedicated node Ready")
    deploy = command(["kubectl", "-n", "web", "get", "deployment/dapp", "-o", "json"], kube=True)
    require(deploy.returncode == 0, "dApp deployment readable")
    dapp = json.loads(deploy.stdout)
    require(dapp["metadata"]["labels"]["app.kubernetes.io/part-of"] == "kubechainguard" and
            dapp["spec"]["template"]["spec"]["automountServiceAccountToken"] is False and
            dapp["status"].get("readyReplicas") == 1, "web Pod hardened and Ready")
    for kind in ("role", "rolebinding"):
        rbac = command(["kubectl", "-n", "wallet", "get", kind, "web-secret-reader",
                        "--ignore-not-found", "-o", "name"], kube=True)
        require(rbac.returncode == 0 and not rbac.stdout.strip(), f"vulnerable {kind} absent")
    for verb, resource in (("get", "secret/treasury-key"), ("list", "secrets"), ("watch", "secrets")):
        auth = command(["kubectl", "auth", "can-i", verb, resource, "-n", "wallet",
                        "--as=system:serviceaccount:web:web-sa"], kube=True)
        require(auth.returncode in (0, 1) and auth.stdout.strip() == "no", f"web-sa {verb} Secret denied")
    clusters = command(["kind", "get", "clusters"])
    require(clusters.returncode == 0 and {"kubechainguard", "sregym-lab"}.issubset(set(clusters.stdout.splitlines())),
            "existing research cluster preserved")


def artifacts() -> None:
    frozen_cp4()
    print("PASS frozen CP4 hashes")
    cp4 = json.loads((ROOT / "results/cp4-evaluation.json").read_text())["episodes"]
    require(detection_summary(cp4) == json.loads((ROOT / "results/cp4-summary.json").read_text()),
            "CP4 60-episode summary reproducible")
    cp5 = json.loads((ROOT / "results/cp5-defense.json").read_text())["episodes"]
    require(len(cp5) == 15 and all(e["status"] == "VALID" for e in cp5), "CP5 15 valid episodes")
    saved = json.loads((ROOT / "results/cp5-defense-summary.json").read_text())
    require(defense_summary(cp5) == {k: v for k, v in saved.items() if k != "cp4_frozen_sha256"},
            "CP5 summary reproducible")
    for path in ("docs/FINAL_REPORT.md", "docs/CP5_DEFENSE_EVALUATION.md",
                 "docs/DEMO_RUNBOOK.md", "docs/PRESENTATION_SCRIPT.md",
                 "docs/SUBMISSION_CHECKLIST.md", "presentation/README.md",
                 "presentation/KubeChainGuard.pptx", "presentation/KubeChainGuard.pdf",
                 "presentation/preview.png", "presentation/recorded-demo.json",
                 "results/cp5-defense.csv"):
        require((ROOT / path).is_file() and (ROOT / path).stat().st_size > 100,
                f"deliverable {path}")
    pptx = ROOT / "presentation/KubeChainGuard.pptx"
    with zipfile.ZipFile(pptx) as archive:
        slides = [n for n in archive.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)]
        require(len(slides) == 11 and archive.testzip() is None, "editable PPTX structure and 11 slides")
    pdf = command(["pdfinfo", "presentation/KubeChainGuard.pdf"])
    require(pdf.returncode == 0 and re.search(r"^Pages:\s+11$", pdf.stdout, re.M) is not None,
            "rendered PDF has 11 pages")
    demo = json.loads((ROOT / "presentation/recorded-demo.json").read_text())
    require(demo.get("mode") == "Recorded Demo" and len(demo.get("cards", [])) == 6,
            "recorded demo marked and complete")
    local_links()


def main() -> None:
    artifacts()
    cluster()
    scan = command([sys.executable, "scripts/check-secrets.py", "--tracked"])
    require(scan.returncode == 0, "tracked secret scan")
    git = command(["git", "status", "-sb"])
    require(git.returncode == 0, "Git status accessible")
    print(git.stdout.strip())


if __name__ == "__main__":
    main()
