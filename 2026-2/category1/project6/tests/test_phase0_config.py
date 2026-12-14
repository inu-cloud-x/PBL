from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_audit_policy_excludes_bodies_for_every_rule():
    policy = yaml.safe_load((ROOT / "infra/audit/audit-policy.yaml").read_text())
    assert policy["kind"] == "Policy"
    assert "RequestReceived" in policy["omitStages"]
    assert policy["rules"]
    assert all(rule["level"] == "Metadata" for rule in policy["rules"])
    resources = {
        resource
        for rule in policy["rules"]
        for group in rule.get("resources", [])
        for resource in group["resources"]
    }
    assert {"secrets", "serviceaccounts", "pods", "pods/exec", "roles", "rolebindings"} <= resources


def test_kind_api_is_loopback_and_audit_mounts_exist():
    config = yaml.safe_load((ROOT / "infra/kind/cluster.yaml").read_text())
    assert config["networking"]["apiServerAddress"] == "127.0.0.1"
    node = config["nodes"][0]
    assert node["role"] == "control-plane"
    assert len(node["extraMounts"]) == 2
    assert "audit-policy-file:" in node["kubeadmConfigPatches"][0]


def test_namespace_manifest_contains_only_project_namespaces():
    docs = list(yaml.safe_load_all((ROOT / "infra/k8s/namespaces.yaml").read_text()))
    assert {doc["metadata"]["name"] for doc in docs} == {"chain", "web", "wallet"}
    assert all(doc["metadata"]["labels"]["app.kubernetes.io/part-of"] == "kubechainguard" for doc in docs)
