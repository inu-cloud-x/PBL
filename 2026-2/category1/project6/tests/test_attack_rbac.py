from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_vulnerable_role_is_narrow_and_explicit():
    docs = list(yaml.safe_load_all((ROOT / "infra/k8s/vulnerable-rbac.yaml").read_text()))
    role, binding = docs
    assert role["kind"] == "Role" and role["metadata"]["namespace"] == "wallet"
    assert role["rules"] == [{"apiGroups": [""], "resources": ["secrets"],
                              "resourceNames": ["treasury-key"], "verbs": ["get"]}]
    assert binding["kind"] == "RoleBinding"
    assert binding["metadata"]["namespace"] == "wallet"
    assert binding["subjects"] == [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "web"}]
