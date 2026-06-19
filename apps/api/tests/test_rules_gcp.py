def test_firewall_public_sensitive_port(rule_ids):
    ids = rule_ids(
        {"type": "compute.firewalls", "name": "fw", "ports": [22], "sourceRanges": ["0.0.0.0/0"]},
        "gcp",
    )
    assert "gcp.firewall-public-sensitive-port" in ids


def test_default_network(rule_ids):
    ids = rule_ids(
        {"type": "compute.instances", "name": "vm", "network": "projects/p/global/networks/default"},
        "gcp",
    )
    assert "gcp.default-network" in ids


def test_gcs_public(rule_ids):
    ids = rule_ids(
        {"type": "storage.buckets", "name": "b", "iam_bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]},
        "gcp",
    )
    assert "gcp.gcs-public" in ids


def test_cloudsql_public(rule_ids):
    ids = rule_ids({"type": "sqladmin.instances", "name": "db", "ipv4_enabled": True}, "gcp")
    assert "gcp.cloudsql-public" in ids


def test_primitive_role(rule_ids):
    ids = rule_ids(
        {"type": "iam.googleapis.com/Policy", "name": "p", "bindings": [{"role": "roles/owner", "members": ["user:x"]}]},
        "gcp",
    )
    assert "gcp.primitive-role" in ids


def test_public_iam_binding(rule_ids):
    ids = rule_ids(
        {"type": "iam.googleapis.com/Policy", "name": "p", "bindings": [{"role": "roles/viewer", "members": ["allAuthenticatedUsers"]}]},
        "gcp",
    )
    assert "gcp.public-iam-binding" in ids
