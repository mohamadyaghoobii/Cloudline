def test_generic_public_admin_port(rule_ids):
    ids = rule_ids({"type": "firewall_rule", "name": "fw", "port": 5432, "cidr": "0.0.0.0/0"}, "generic")
    assert "generic.public-admin-port" in ids


def test_generic_public_object_storage(rule_ids):
    ids = rule_ids({"type": "object_storage", "name": "s", "public_access": True}, "generic")
    assert "generic.public-object-storage" in ids


def test_generic_public_database(rule_ids):
    ids = rule_ids({"type": "database", "name": "db", "public": True}, "generic")
    assert "generic.public-database" in ids


def test_generic_broad_identity_policy(rule_ids):
    ids = rule_ids({"type": "iam_policy", "name": "p", "actions": ["*"], "resources": ["*"]}, "generic")
    assert "generic.broad-identity-policy" in ids


def test_generic_hardcoded_secret(rule_ids):
    ids = rule_ids(
        {"type": "compute_instance", "name": "vm", "user_data": "DB_PASSWORD=Sup3rSecretValue123"},
        "generic",
    )
    assert "common.hardcoded-secret" in ids


def test_generic_missing_encryption(rule_ids):
    ids = rule_ids({"type": "object_storage", "name": "s", "encrypted": False}, "generic")
    assert "common.missing-encryption" in ids
