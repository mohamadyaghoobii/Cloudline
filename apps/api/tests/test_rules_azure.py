def test_nsg_public_sensitive_port(rule_ids):
    ids = rule_ids(
        {
            "type": "Microsoft.Network/networkSecurityGroups/securityRules",
            "name": "r",
            "destination_port": 3389,
            "source_address_prefix": "0.0.0.0/0",
        },
        "azure",
    )
    assert "azure.nsg-public-sensitive-port" in ids


def test_storage_public(rule_ids):
    ids = rule_ids(
        {"type": "Microsoft.Storage/storageAccounts", "name": "s", "allow_blob_public_access": True},
        "azure",
    )
    assert "azure.storage-public" in ids


def test_broad_role_assignment(rule_ids):
    ids = rule_ids(
        {
            "type": "Microsoft.Authorization/roleAssignments",
            "name": "ra",
            "role": "Owner",
            "scope": "/subscriptions/abc",
        },
        "azure",
    )
    assert "azure.broad-role-assignment" in ids


def test_keyvault_public(rule_ids):
    ids = rule_ids(
        {"type": "Microsoft.KeyVault/vaults", "name": "kv", "public_network_access": "Enabled"},
        "azure",
    )
    assert "azure.keyvault-public" in ids


def test_sql_public(rule_ids):
    ids = rule_ids(
        {"type": "Microsoft.Sql/servers/databases", "name": "db", "public_network_access": "Enabled"},
        "azure",
    )
    assert "azure.sql-public" in ids
