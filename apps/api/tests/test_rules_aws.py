def test_sg_public_sensitive_port(rule_ids):
    ids = rule_ids(
        {"type": "aws_security_group_rule", "name": "sg", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]},
        "aws",
    )
    assert "aws.sg-public-sensitive-port" in ids


def test_s3_public(rule_ids):
    ids = rule_ids({"type": "aws_s3_bucket", "name": "b", "public_access": True}, "aws")
    assert "aws.s3-public" in ids


def test_iam_wildcard(rule_ids):
    ids = rule_ids(
        {"type": "aws_iam_policy", "name": "p", "policy": {"Action": "*", "Resource": "*"}},
        "aws",
    )
    assert "aws.iam-wildcard" in ids


def test_rds_public_and_backup(rule_ids):
    ids = rule_ids(
        {"type": "aws_db_instance", "name": "db", "publicly_accessible": True, "backup_retention_period": 0},
        "aws",
    )
    assert "aws.rds-public" in ids
    assert "aws.rds-no-backup" in ids


def test_ec2_imdsv1(rule_ids):
    ids = rule_ids({"type": "aws_instance", "name": "i", "http_tokens": "optional"}, "aws")
    assert "aws.ec2-imdsv1" in ids


def test_cloudtrail_disabled(rule_ids):
    ids = rule_ids({"type": "aws_cloudtrail", "name": "t", "enabled": False}, "aws")
    assert "aws.cloudtrail-missing" in ids


def test_hardened_resource_is_clean(rule_ids):
    ids = rule_ids(
        {
            "type": "aws_s3_bucket",
            "name": "b",
            "public_access": False,
            "encrypted": True,
            "versioning_enabled": True,
            "logging_enabled": True,
            "tags": {"owner": "p", "environment": "prod"},
        },
        "aws",
    )
    assert ids == set()


def test_strict_mode_bumps_tags(rule_ids):
    resource = {"type": "aws_s3_bucket", "name": "b", "public_access": False, "encrypted": True, "logging_enabled": True, "tags": {}}
    assert "common.missing-ownership-tags" in rule_ids(resource, "aws", strict=True)
