from app.schemas import ExampleFile

EXAMPLES = [
    ExampleFile(
        id="aws-risky",
        name="Risky AWS inventory",
        input_type="aws_inventory",
        provider="aws",
        description="Public security group, public S3 bucket, public RDS, broad IAM, and missing ownership tags.",
        content='''{
  "provider": "aws",
  "resources": [
    {
      "type": "aws_security_group_rule",
      "name": "ssh-from-anywhere",
      "from_port": 22,
      "to_port": 22,
      "cidr_blocks": ["0.0.0.0/0"],
      "tags": {}
    },
    {
      "type": "aws_s3_bucket",
      "name": "public-artifacts-demo",
      "public_access": true,
      "encrypted": false,
      "logging_enabled": false,
      "tags": {"environment": "dev"}
    },
    {
      "type": "aws_db_instance",
      "name": "customer-db",
      "publicly_accessible": true,
      "encrypted": false,
      "logging_enabled": false,
      "tags": {}
    },
    {
      "type": "aws_iam_policy",
      "name": "developer-admin-demo",
      "policy": {"Action": "*", "Resource": "*"},
      "tags": {}
    }
  ]
}''',
    ),
    ExampleFile(
        id="aws-hardened",
        name="Hardened AWS inventory",
        input_type="aws_inventory",
        provider="aws",
        description="Private network rules, encrypted resources, logging, and ownership tags.",
        content='''{
  "provider": "aws",
  "resources": [
    {
      "type": "aws_security_group_rule",
      "name": "ssh-from-bastion",
      "from_port": 22,
      "to_port": 22,
      "cidr_blocks": ["10.20.0.0/16"],
      "tags": {"owner": "platform", "environment": "prod"}
    },
    {
      "type": "aws_s3_bucket",
      "name": "private-artifacts-demo",
      "public_access": false,
      "encrypted": true,
      "logging_enabled": true,
      "tags": {"owner": "platform", "environment": "prod"}
    }
  ]
}''',
    ),
    ExampleFile(
        id="azure-risky",
        name="Risky Azure inventory",
        input_type="azure_inventory",
        provider="azure",
        description="NSG exposure, public storage, broad owner role, and missing tags.",
        content='''{
  "provider": "azure",
  "resources": [
    {
      "type": "Microsoft.Network/networkSecurityGroups/securityRules",
      "name": "rdp-public",
      "destination_port": 3389,
      "source": "0.0.0.0/0",
      "tags": {}
    },
    {
      "type": "Microsoft.Storage/storageAccounts",
      "name": "publicblobdemo",
      "public_access": true,
      "encrypted": false,
      "tags": {}
    },
    {
      "type": "Microsoft.Authorization/roleAssignments",
      "name": "owner-assignment-demo",
      "role": "Owner",
      "scope": "subscription",
      "tags": {}
    }
  ]
}''',
    ),
    ExampleFile(
        id="gcp-risky",
        name="Risky GCP inventory",
        input_type="gcp_inventory",
        provider="gcp",
        description="Public firewall rule, public bucket, and owner binding.",
        content='''{
  "provider": "gcp",
  "resources": [
    {
      "type": "compute.firewalls",
      "name": "allow-ssh-public",
      "ports": [22],
      "sourceRanges": ["0.0.0.0/0"],
      "network": "default",
      "labels": {}
    },
    {
      "type": "storage.buckets",
      "name": "public-assets-demo",
      "public": true,
      "encrypted": false,
      "labels": {}
    },
    {
      "type": "iam.googleapis.com/Policy",
      "name": "owner-binding-demo",
      "bindings": [{"role": "roles/owner", "members": ["user:demo@example.com"]}],
      "labels": {}
    }
  ]
}''',
    ),
]
