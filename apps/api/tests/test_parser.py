from app.services.parser import detect_provider, normalize_resources, parse_document


def test_parse_json_and_yaml():
    assert parse_document('{"a": 1}') == {"a": 1}
    assert parse_document("a: 1") == {"a": 1}


def test_parse_empty_raises():
    try:
        parse_document("   ")
        assert False
    except ValueError:
        assert True


def test_detect_provider_from_declaration():
    assert detect_provider({"provider": "azure", "resources": []}) == "azure"


def test_detect_provider_from_signals():
    data = {"resources": [{"type": "aws_s3_bucket", "name": "b"}]}
    assert detect_provider(data) == "aws"


def test_detect_provider_respects_request():
    assert detect_provider({"resources": []}, "gcp") == "gcp"


def test_detect_generic_fallback():
    assert detect_provider({"resources": [{"type": "thing", "name": "x"}]}) == "generic"


def test_normalize_extracts_metadata():
    data = {
        "provider": "aws",
        "account": "111122223333",
        "resources": [
            {"type": "aws_s3_bucket", "name": "b1", "region": "us-east-1", "tags": {"owner": "team"}}
        ],
    }
    resources = normalize_resources(data, "aws")
    assert len(resources) == 1
    resource = resources[0]
    assert resource.region == "us-east-1"
    assert resource.account == "111122223333"
    assert resource.tags["owner"] == "team"
    assert resource.path == "$.resources[0]"


def test_normalize_handles_bare_list():
    resources = normalize_resources([{"type": "compute", "name": "vm", "public": True}], "generic")
    assert resources[0].public is True


def test_public_detection_via_cidr():
    resources = normalize_resources(
        [{"type": "firewall", "name": "fw", "cidr_blocks": ["0.0.0.0/0"]}], "generic"
    )
    assert resources[0].public is True
