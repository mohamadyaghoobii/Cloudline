import pytest

from app.services.parser import normalize_resources
from app.services.rules import evaluate


@pytest.fixture
def rule_ids():
    def _run(resource: dict, provider: str, strict: bool = False) -> set[str]:
        resources = normalize_resources([resource], provider)
        result = evaluate(resources, strict_mode=strict)
        return {finding.rule_id for finding in result.findings}

    return _run
