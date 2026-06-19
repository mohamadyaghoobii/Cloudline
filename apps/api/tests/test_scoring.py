from app.schemas import AnalyzeRequest
from app.services.analyzer import analyze
from app.services.examples import load_examples


def _analyze(example_id: str):
    example = next(e for e in load_examples() if e.id == example_id)
    return analyze(AnalyzeRequest(content=example.content, input_type=example.input_type))


def test_clean_inventory_scores_100():
    result = _analyze("aws-hardened")
    assert result.score == 100
    assert result.grade == "A"
    assert result.findings == []


def test_score_card_counts_consistent():
    result = _analyze("aws-risky")
    card = result.score_card
    assert card.checks_passed + card.checks_failed == card.checks_run
    assert card.resources_analyzed == len(result.resources)
    assert card.exposed_resources == result.exposed_resources


def test_score_is_bounded():
    result = _analyze("azure-risky")
    assert 0 <= result.score <= 100
    assert result.score_card.explanation[0].startswith("Started at 100")
