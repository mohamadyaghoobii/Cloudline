from fastapi import APIRouter, HTTPException
from app.schemas import AnalyzeRequest, AnalyzeResponse, RuleInfo, ExampleFile
from app.services.analyzer import analyze
from app.services.examples import EXAMPLES
from app.services.rules import RULES

router = APIRouter()


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "cloudline"}


@router.get("/ready")
def ready() -> dict[str, str]:
    return {"status": "ready"}


@router.get("/api/rules", response_model=list[RuleInfo])
def rules() -> list[RuleInfo]:
    return RULES


@router.get("/api/examples", response_model=list[ExampleFile])
def examples() -> list[ExampleFile]:
    return EXAMPLES


@router.post("/api/analyze", response_model=AnalyzeResponse)
def analyze_inventory(request: AnalyzeRequest) -> AnalyzeResponse:
    try:
        return analyze(request)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
