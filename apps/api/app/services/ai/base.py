from __future__ import annotations

from abc import ABC, abstractmethod

from app.schemas import AnalyzeResponse, Finding


class AIProvider(ABC):
    name: str = "base"
    enabled: bool = False

    @abstractmethod
    def summarize(self, result: AnalyzeResponse, audience: str) -> str: ...

    @abstractmethod
    def remediate(self, finding: Finding, output_format: str) -> str: ...
