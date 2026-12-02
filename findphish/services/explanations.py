"""Explaining a verdict with SHAP.

The explanation says which parts of the link pushed the score up and which
pushed it down. It is a description of what the model used, not a claim
about what is really happening on the page.

SHAP and Matplotlib are only imported when an explanation is actually
asked for, so a normal check stays fast and does not need them.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass
class Contribution:
    """One feature and how much it moved the score."""

    feature: str
    value: Any
    contribution: float

    def to_dict(self) -> dict[str, Any]:
        return {"feature": self.feature, "value": self.value,
                "contribution": round(float(self.contribution), 4)}


@dataclass
class Explanation:
    """The whole explanation for one link."""

    contributions: list[Contribution]
    base_value: float
    output_path: str | None = None
    error: str = ""

    def top(self, count: int = 5) -> list[Contribution]:
        return self.contributions[:count]

    def to_dict(self) -> dict[str, Any]:
        return {"base_value": round(float(self.base_value), 4),
                "contributions": [c.to_dict() for c in self.contributions],
                "output_path": self.output_path,
                "error": self.error}


def _require_explaining():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import shap
        return shap, plt
    except ImportError:
        raise RuntimeError(
            "explaining a verdict needs shap and matplotlib, install them with "
            "'pip install findphish[explain]'") from None


def explain(model, row, feature_names: list[str], output_path: str | None = None,
            top: int = 10) -> Explanation:
    """Explain one prediction.

    The row must be the frame the model was trained on, so that the
    feature names line up with the values.
    """
    try:
        shap, plt = _require_explaining()
    except RuntimeError as error:
        return Explanation([], 0.0, error=str(error))

    try:
        explainer = shap.TreeExplainer(model)
        values = explainer.shap_values(row)
        if isinstance(values, list):
            values = values[0]
        base = explainer.expected_value
        if isinstance(base, list):
            base = base[0]

        data = row.iloc[0].values if hasattr(row, "iloc") else row
        pairs = sorted(zip(feature_names, list(values[0]), list(data),
                             strict=False),
                       key=lambda item: abs(item[1]), reverse=True)

        explanation = Explanation(
            contributions=[Contribution(name, value, contribution)
                           for name, contribution, value in pairs[:top]],
            base_value=float(base),
            output_path=output_path,
        )

        if output_path:
            figure, _ = plt.subplots()
            shap.waterfall_plot(shap.Explanation(values=values[0], base_values=base,
                                                 data=data,
                                                 feature_names=feature_names),
                                show=False)
            plt.tight_layout()
            directory = os.path.dirname(os.path.abspath(output_path))
            if directory:
                os.makedirs(directory, exist_ok=True)
            plt.savefig(output_path, dpi=140, bbox_inches="tight")
            plt.close("all")
        return explanation
    except Exception as error:  # pragma: no cover - depends on shap internals
        return Explanation([], 0.0, error=f"the explanation could not be made: {error}")
