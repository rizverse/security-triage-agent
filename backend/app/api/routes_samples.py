"""Serve bundle-provided sample alerts."""

from pathlib import Path

from fastapi import APIRouter

from app.domain.schemas import Alert

_SAMPLE_DIR = Path(__file__).resolve().parents[2] / "data" / "samples"
_SAMPLES = tuple(
    Alert.model_validate_json(path.read_text(encoding="utf-8"))
    for path in sorted(_SAMPLE_DIR.glob("*.json"))
)

router = APIRouter()


@router.get("/api/v1/samples")
def list_samples() -> tuple[Alert, ...]:
    """Return the bundled synthetic alerts in filename order."""
    return _SAMPLES
