"""Centralized application configuration, paths, and validation helpers.

Stores repository file paths and configurable baseline teaching defaults for
timestamp normalization, rolling-window detection, and future Threshold
Sensitivity Analysis. Contains no detection algorithms.
"""

from pathlib import Path

from src.models import DetectionConfig

# Repository directory structure paths
PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = PROJECT_ROOT / "data"
APPROVED_SAMPLES_DIR: Path = DATA_DIR / "approved_samples"
SYNTHETIC_DATA_DIR: Path = DATA_DIR / "synthetic"
EXPORTS_DIR: Path = PROJECT_ROOT / "exports"

# Documented teaching baseline defaults (not universal security standards)
DEFAULT_REFERENCE_YEAR: int = 2026
MIN_REFERENCE_YEAR: int = 1970
MAX_REFERENCE_YEAR: int = 9999

DEFAULT_FAILURE_THRESHOLD: int = 5
DEFAULT_WINDOW_MINUTES: int = 5

# Preset (profile_name, failure_threshold, window_minutes) tuples for future Stage 5 sensitivity comparison
DEFAULT_SENSITIVITY_PROFILES: tuple[tuple[str, int, int], ...] = (
    ("Strict", 3, 5),
    ("Baseline", 5, 5),
    ("Relaxed", 8, 5),
)


def validate_reference_year(reference_year: int) -> int:
    """Validate that `reference_year` is a sensible 4-digit calendar year.

    Args:
        reference_year: Year injected into year-less syslog timestamps.

    Returns:
        The validated integer year.

    Raises:
        ValueError: If `reference_year` is not an integer or falls outside 1970..9999.
    """
    # Booleans are a subclass of int in Python, so reject bool explicitly.
    if isinstance(reference_year, bool) or not isinstance(reference_year, int):
        raise ValueError(
            f"Invalid reference_year '{reference_year}': expected an integer between "
            f"{MIN_REFERENCE_YEAR} and {MAX_REFERENCE_YEAR}."
        )
    if not (MIN_REFERENCE_YEAR <= reference_year <= MAX_REFERENCE_YEAR):
        raise ValueError(
            f"Invalid reference_year {reference_year}: year must be between "
            f"{MIN_REFERENCE_YEAR} and {MAX_REFERENCE_YEAR}."
        )
    return reference_year


def validate_positive_int(value: int, setting_name: str) -> int:
    """Validate that a numeric configuration setting is an integer >= 1.

    Args:
        value: Configuration value to validate.
        setting_name: Human-readable parameter name for error reporting.

    Returns:
        The validated positive integer.

    Raises:
        ValueError: If `value` is not an integer or is less than 1.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Invalid {setting_name} '{value}': expected a positive integer.")
    if value < 1:
        raise ValueError(f"Invalid {setting_name} {value}: value must be at least 1.")
    return value


def create_detection_config(
    failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
    window_minutes: int = DEFAULT_WINDOW_MINUTES,
    reference_year: int = DEFAULT_REFERENCE_YEAR,
) -> DetectionConfig:
    """Construct and validate a `DetectionConfig` instance with clear error messages."""
    validated_threshold = validate_positive_int(failure_threshold, "failure_threshold")
    validated_window = validate_positive_int(window_minutes, "window_minutes")
    validated_year = validate_reference_year(reference_year)
    return DetectionConfig(
        failure_threshold=validated_threshold,
        window_minutes=validated_window,
        reference_year=validated_year,
    )
