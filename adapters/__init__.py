"""Adapter discovery, validation, and bundle rendering for ownyourvault."""

from .registry import (
    ADAPTERS_ROOT,
    VALID_CATEGORIES,
    AdapterSpec,
    discover_adapters,
    load_adapter,
    render_bundle,
    render_template,
)

__all__ = [
    "ADAPTERS_ROOT",
    "VALID_CATEGORIES",
    "AdapterSpec",
    "discover_adapters",
    "load_adapter",
    "render_bundle",
    "render_template",
]
