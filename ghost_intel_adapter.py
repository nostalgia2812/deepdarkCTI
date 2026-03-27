"""
Ghost AI — DeepDarkCTI Threat Intel Adapter
Provides a unified interface for querying threat intelligence from the
DeepDarkCTI feed collection into the Ghost AI platform.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


CTI_FEED_DIR = Path(__file__).parent  # root of deepdarkCTI repo

FEED_MAP = {
    "ransomware":    "ransomware",
    "apt":           "apt",
    "c2":            "c2",
    "malware":       "malware",
    "phishing":      "phishing",
    "botnet":        "botnet",
    "credentials":   "credentials",
}


def search_cti(query: str, categories: list[str] | None = None) -> list[dict[str, Any]]:
    """
    Search DeepDarkCTI feeds for indicators matching *query*.

    Parameters
    ----------
    query:
        Free-text search term (matched against IOC values and descriptions).
    categories:
        Optional list of feed categories to restrict search.
        Defaults to all available feeds.

    Returns
    -------
    List of matching indicator records, each with keys:
    ``{feed, ioc, type, description, source_file}``.
    """
    targets = categories or list(FEED_MAP.keys())
    results: list[dict[str, Any]] = []
    q = query.lower()

    for category in targets:
        feed_dir = CTI_FEED_DIR / FEED_MAP.get(category, category)
        if not feed_dir.exists():
            continue
        for path in feed_dir.rglob("*"):
            if not path.is_file():
                continue
            try:
                content = path.read_text(errors="replace")
            except OSError:
                continue
            for line in content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if q in line.lower():
                    results.append(
                        {
                            "feed": category,
                            "ioc": line,
                            "source_file": str(path.relative_to(CTI_FEED_DIR)),
                        }
                    )
                    if len(results) >= 100:
                        return results
    return results


def get_feed_summary() -> dict[str, int]:
    """Return IOC counts per feed category."""
    summary: dict[str, int] = {}
    for category, subdir in FEED_MAP.items():
        feed_dir = CTI_FEED_DIR / subdir
        if not feed_dir.exists():
            summary[category] = 0
            continue
        count = sum(
            1
            for p in feed_dir.rglob("*")
            if p.is_file()
            for line in p.read_text(errors="replace").splitlines()
            if line.strip() and not line.startswith("#")
        )
        summary[category] = count
    return summary


if __name__ == "__main__":
    import sys
    q = " ".join(sys.argv[1:]) or "ransomware"
    hits = search_cti(q)
    print(json.dumps(hits[:20], indent=2))
