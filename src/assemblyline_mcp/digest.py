"""Turn raw AssemblyLine results into a concise, agent-friendly digest.

The raw ``submission.full`` / ``submission.summary`` payloads are large and
unannotated; an LLM has to re-interpret them every time. These pure helpers
distill them into a verdict + the things an analyst actually wants: which
services flagged it, the heuristics/AV hits, the network IOCs, and the children.

AssemblyLine scores map to verdicts via per-deployment thresholds (negative
scores mean safelisted). We default to AssemblyLine's stock thresholds and let
callers override with the deployment's configured values.
"""

from __future__ import annotations

from typing import Any

# AssemblyLine's stock verdict thresholds (configurable per deployment). "info" is
# kept for parity with AL's submission.verdicts config; scores below "suspicious"
# (and >= 0) are reported as "informative".
DEFAULT_THRESHOLDS: dict[str, int] = {
    "info": 0,
    "suspicious": 300,
    "highly_suspicious": 700,
    "malicious": 1000,
}


def score_to_verdict(score: Any, thresholds: dict[str, int] | None = None) -> str:
    """Map an AssemblyLine score to a verdict label."""
    t = thresholds or DEFAULT_THRESHOLDS
    try:
        s = int(score)
    except (TypeError, ValueError):
        s = 0
    if s < 0:
        return "safe"
    if s >= t.get("malicious", 1000):
        return "malicious"
    if s >= t.get("highly_suspicious", 700):
        return "highly_suspicious"
    if s >= t.get("suspicious", 300):
        return "suspicious"
    return "informative"


def _values(items: Any) -> list[str]:
    """Coerce an AssemblyLine tag/heuristic collection into a list of strings.

    AssemblyLine's summary shapes vary across versions: a value may be a scalar,
    a ``[value, verdict, ...]`` tuple, or a ``{"value": ...}`` dict. Be liberal.
    """
    if isinstance(items, dict):
        items = list(items.values())
    if not isinstance(items, (list, tuple)):
        items = [items]
    out: list[str] = []
    for it in items:
        if isinstance(it, (list, tuple)) and it:
            out.append(str(it[0]))
        elif isinstance(it, dict):
            val = it.get("value") or it.get("ioc") or next((v for v in it.values() if isinstance(v, str)), None)
            if val:
                out.append(str(val))
        elif it is not None:
            out.append(str(it))
    return _dedupe(out)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out


# Real AssemblyLine `submission.summary` nests tags under summary-type buckets.
_SUMMARY_BUCKETS = {"behavior", "attribution", "ioc"}


def extract_iocs(tags: Any) -> dict[str, list[str]]:
    """Pull network indicators + AV detections out of an AL summary ``tags`` map.

    Handles the real two-level shape ``{summary_type: {tag_type: [(value, ...), ...]}}``
    (summary_type in behavior/attribution/ioc) as well as a flat ``{tag_type: [...]}``.
    """
    iocs: dict[str, list[str]] = {"domains": [], "ips": [], "uris": [], "emails": [], "av_detections": []}
    if not isinstance(tags, dict):
        return iocs

    def ingest(ttype: Any, items: Any) -> None:
        lt = str(ttype).lower()
        vals = _values(items)
        if "virus_name" in lt:
            iocs["av_detections"] += vals
        elif "uri" in lt or "url" in lt:
            iocs["uris"] += vals
        elif "domain" in lt:
            iocs["domains"] += vals
        elif lt.endswith(".ip") or lt == "ip":
            iocs["ips"] += vals
        elif "email" in lt:
            iocs["emails"] += vals

    for key, items in tags.items():
        if str(key).lower() in _SUMMARY_BUCKETS and isinstance(items, dict):
            for ttype, sub in items.items():
                ingest(ttype, sub)
        else:
            ingest(key, items)
    return {k: _dedupe(v) for k, v in iocs.items()}


def _heuristic_names(summary: dict[str, Any]) -> list[str]:
    names: list[str] = []
    heur = summary.get("heuristics")
    groups = heur.values() if isinstance(heur, dict) else (heur if isinstance(heur, list) else [])
    for group in groups:
        # A group may be a list OF rows, or itself be a single row; disambiguate.
        if isinstance(group, (list, tuple)) and group and isinstance(group[0], (list, tuple)):
            rows: Any = group
        else:
            rows = [group]
        for it in rows:
            if isinstance(it, (list, tuple)) and it:
                names.append(str(it[0]))
            elif isinstance(it, dict):
                names.append(str(it.get("name") or it.get("heur_id") or it))
            elif it is not None:
                names.append(str(it))
    return _dedupe(names)


def _service_scores(full: dict[str, Any]) -> list[dict[str, Any]]:
    scores: dict[str, int] = {}
    for key, val in (full.get("results") or {}).items():
        parts = str(key).split(".")
        svc = parts[1] if len(parts) > 1 else str(key)
        score = 0
        if isinstance(val, dict):
            result = val.get("result") if isinstance(val.get("result"), dict) else val
            if isinstance(result, dict):
                score = result.get("score") or 0
        scores[svc] = max(scores.get(svc, 0), int(score or 0))
    return sorted(({"name": k, "score": v} for k, v in scores.items()), key=lambda x: -x["score"])


def summarize_submission(
    full: dict[str, Any] | None,
    summary: dict[str, Any] | None = None,
    thresholds: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build a concise digest from ``submission.full`` (+ optional ``summary``)."""
    t = thresholds or DEFAULT_THRESHOLDS
    full = full or {}
    summary = summary or {}
    sub_raw = full.get("submission")
    sub: dict[str, Any] = sub_raw if isinstance(sub_raw, dict) else {}

    max_score = sub.get("max_score")
    if max_score is None:
        max_score = full.get("max_score") or 0

    files = sub.get("files") or full.get("files") or []
    root = files[0].get("sha256") if files and isinstance(files[0], dict) else None
    infos = full.get("file_infos") or {}
    children = [{"sha256": h, "type": (i or {}).get("type")} for h, i in infos.items() if h != root]

    services = _service_scores(full)
    errors = sorted({str(k).split(".")[1] for k in (full.get("errors") or {}) if "." in str(k)})
    iocs = extract_iocs(summary.get("tags"))
    av = iocs.pop("av_detections", [])

    return {
        "sid": sub.get("sid") or full.get("sid"),
        "state": full.get("state") or sub.get("state"),
        "max_score": max_score,
        "verdict": score_to_verdict(max_score, t),
        "verdict_thresholds": t,
        "root_sha256": root,
        "flagged_services": [s for s in services if s["score"] > 0],
        "services": services,
        "heuristics": _heuristic_names(summary)[:20],
        "antivirus": av,
        "iocs": iocs,
        "children": children,
        "errored_services": errors,
        "note": "verdict is derived from max_score using the deployment's configured (or AL default) thresholds.",
    }
