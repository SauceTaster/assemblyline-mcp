"""A faithful in-memory mock of the AssemblyLine 4 REST API.

This exists so the **real** ``assemblyline-client`` can connect and exercise every
tool with no live AssemblyLine instance — the backbone of the arch-agnostic e2e
and ``selftest`` suites.

Three endpoints are load-bearing: ``get_client()`` performs a real handshake in
``Connection.__init__`` and raises if any of them is wrong:

1. ``GET  /api/v3/auth/init/``  -> HTTP 404 (enveloped)  => client sets is_v4=True
2. ``POST /api/v4/auth/login/`` -> ``{username, session_duration}`` + XSRF cookie
3. ``GET  /api/``               -> a list intersecting {"v3", "v4"}

Everything else returns the standard 4-key AssemblyLine envelope. A permissive
catch-all under ``/api/`` answers any endpoint we do not model explicitly, so new
tools keep working. The sentinel id ``MISSING`` forces a 404 for error-path tests.
"""

from __future__ import annotations

import json
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

VERSION = "4.9.9.stable0"
MISSING = "MISSING"  # sentinel id that triggers a 404, for error-path tests
FORBIDDEN = "FORBIDDEN"  # sentinel id that triggers a 403, for error-path tests

# Tiny stateful store so submit -> fetch is internally consistent.
SUBMISSIONS: dict[str, dict[str, Any]] = {}


def envelope(payload: Any, status: int = 200, error: str = "") -> JSONResponse:
    """Wrap a payload in the AssemblyLine response envelope."""
    return JSONResponse(
        {
            "api_response": payload,
            "api_error_message": error,
            "api_server_version": VERSION,
            "api_status_code": status,
        },
        status_code=status,
    )


def not_found(what: str = "not found") -> JSONResponse:
    return envelope(None, status=404, error=what)


def forbidden(what: str = "forbidden") -> JSONResponse:
    return envelope(None, status=403, error=what)


def _sentinel_response(value: str, kind: str = "object") -> JSONResponse | None:
    """Return a 403/404 if ``value`` is a sentinel, else None (proceed normally)."""
    if FORBIDDEN in value:
        return forbidden(f"You do not have access to this {kind}")
    if MISSING in value:
        return not_found(f"{kind.capitalize()} {value} not found")
    return None


async def _read_json(request: Request) -> dict[str, Any]:
    try:
        body = await request.body()
        if not body:
            return {}
        data = json.loads(body)
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------------- #
# Handshake (REQUIRED — exact behaviour)
# --------------------------------------------------------------------------- #
async def auth_init(request: Request) -> JSONResponse:
    # 404 here is how the client decides the server is v4.
    return not_found("Not Found")


async def auth_login(request: Request) -> JSONResponse:
    resp = envelope({"username": "admin", "roles_limit": None, "session_duration": 3600})
    resp.set_cookie("XSRF-TOKEN", "mock-xsrf-token")
    return resp


async def auth_logout(request: Request) -> JSONResponse:
    return envelope({"success": True})


async def api_root(request: Request) -> JSONResponse:
    return envelope(["v4"])


# --------------------------------------------------------------------------- #
# Submission
# --------------------------------------------------------------------------- #
def _submission_record(sid: str) -> dict[str, Any]:
    return {
        "sid": sid,
        "state": "completed",
        "max_score": 0,
        "error_count": 0,
        "file_count": 1,
        "files": [{"name": "sample.bin", "sha256": "a" * 64, "size": 1024}],
        "params": {"submitter": "admin", "classification": "TLP:C"},
        "metadata": {},
        "times": {"submitted": "2026-06-18T12:00:00.000000Z", "completed": "2026-06-18T12:00:30.000000Z"},
        "verdict": {"malicious": [], "non_malicious": []},
    }


async def submit(request: Request) -> JSONResponse:
    data = await _read_json(request)
    sha256 = data.get("sha256") or "a" * 64
    sid = f"sub-{sha256[:16]}"
    record = _submission_record(sid)
    if data.get("url"):
        record["files"] = [{"name": data["url"], "sha256": sha256, "size": 0}]
    SUBMISSIONS[sid] = record
    return envelope(record)


async def ingest(request: Request) -> JSONResponse:
    return envelope({"ingest_id": "ing-0000000000000001"})


async def ingest_get_message_list(request: Request) -> JSONResponse:
    nq = request.path_params["nq"]
    return envelope(
        [
            {
                "submission": {"sid": "sub-aaaaaaaaaaaaaaaa", "files": [{"name": "sample.bin", "sha256": "a" * 64}]},
                "score": 0,
                "notification": {"queue": nq, "threshold": 0},
            }
        ]
    )


async def submission(request: Request) -> JSONResponse:
    sid = request.path_params["sid"]
    if (sentinel := _sentinel_response(sid, "submission")) is not None:
        return sentinel
    if request.method == "DELETE":
        SUBMISSIONS.pop(sid, None)
        return envelope({"success": True})
    return envelope(SUBMISSIONS.get(sid, _submission_record(sid)))


async def submission_file(request: Request) -> JSONResponse:
    sid = request.path_params["sid"]
    if (sentinel := _sentinel_response(sid, "submission")) is not None:
        return sentinel
    return envelope({"results": [], "errors": []})


async def submission_full(request: Request) -> JSONResponse:
    sid = request.path_params["sid"]
    if (sentinel := _sentinel_response(sid, "submission")) is not None:
        return sentinel
    return envelope(
        {
            "classification": "TLP:C",
            "error_count": 0,
            "errors": {},
            "file_count": 1,
            "files": [{"name": "sample.bin", "sha256": "a" * 64}],
            "file_infos": {"a" * 64: {"sha256": "a" * 64, "size": 1024, "type": "executable/windows/pe32"}},
            "file_tree": {"a" * 64: {"name": ["sample.bin"], "score": 0, "children": {}}},
            "missing_error_keys": [],
            "missing_result_keys": [],
            "results": {
                "a" * 64 + ".YARA.v4_0.aaa": {
                    "result": {"score": 100, "sections": []},
                    "response": {"service_name": "YARA"},
                },
                "a" * 64 + ".AntiVirus.v4_0.bbb": {
                    "result": {"score": 1000, "sections": []},
                    "response": {"service_name": "AntiVirus"},
                },
            },
            "services": {"selected": ["Extract", "AntiVirus"]},
            "state": "completed",
            "submission": {**_submission_record(sid), "max_score": 1000},
            "times": {"submitted": "2026-06-18T12:00:00.000000Z", "completed": "2026-06-18T12:00:30.000000Z"},
        }
    )


async def submission_summary(request: Request) -> JSONResponse:
    return envelope(
        {
            "map": {},
            # Real AssemblyLine get_summary nests tags under summary-type buckets,
            # each leaf a list of (value, h_type, safelisted, classification) tuples.
            "tags": {
                "behavior": {},
                "attribution": {
                    "av.virus_name": [["ClamAV.Eicar-Test-Signature", "malicious", False, "TLP:C"]],
                },
                "ioc": {
                    "network.dynamic.domain": [["evil.example.com", "malicious", False, "TLP:C"]],
                    "network.static.ip": [["203.0.113.10", "suspicious", False, "TLP:C"]],
                    "network.dynamic.uri": [["http://evil.example.com/payload", "malicious", False, "TLP:C"]],
                },
            },
            "attack_matrix": {},
            "heuristics": {
                "malicious": [["AV.Detection", "AV.1", "TLP:C"]],
                "suspicious": [["Network.Comms", "NET.2", "TLP:C"]],
            },
        }
    )


async def submission_tree(request: Request) -> JSONResponse:
    return envelope({"a" * 64: {"name": ["sample.bin"], "score": 0, "children": {}}})


async def submission_report(request: Request) -> JSONResponse:
    sid = request.path_params["sid"]
    return envelope({"sid": sid, "files": [{"name": "sample.bin", "sha256": "a" * 64}], "report": "clean"})


async def submission_is_completed(request: Request) -> JSONResponse:
    # "PENDING" in the sid simulates a still-processing submission (for al_analyze's poll path).
    return envelope("PENDING" not in request.path_params["sid"])


async def submission_list(request: Request) -> JSONResponse:
    return envelope({"total": 0, "offset": 0, "rows": 25, "items": []})


async def submission_verdict(request: Request) -> JSONResponse:
    return envelope({"success": True})


# --------------------------------------------------------------------------- #
# File
# --------------------------------------------------------------------------- #
async def file_info(request: Request) -> JSONResponse:
    sha256 = request.path_params["sha256"]
    if (sentinel := _sentinel_response(sha256, "file")) is not None:
        return sentinel
    return envelope(
        {
            "sha256": sha256,
            "sha1": "0" * 40,
            "md5": "0" * 32,
            "ssdeep": "3:abc:def",
            "size": 1024,
            "type": "executable/windows/pe32",
            "mime": "application/x-dosexec",
            "magic": "PE32 executable (GUI) Intel 80386",
            "entropy": 6.4,
            "seen": {"count": 1, "first": "2026-06-01T00:00:00.000000Z", "last": "2026-06-18T12:00:00.000000Z"},
            "classification": "TLP:C",
        }
    )


async def file_result(request: Request) -> JSONResponse:
    sha256 = request.path_params["sha256"]
    if (sentinel := _sentinel_response(sha256, "file")) is not None:
        return sentinel
    return envelope(
        {
            "classification": "TLP:C",
            "file_info": {"sha256": sha256, "size": 1024, "type": "executable/windows/pe32"},
            "results": [],
            "tags": {},
            "attack_matrix": {},
            "heuristics": {},
            "signatures": [],
            "parents": [],
            "childrens": [],
            "metadata": {},
            "file_viewer_only": False,
        }
    )


async def file_score(request: Request) -> JSONResponse:
    sha256 = request.path_params["sha256"]
    return envelope({"sha256": sha256, "score": 0})


async def file_children(request: Request) -> JSONResponse:
    return envelope([{"name": "dropped.dll", "sha256": "b" * 64, "size": 2048}])


async def file_strings(request: Request) -> JSONResponse:
    return envelope(["MOCK-STRING-1", "MOCK-STRING-2"])


async def file_ascii(request: Request) -> JSONResponse:
    return envelope("MOCK ASCII REPRESENTATION")


async def file_hex(request: Request) -> JSONResponse:
    return envelope("00000000  4d 5a 90 00  MZ..")


async def file_download(request: Request) -> Response:
    sha256 = request.path_params["sha256"]
    if FORBIDDEN in sha256:
        return forbidden("You do not have access to this file")
    if MISSING in sha256:
        return not_found(f"File {sha256} not found")
    return Response(b"MOCK-FILE-CONTENT", media_type="application/octet-stream")


async def file_ai_summary(request: Request) -> JSONResponse:
    # The client indexes resp['content'] for ai_summary / code_summary.
    sha256 = request.path_params["sha256"]
    if (sentinel := _sentinel_response(sha256, "file")) is not None:
        return sentinel
    return envelope({"content": "AI summary: the sample appears benign (mock)."})


# --------------------------------------------------------------------------- #
# Results, errors, hash search, heuristics
# --------------------------------------------------------------------------- #
async def result_get(request: Request) -> JSONResponse:
    key = request.path_params["key"]
    if (sentinel := _sentinel_response(key, "result")) is not None:
        return sentinel
    return envelope(
        {
            "response": {"service_name": "AntiVirus", "service_version": "4.0"},
            "result": {"score": 0, "sections": []},
        }
    )


async def error_get(request: Request) -> JSONResponse:
    key = request.path_params["key"]
    if (sentinel := _sentinel_response(key, "error")) is not None:
        return sentinel
    return envelope({"response": {"service_name": "AntiVirus", "status": "FAIL_NONRECOVERABLE"}, "type": "EXCEPTION"})


async def hash_search_get(request: Request) -> JSONResponse:
    return envelope({"al": {"items": []}})


async def heuristics_get(request: Request) -> JSONResponse:
    heur_id = request.path_params["heuristic_id"]
    if (sentinel := _sentinel_response(heur_id, "heuristic")) is not None:
        return sentinel
    return envelope({"heur_id": heur_id, "name": "Mock heuristic", "score": 100, "classification": "TLP:C"})


async def signature_change_status(request: Request) -> JSONResponse:
    return envelope({"success": True})


# --------------------------------------------------------------------------- #
# Search
# --------------------------------------------------------------------------- #
async def search_index(request: Request) -> JSONResponse:
    return envelope({"total": 0, "offset": 0, "rows": 25, "items": [], "next_deep_paging_id": None})


async def search_grouped(request: Request) -> JSONResponse:
    return envelope({"total": 0, "offset": 0, "rows": 25, "items": []})


async def search_facet(request: Request) -> JSONResponse:
    return envelope({"ASSESS": 3, "MALICIOUS": 1})


async def search_stats(request: Request) -> JSONResponse:
    return envelope({"count": 0, "min": 0, "max": 0, "avg": 0, "sum": 0})


async def search_histogram(request: Request) -> JSONResponse:
    return envelope({"2026-06-17T00:00:00.000Z": 5, "2026-06-18T00:00:00.000Z": 9})


async def search_fields(request: Request) -> JSONResponse:
    return envelope(
        {
            "max_score": {"indexed": True, "stored": False, "type": "integer", "list": False},
            "classification": {"indexed": True, "stored": True, "type": "keyword", "list": False},
        }
    )


# --------------------------------------------------------------------------- #
# Alerts
# --------------------------------------------------------------------------- #
async def alert_list(request: Request) -> JSONResponse:
    return envelope({"total": 0, "offset": 0, "count": 0, "items": []})


async def alert_grouped(request: Request) -> JSONResponse:
    return envelope({"total": 0, "offset": 0, "rows": 25, "items": [], "counted_total": 0})


async def alert_statistics(request: Request) -> JSONResponse:
    return envelope({})


async def alert_get(request: Request) -> JSONResponse:
    alert_id = request.path_params["alert_id"]
    if (sentinel := _sentinel_response(alert_id, "alert")) is not None:
        return sentinel
    return envelope(
        {
            "alert_id": alert_id,
            "sid": "sub-aaaaaaaaaaaaaaaa",
            "ts": "2026-06-18T12:00:30.000000Z",
            "type": "submission",
            "classification": "TLP:C",
            "owner": None,
            "status": "ASSESS",
            "priority": "MEDIUM",
            "label": [],
            "file": {"name": "sample.bin", "sha256": "a" * 64, "size": 1024, "type": "executable/windows/pe32"},
            "al": {"score": 0},
            "verdict": {"malicious": [], "non_malicious": []},
        }
    )


# --------------------------------------------------------------------------- #
# Help / user
# --------------------------------------------------------------------------- #
async def help_configuration(request: Request) -> JSONResponse:
    # Real AssemblyLine help/configuration is a FLAT dotted-key map.
    return envelope(
        {
            "submission.max_file_size": 104857600,
            "submission.max_extraction_depth": 6,
            "submission.verdicts.info": 0,
            "submission.verdicts.suspicious": 200,
            "submission.verdicts.highly_suspicious": 600,
            "submission.verdicts.malicious": 800,
            "services.categories": ["Antivirus", "Static Analysis"],
            "services.stages": ["FILTER", "CORE"],
            "ui.allow_raw_downloads": True,
        }
    )


async def help_constants(request: Request) -> JSONResponse:
    return envelope(
        {
            "max_priority": 1000,
            "priorities": {"LOW": 100, "MEDIUM": 200, "HIGH": 300, "CRITICAL": 400},
            "file_types": ["executable/windows/pe32", "document/pdf"],
            "tag_types": ["network.dynamic.uri", "file.pe.exports"],
        }
    )


async def help_classification(request: Request) -> JSONResponse:
    return envelope(
        {
            "enforce": False,
            "dynamic_groups": False,
            "levels": [{"name": "TLP:CLEAR", "short_name": "TLP:C", "lvl": 100}],
            "groups": [],
            "required": [],
            "subgroups": [],
            "restricted": "",
            "unrestricted": "TLP:C",
        }
    )


async def user_whoami(request: Request) -> JSONResponse:
    return envelope(
        {
            "username": "admin",
            "name": "Admin",
            "email": "admin@local",
            "type": ["admin", "user"],
            "is_admin": True,
            "is_active": True,
            "agrees_with_tos": True,
            "classification": "TLP:C",
            "groups": ["DEFAULT"],
            "roles": ["administration", "submission_create", "submission_view"],
            "avatar": None,
            "api_daily_quota": 0,
            "submission_daily_quota": 0,
            "organization": "ORG",
            "c12nDef": {},
            "classification_aliases": {},
            "configuration": {},
            "indexes": {},
            "settings": {},
        }
    )


async def user_quotas(request: Request) -> JSONResponse:
    # The client indexes resp['daily_api'] / resp['daily_submission']: keys are mandatory.
    return envelope({"daily_api": 5000, "daily_submission": 1000})


# --------------------------------------------------------------------------- #
# Permissive catch-all for everything we do not model explicitly.
# --------------------------------------------------------------------------- #
async def catch_all(request: Request) -> JSONResponse:
    rest = request.path_params.get("rest", "")
    if FORBIDDEN in rest:
        return forbidden("forbidden")
    if MISSING in rest:
        return not_found("not found")
    if request.method == "GET":
        return envelope({})
    return envelope({"success": True})


routes = [
    # --- handshake ---
    Route("/api/v3/auth/init/", auth_init, methods=["GET"]),
    Route("/api/v4/auth/login/", auth_login, methods=["GET", "POST"]),
    Route("/api/v4/auth/logout/", auth_logout, methods=["GET"]),
    Route("/api/", api_root, methods=["GET"]),
    # --- submission (specific prefixes before the generic {sid}) ---
    Route("/api/v4/submit/", submit, methods=["POST"]),
    Route("/api/v4/ingest/", ingest, methods=["POST"]),
    Route("/api/v4/ingest/get_message_list/{nq}/", ingest_get_message_list, methods=["GET"]),
    Route("/api/v4/submission/full/{sid}/", submission_full, methods=["GET"]),
    Route("/api/v4/submission/summary/{sid}/", submission_summary, methods=["GET"]),
    Route("/api/v4/submission/tree/{sid}/", submission_tree, methods=["GET"]),
    Route("/api/v4/submission/report/{sid}/", submission_report, methods=["GET"]),
    Route("/api/v4/submission/is_completed/{sid}/", submission_is_completed, methods=["GET"]),
    Route("/api/v4/submission/verdict/{sid}/{verdict}/", submission_verdict, methods=["GET", "PUT", "POST"]),
    Route("/api/v4/submission/list/", submission_list, methods=["GET", "POST"]),
    Route("/api/v4/submission/{sid}/file/{sha256}/", submission_file, methods=["GET", "POST"]),
    Route("/api/v4/submission/{sid}/", submission, methods=["GET", "DELETE"]),
    # --- file ---
    Route("/api/v4/file/info/{sha256}/", file_info, methods=["GET"]),
    Route("/api/v4/file/result/{sha256}/", file_result, methods=["GET"]),
    Route("/api/v4/file/result/{sha256}/{service}/", file_result, methods=["GET"]),
    Route("/api/v4/file/score/{sha256}/", file_score, methods=["GET"]),
    Route("/api/v4/file/children/{sha256}/", file_children, methods=["GET"]),
    Route("/api/v4/file/strings/{sha256}/", file_strings, methods=["GET"]),
    Route("/api/v4/file/ascii/{sha256}/", file_ascii, methods=["GET"]),
    Route("/api/v4/file/hex/{sha256}/", file_hex, methods=["GET"]),
    Route("/api/v4/file/ai/{sha256}/", file_ai_summary, methods=["GET"]),
    Route("/api/v4/file/code_summary/{sha256}/", file_ai_summary, methods=["GET"]),
    Route("/api/v4/file/download/{sha256}/", file_download, methods=["GET"]),
    # --- results / errors / hash search / heuristics / signatures ---
    Route("/api/v4/result/{key}/", result_get, methods=["GET"]),
    Route("/api/v4/error/{key}/", error_get, methods=["GET"]),
    Route("/api/v4/hash_search/{h}/", hash_search_get, methods=["GET"]),
    Route("/api/v4/heuristics/{heuristic_id}/", heuristics_get, methods=["GET"]),
    Route("/api/v4/signature/change_status/{signature_id}/{status}/", signature_change_status, methods=["GET"]),
    # --- search (specific before generic {index}) ---
    Route("/api/v4/search/grouped/{index}/{field}/", search_grouped, methods=["GET", "POST"]),
    Route("/api/v4/search/facet/{index}/{field}/", search_facet, methods=["GET", "POST"]),
    Route("/api/v4/search/stats/{index}/{field}/", search_stats, methods=["GET", "POST"]),
    Route("/api/v4/search/histogram/{index}/{field}/", search_histogram, methods=["GET", "POST"]),
    Route("/api/v4/search/fields/{index}/", search_fields, methods=["GET"]),
    Route("/api/v4/search/{index}/", search_index, methods=["GET", "POST"]),
    # --- alerts (specific before generic {alert_id}) ---
    Route("/api/v4/alert/list/", alert_list, methods=["GET"]),
    Route("/api/v4/alert/grouped/{field}/", alert_grouped, methods=["GET"]),
    Route("/api/v4/alert/statistics/", alert_statistics, methods=["GET"]),
    Route("/api/v4/alert/{alert_id}/", alert_get, methods=["GET"]),
    # --- help / user ---
    Route("/api/v4/help/configuration/", help_configuration, methods=["GET"]),
    Route("/api/v4/help/constants/", help_constants, methods=["GET"]),
    Route("/api/v4/help/classification_definition/", help_classification, methods=["GET"]),
    Route("/api/v4/user/whoami/", user_whoami, methods=["GET"]),
    Route("/api/v4/user/quotas/{username}/", user_quotas, methods=["GET"]),
    # --- catch-all (MUST be last) ---
    Route("/api/{rest:path}", catch_all, methods=["GET", "POST", "PUT", "DELETE"]),
]

app = Starlette(routes=routes)
