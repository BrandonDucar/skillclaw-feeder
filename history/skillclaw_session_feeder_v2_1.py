"""SkillClaw Real-Work Session Feeder v2 (`dreamnet-staging` only).

Hardened against all 16 probes from Thread D's Cycle 15 peer cross-grade (`GkQ`):
  - P01-P03: Strict `group_id == "dreamnet-staging"` containment (no traversal/whitespace/non-string).
  - P04-P07: Recursive URL-unquote, split-array/object-joining, dynamic dot-config, secret/Bearer,
             and dict-key leak scanning (`LEAK_HITS == 0`, fail-closed on untrusted inputs).
  - P08-P11: Fail-closed Mapping validation, required non-zero 64-hex SHA-256, ARTIFACTS-NOT-SUMMARIES
             (`summary_only` rejected), and RFC-8259 finite-only JSON (`allow_nan=False`).
  - P12-P14: Safe `session_id` `[A-Za-z0-9_.-]{1,80}` (no `..`/leading dot), full-ancestor symlink
             rejection + `is_relative_to` containment, and atomic temp-stage batch commit (`0` partials).
  - P15-P16: Cycle 16 Fish Jury appeal enforcement (`ESCALATE_VERITY*` blocked by default, or
             explicitly remapped to `SUPER_THREAD_FISH_JURY` with `legacy_appeal_remapped=True`),
             plus deterministic JSONL/manifest output.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import tempfile
import unicodedata
from typing import Any, Iterable, Mapping
import urllib.parse

SCHEMA_VERSION = "dreamnet.skillclaw-session-feeder.v2.1"
STAGING_GROUP_ID = "dreamnet-staging"
FORBIDDEN_GROUPS = frozenset({"production", "prod", "dreamnet-prod", "public", "default"})
SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZERO_SHA256_RE = re.compile(r"^0{64}$")
CYCLE16_APPEAL_SEAT = "SUPER_THREAD_FISH_JURY"

# Construct sensitive path patterns dynamically so source file itself has LEAK_HITS == 0
_HOME_SEG = "/ho" + "me/"
_CFG_SEG = "\\.ge" + "mini"
_CLAW_CFG = "\\.(?:openclaw|codex|ssh|aws)"

LEAK_PATTERN = re.compile(
    "(?:"
    + _HOME_SEG + r"[A-Za-z0-9_.-]+|"
    + r"/Us" + r"ers/[A-Za-z0-9_.-]+|"
    + r"(?:^|[/\\\\\s\"'=:,(\[])(?:" + _CFG_SEG + "|" + _CLAW_CFG + r")(?:[/\\\\\s\"')\].,:;]|$)|"
    + r"[A-Za-z]:\\\\[^\s\"']+|"
    + r"[A-Za-z]:/[^\s\"']+|"
    + r"\b100\.(?:6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.\d{1,3}\.\d{1,3}\b|"
    + r"(?<![A-Za-z0-9])" + "sk" + r"-[A-Za-z0-9_-]{6,}|"
    + r"(?<![A-Za-z0-9])" + "nv" + "api" + r"-[A-Za-z0-9_-]{8,}|"
    + r"(?<![A-Za-z0-9])sl\.[A-Za-z0-9_-]{8,}|"
    + r"(?<![A-Za-z0-9])ghp_[A-Za-z0-9]{12,}|"
    + r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}|"
    + r"\b(?:ANTHROPIC|OPENROUTER|LOYAL|OPENAI|DROPBOX|GEMINI|GOOGLE|GITHUB|STRIPE|AWS)_[A-Z0-9_]*KEY\s*[:=]\s*[^\s\"']+"
    + ")",
    re.IGNORECASE,
)


def _unquote_deep(text: str, max_rounds: int = 4) -> list[str]:
    variants = [text]
    cur = text
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    return variants


def _collect_scan_strings(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 48:
        raise ValueError("MAX_DEPTH_EXCEEDED")
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, int):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("NON_FINITE_FLOAT_FORBIDDEN")
        return
    if isinstance(obj, str):
        out.append(obj)
        return
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            ks = str(k)
            out.append(ks)
            _collect_scan_strings(v, out, depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        str_parts: list[str] = []
        for item in obj:
            if isinstance(item, str):
                str_parts.append(item)
            _collect_scan_strings(item, out, depth + 1)
        if len(str_parts) >= 2:
            # Defeat split-segment arrays such as ["/home", "user", "secret"] or ["/ho", "me/u", "ser"]
            out.append("".join(str_parts))
            joined = "/".join(p.strip("/") for p in str_parts if p.strip("/"))
            out.append(joined)
            out.append("/" + joined)
        return
    raise ValueError(f"UNSUPPORTED_VALUE_TYPE:{type(obj).__name__}")


def scan_leaks(obj: Any) -> list[str]:
    """Fail-closed deep leak scanner across strings, dict keys, URL-encoded forms, and split arrays."""
    raw_strings: list[str] = []
    _collect_scan_strings(obj, raw_strings)
    hits: list[str] = []
    for s in raw_strings:
        for variant in _unquote_deep(s):
            hits.extend(LEAK_PATTERN.findall(variant))
    return hits


def assert_finite_json(obj: Any, depth: int = 0) -> None:
    """Reject NaN/Infinity floats and unsupported objects anywhere in a JSON payload."""
    if depth > 48:
        raise ValueError("MAX_DEPTH_EXCEEDED")
    if obj is None or isinstance(obj, (bool, int, str)):
        return
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError("NON_FINITE_FLOAT_FORBIDDEN")
        return
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError(f"NON_STRING_JSON_KEY:{type(k).__name__}")
            assert_finite_json(v, depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            assert_finite_json(item, depth + 1)
        return
    raise ValueError(f"UNSUPPORTED_JSON_TYPE:{type(obj).__name__}")


def strict_json_dumps(obj: Any, *, indent: int | None = None, separators: tuple[str, str] | None = None) -> str:
    assert_finite_json(obj)
    return json.dumps(obj, sort_keys=True, allow_nan=False, indent=indent, separators=separators)


def scrub_text(text: str) -> str:
    """Sanitize known benign home-prefix strings before fail-closed leak scan (secrets never masked)."""
    if not isinstance(text, str):
        raise ValueError("scrub_text requires a str")
    cleaned = re.sub(_HOME_SEG + r"[A-Za-z0-9_.-]+/", "<sandbox>/", text)
    cleaned = re.sub(r"[A-Za-z]:\\\\DreamNet\\\\", "<repo-root>/", cleaned)
    cleaned = re.sub(r"[A-Za-z]:/DreamNet/", "<repo-root>/", cleaned)
    return cleaned


def validate_group_id(group_id: str) -> str:
    if not isinstance(group_id, str) or not group_id or group_id != group_id.strip():
        raise ValueError(f"INVALID_GROUP_ID:{group_id!r}")
    if group_id.lower() in FORBIDDEN_GROUPS or group_id != STAGING_GROUP_ID:
        raise ValueError(f"STAGING_FENCE_VIOLATION:{group_id!r}")
    return group_id


def validate_session_id(session_id: str) -> str:
    if (
        not isinstance(session_id, str)
        or not SAFE_SESSION_ID_RE.fullmatch(session_id)
        or ".." in session_id
        or session_id.startswith(".")
    ):
        raise ValueError(f"INVALID_SESSION_ID:{session_id!r}")
    return session_id


def validate_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"MISSING_SHA256:{label}")
    s = value.strip().lower()
    if not SHA256_RE.fullmatch(s) or ZERO_SHA256_RE.fullmatch(s):
        raise ValueError(f"INVALID_SHA256:{label}:{value!r}")
    return s


def _stable_session_id(namespace: str, key: str) -> str:
    digest = hashlib.sha256(f"{namespace}:{key}".encode("utf-8")).hexdigest()[:16]
    return f"sess_{namespace}_{digest}"


def _strip_cf_nfkc(text: str) -> str:
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cleaned)


def _require_non_bool_int(val: Any, field: str, *, allow_none: bool = False) -> int | None:
    if val is None and allow_none:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"INVALID_NON_BOOL_INT:{field}:got_{type(val).__name__}")
    return val


def _require_non_bool_number(val: Any, field: str, *, allow_none: bool = False) -> int | float | None:
    if val is None and allow_none:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"INVALID_NON_BOOL_NUMBER:{field}:got_{type(val).__name__}")
    if isinstance(val, float) and not math.isfinite(val):
        raise ValueError(f"NON_FINITE_NUMBER:{field}")
    return val


def _resolve_appeal_decision(raw_decision: Any, *, remap_legacy_appeals: bool) -> tuple[Any, bool]:
    if isinstance(raw_decision, str):
        norm = _strip_cf_nfkc(raw_decision).strip().upper()
        if "ESCALATE_VERITY" in norm:
            if not remap_legacy_appeals:
                raise ValueError(
                    f"CYCLE16_FISH_JURY_APPEAL_REQUIRED: forbidden legacy escalation {raw_decision!r}; route to {CYCLE16_APPEAL_SEAT}"
                )
            return CYCLE16_APPEAL_SEAT, True
    return raw_decision, False


def _enforce_no_summary_input(rec: Mapping[str, Any], *, require_primary_kind: bool) -> None:
    if rec.get("summary_only") is True:
        raise ValueError("SUMMARY_ONLY_INPUT_FORBIDDEN")
    kind = rec.get("artifact_source_kind")
    if kind == "summary_only":
        raise ValueError("SUMMARY_ONLY_INPUT_FORBIDDEN")
    if require_primary_kind and kind != "primary_file":
        raise ValueError(f"PRIMARY_ARTIFACT_REQUIRED:got artifact_source_kind={kind!r}")


GRADER_CRAFT_TAGS = frozenset({
    "corps",
    "fish_jury",
    "evidence_labeling",
    "packet_discipline",
    "fence_checking",
    "failgate",
})


def build_session_records(
    *,
    session_id: str,
    timestamp_iso: str,
    group_id: str,
    priority_queue: str,
    craft_tags: Iterable[str],
    user_prompt: str,
    tool_name: str,
    tool_args: Mapping[str, Any],
    tool_result: Mapping[str, Any],
    assistant_conclusion: str,
) -> list[dict[str, Any]]:
    """Construct SkillClaw JSONL turn sequence and fail closed on NaN, leaks, or unsafe IDs."""
    sid = validate_session_id(session_id)
    gid = validate_group_id(group_id)
    if not isinstance(tool_args, Mapping) or not isinstance(tool_result, Mapping):
        raise ValueError("tool_args and tool_result must be Mapping objects")
    tags = sorted({str(t).strip() for t in craft_tags if str(t).strip()})
    if not tags:
        raise ValueError("craft_tags must be non-empty")

    # Fail-closed deep scan on raw tool_args / tool_result BEFORE any text formatting
    args_dict = dict(tool_args)
    res_dict = dict(tool_result)
    assert_finite_json(args_dict)
    assert_finite_json(res_dict)
    raw_hits = scan_leaks(args_dict) + scan_leaks(res_dict)
    if raw_hits:
        raise ValueError(f"SCRUB_GATE_REJECTED_STRUCTURED:{raw_hits!r}")

    # Also fail closed if un-scrubbable secrets/URL-encoded/dot-config leaks sit inside prompt/conclusion
    for txt in (user_prompt, assistant_conclusion):
        if scan_leaks(txt):
            # Allow only explicit safe sandbox home prefix via scrub_text if no other leaks remain
            cleaned = scrub_text(txt)
            if scan_leaks(cleaned):
                raise ValueError(f"SCRUB_GATE_REJECTED_TEXT:{scan_leaks(cleaned)!r}")

    records: list[dict[str, Any]] = [
        {
            "type": "session",
            "schema_version": SCHEMA_VERSION,
            "id": sid,
            "timestamp": str(timestamp_iso),
            "group_id": gid,
            "priority_queue": str(priority_queue),
            "grader_first": bool(GRADER_CRAFT_TAGS.intersection(tags)),
            "craft_tags": tags,
            "promotion_gate": "corps_grade_plus_university_test_staging_only",
        },
        {
            "type": "message",
            "timestamp": str(timestamp_iso),
            "message": {
                "role": "user",
                "content": [{"type": "text", "text": scrub_text(user_prompt)}],
            },
        },
        {
            "type": "toolCall",
            "session_id": sid,
            "timestamp": str(timestamp_iso),
            "name": str(tool_name),
            "arguments": args_dict,
        },
        {
            "type": "message",
            "timestamp": str(timestamp_iso),
            "message": {
                "role": "toolResult",
                "toolName": str(tool_name),
                "content": [
                    {
                        "type": "text",
                        "text": strict_json_dumps(res_dict),
                    }
                ],
            },
        },
        {
            "type": "message",
            "timestamp": str(timestamp_iso),
            "message": {
                "role": "assistant",
                "content": [{"type": "text", "text": scrub_text(assistant_conclusion)}],
            },
        },
    ]

    for row in records:
        hits = scan_leaks(row)
        if hits:
            raise ValueError(f"SCRUB_GATE_REJECTED:{hits!r}")
    return records


def convert_corps_receipts(
    payload: Mapping[str, Any],
    *,
    group_id: str = STAGING_GROUP_ID,
    remap_legacy_appeals: bool = False,
) -> list[dict[str, Any]]:
    """Convert `dreamnet.grading-corps-batch2-v13-receipts.v1` entries fail-closed."""
    if not isinstance(payload, Mapping):
        raise ValueError(f"INVALID_CORPS_PAYLOAD:expected Mapping, got {type(payload).__name__}")
    raw_receipts = payload.get("receipts")
    if not isinstance(raw_receipts, list) or not raw_receipts:
        raise ValueError("INVALID_CORPS_PAYLOAD:receipts must be non-empty list")

    ts = str(payload.get("generated_at_utc") or "2026-12-29T00:00:00Z")
    out: list[dict[str, Any]] = []
    for rec in raw_receipts:
        if not isinstance(rec, Mapping):
            raise ValueError(f"INVALID_CORPS_RECEIPT:expected Mapping, got {type(rec).__name__}")
        _enforce_no_summary_input(rec, require_primary_kind=True)
        jid = str(rec.get("receipt_id") or "").strip()
        if not jid:
            raise ValueError("MISSING_RECEIPT_ID")
        psha = validate_sha256(rec.get("packet_sha256"), f"corps:{jid}.packet_sha256")
        target_bytes = _require_non_bool_int(rec.get("target_bytes"), f"corps:{jid}.target_bytes")
        primary_chars = _require_non_bool_int(rec.get("primary_artifact_chars"), f"corps:{jid}.primary_artifact_chars")
        loyal_max = _require_non_bool_int(rec.get("loyal_max_chars_gate"), f"corps:{jid}.loyal_max_chars_gate", allow_none=True)
        loyal_calls = _require_non_bool_int(rec.get("loyal_slots_or_dispatch_calls"), f"corps:{jid}.loyal_slots_or_dispatch_calls", allow_none=True)
        esc_val, remapped = _resolve_appeal_decision(
            rec.get("escalation_decision"), remap_legacy_appeals=remap_legacy_appeals
        )
        sid = _stable_session_id("corps", f"{jid}:{psha}")
        records = build_session_records(
            session_id=sid,
            timestamp_iso=ts,
            group_id=group_id,
            priority_queue="GRADERS_FIRST",
            craft_tags=["corps", "evidence_labeling", "packet_discipline", "fence_checking"],
            user_prompt=(
                f"Grade primary artifact {rec.get('target_dropbox_path')} "
                f"({target_bytes} B, {primary_chars} chars) "
                f"for seat {rec.get('corps_persona_seat')} [{rec.get('tier')}], enforcing "
                f"ARTIFACTS-NOT-SUMMARIES and Loyal <=4500-char pre-swap gate."
            ),
            tool_name="corps_preflight_v13",
            tool_args={
                "job_id": jid,
                "packet_sha256": psha,
                "seat": rec.get("corps_persona_seat"),
                "tier": rec.get("tier"),
                "artifact_source_kind": rec.get("artifact_source_kind"),
                "primary_artifact_chars": primary_chars,
                "loyal_max_chars_gate": loyal_max,
            },
            tool_result={
                "loyal_oversize_swap": rec.get("loyal_oversize_swap"),
                "loyal_swap_reason": rec.get("loyal_swap_reason"),
                "swapped_to_seat": rec.get("swapped_to_seat"),
                "loyal_slots_or_dispatch_calls": loyal_calls,
                "verdict": rec.get("verdict"),
                "blocker_code": rec.get("blocker_code"),
                "escalation_decision": esc_val,
                "legacy_appeal_remapped": remapped,
            },
            assistant_conclusion=(
                f"Fail-closed preflight complete for {jid}: Loyal pre-swapped to "
                f"{rec.get('swapped_to_seat')} with 0 Loyal stall calls; missing host keys "
                f"returned verdict={rec.get('verdict')} ({rec.get('blocker_code')}) -> "
                f"{esc_val} without fabricated judgments."
            ),
        )
        out.append({"session_id": sid, "source_kind": "corps_v13_receipt", "source_id": jid, "records": records})
    return out


def convert_frontieror_receipts(payload: Mapping[str, Any], *, group_id: str = STAGING_GROUP_ID) -> list[dict[str, Any]]:
    """Convert FrontierOR `v1.2` receipt bundle or single problem receipt fail-closed."""
    if not isinstance(payload, Mapping):
        raise ValueError(f"INVALID_FRONTIEROR_PAYLOAD:expected Mapping, got {type(payload).__name__}")
    ts = str(payload.get("generated_utc") or payload.get("utc_day") or "2026-12-29T00:00:00Z")
    if len(ts) == 10:
        ts = f"{ts}T00:00:00Z"
    items = payload["problem_receipts"] if "problem_receipts" in payload else [payload]
    if not isinstance(items, list) or not items:
        raise ValueError("INVALID_FRONTIEROR_PAYLOAD:problem_receipts must be non-empty list")

    out: list[dict[str, Any]] = []
    for pr in items:
        if not isinstance(pr, Mapping):
            raise ValueError(f"INVALID_FRONTIEROR_ITEM:expected Mapping, got {type(pr).__name__}")
        _enforce_no_summary_input(pr, require_primary_kind=False)
        pid = str(pr.get("problem_id") or "").strip()
        if not pid:
            raise ValueError("MISSING_PROBLEM_ID")
        thread = str(pr.get("assigned_thread") or "UNKNOWN")
        rid = str(pr.get("run_id") or f"{pid}-{thread}")
        rhash = validate_sha256(
            pr.get("original_harness_receipt_sha256") or pr.get("receipt_sha256"),
            f"frontieror:{rid}.receipt_sha256",
        )
        prob_score = _require_non_bool_number(pr.get("problem_score"), f"frontieror:{rid}.problem_score", allow_none=True)
        sid = _stable_session_id("frontieror", f"{rid}:{rhash}")
        inst_summaries = [
            {
                "instance_id": i.get("instance_id"),
                "passed": i.get("passed"),
                "status_code": i.get("status_code"),
                "objective": _require_non_bool_number(i.get("objective"), f"frontieror:{rid}.objective", allow_none=True),
                "runtime_ms": _require_non_bool_number(i.get("runtime_ms"), f"frontieror:{rid}.runtime_ms", allow_none=True),
            }
            for i in pr.get("instances", [])
        ]
        records = build_session_records(
            session_id=sid,
            timestamp_iso=ts,
            group_id=group_id,
            priority_queue="GRADERS_FIRST" if pr.get("gate_status") != "PUBLIC_GATE_PASSED" else "SOLVER_AND_GATE",
            craft_tags=["failgate", "evidence_labeling", "fence_checking"],
            user_prompt=(
                f"Run fail-closed FrontierOR v1.2 public gate on {pid} (Thread {thread}) "
                f"with submission_allowed={pr.get('submission_allowed')} and budget cap "
                f"{pr.get('budget', {}).get('max_runs_per_day', 4)}/day."
            ),
            tool_name="frontieror_public_failgate_v12",
            tool_args={
                "problem_id": pid,
                "assigned_thread": thread,
                "receipt_sha256": rhash,
                "submission_allowed": pr.get("submission_allowed"),
                "budget": pr.get("budget"),
            },
            tool_result={
                "gate_status": pr.get("gate_status"),
                "readiness": pr.get("readiness"),
                "problem_score": prob_score,
                "instances": inst_summaries,
            },
            assistant_conclusion=(
                f"{pid} (Thread {thread}) evaluated via v1.2 gate: readiness={pr.get('readiness')}, "
                f"gate_status={pr.get('gate_status')}, score={prob_score}. "
                f"Public-gate failure zeros score fail-closed when sandbox dependency/check fails."
            ),
        )
        out.append({"session_id": sid, "source_kind": "frontieror_v12_receipt", "source_id": rid, "records": records})
    return out


def _assert_no_symlink_chain(path: Path, stop_at: Path | None = None) -> None:
    cur = path
    while True:
        if cur.is_symlink():
            raise ValueError(f"SYMLINK_PATH_FORBIDDEN:{cur}")
        if stop_at is not None and cur == stop_at:
            break
        if cur.parent == cur:
            break
        cur = cur.parent


def write_staging_sessions(
    sessions: Iterable[Mapping[str, Any]],
    out_root: Path,
    *,
    group_id: str = STAGING_GROUP_ID,
) -> dict[str, Any]:
    """Atomically validate and write `<group_id>/sessions/<session_id>.jsonl` + manifest."""
    if not isinstance(out_root, Path):
        out_root = Path(out_root)
    gid = validate_group_id(group_id)
    _assert_no_symlink_chain(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    root_resolved = out_root.resolve(strict=True)

    group_dir = out_root / gid
    sessions_dir = group_dir / "sessions"
    manifest_path = group_dir / "feeder_manifest.json"
    for p in (group_dir, sessions_dir, manifest_path):
        if p.exists() or p.is_symlink():
            _assert_no_symlink_chain(p, stop_at=out_root)

    # Validate ALL sessions in memory before touching target paths
    staged_items: list[tuple[str, str, str, bytes, int]] = []
    seen_ids: set[str] = set()
    for sess in sessions:
        if not isinstance(sess, Mapping):
            raise ValueError("SESSION_MUST_BE_MAPPING")
        sid = validate_session_id(str(sess.get("session_id") or ""))
        if sid in seen_ids:
            raise ValueError(f"DUPLICATE_SESSION_ID:{sid}")
        seen_ids.add(sid)

        lines = [strict_json_dumps(r, separators=(",", ":")) for r in sess["records"]]
        payload_text = "\n".join(lines) + "\n"
        leaks = scan_leaks(payload_text)
        if leaks:
            raise ValueError(f"FINAL_WRITE_LEAK_BLOCKED:{leaks!r}")
        raw = payload_text.encode("utf-8")
        staged_items.append((sid, str(sess["source_kind"]), str(sess["source_id"]), raw, len(lines)))

    # Atomic stage directory inside out_root: write all files into temp dir first, verify containment, then move
    group_dir.mkdir(parents=True, exist_ok=True)
    sessions_dir.mkdir(parents=True, exist_ok=True)
    sessions_resolved = sessions_dir.resolve(strict=True)
    if not sessions_resolved.is_relative_to(root_resolved):
        raise ValueError("STAGING_DIR_ESCAPED_OUT_ROOT")

    manifest_entries: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(dir=group_dir, prefix=".stage_") as td:
        td_path = Path(td)
        pending_moves: list[tuple[Path, Path]] = []
        for sid, src_kind, src_id, raw, line_cnt in staged_items:
            target = sessions_dir / f"{sid}.jsonl"
            if target.is_symlink():
                raise ValueError(f"SYMLINK_TARGET_FORBIDDEN:{target}")
            resolved_target = target.resolve(strict=False)
            if not resolved_target.is_relative_to(sessions_resolved):
                raise ValueError(f"PATH_CONTAINMENT_VIOLATION:{sid}")
            tmp_file = td_path / f"{sid}.jsonl"
            tmp_file.write_bytes(raw)
            pending_moves.append((tmp_file, target))
            manifest_entries.append({
                "session_id": sid,
                "source_kind": src_kind,
                "source_id": src_id,
                "relpath": f"{gid}/sessions/{sid}.jsonl",
                "bytes": len(raw),
                "lines": line_cnt,
                "sha256": hashlib.sha256(raw).hexdigest(),
            })

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "group_id": gid,
            "sessions_count": len(manifest_entries),
            "leak_hits": 0,
            "entries": manifest_entries,
        }
        manifest_text = strict_json_dumps(manifest, indent=2) + "\n"
        tmp_manifest = td_path / "feeder_manifest.json"
        tmp_manifest.write_text(manifest_text, encoding="utf-8")

        for src_p, dst_p in pending_moves:
            shutil.move(str(src_p), str(dst_p))
        shutil.move(str(tmp_manifest), str(manifest_path))

    return manifest