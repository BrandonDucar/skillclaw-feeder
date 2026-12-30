"""SkillClaw Native Session Feeder v2.2 (dreamnet-staging only).

Implements Verity Cycle 24 S1 & SKILLCLAW GEAR standing order (G7g + G9A):
  - Native one-session-per-.json format (`dreamnet-staging/sessions/<sid>.json`)
    carrying `session_id`, tz-aware ISO `timestamp`, `turns[]` (`prompt_text`,
    `response_text`, `tool_calls`, `tool_results`, genuine `read_skills` /
    `modified_skills` with `{"skill_name": ...}` -- NEVER synthesized from
    `craft_tags`, optional `prm_score` omitted when absent), `aggregate`
    (`success_count`, `fail_count`, real `mean_score` if present), and final
    turn `response_text` embedding verdict + `lessons_extracted`.
  - Closes Thread D Cycle 21 `P21` (`16x` recursive unquote + residual flag
    + NFKD Cf/Mn/Mc/Me strip in `scan_leaks`).
  - Hash-chained `archive_before_delete` ledger (`archive/archive_ledger.jsonl`
    + immutable byte-verified archive copies) so consumed feedstock always
    keeps cryptographic receipts before any engine deletion.
"""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import shutil
import tempfile
import unicodedata
from typing import Any, Iterable, Mapping, Sequence
import urllib.parse

SCHEMA_VERSION = "dreamnet.skillclaw-session-feeder.v2.2"
ARCHIVE_SCHEMA_VERSION = "dreamnet.skillclaw-archive-ledger.v1"
STAGING_GROUP_ID = "dreamnet-staging"
FORBIDDEN_GROUPS = frozenset({"production", "prod", "dreamnet-prod", "public", "default"})
SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ZERO_SHA256_RE = re.compile(r"^0{64}$")
CYCLE16_APPEAL_SEAT = "SUPER_THREAD_FISH_JURY"
MAX_UNQUOTE_ROUNDS = 16
GENESIS_HASH = "0" * 64
VALID_OUTCOME_CLASSES = frozenset({"kept", "broken", "dropped"})

_STRIP_CATS = frozenset({"Cf", "Mn", "Mc", "Me"})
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
    + r"\b" + "Bea" + "rer" + r"\s+[A-Za-z0-9._~+/-]{8,}|"
    + r"\b(?:ANTHROPIC|OPENROUTER|LOYAL|OPENAI|DROPBOX|GEMINI|GOOGLE|GITHUB|STRIPE|AWS)_[A-Z0-9_]*KEY\s*[:=]\s*[^\s\"']+"
    + ")",
    re.IGNORECASE,
)


def _normalize_hardened(text: str, max_rounds: int = MAX_UNQUOTE_ROUNDS) -> tuple[list[str], bool]:
    variants = [text]
    cur = text
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        variants.append(nxt)
        cur = nxt
    residual = urllib.parse.unquote(cur) != cur or bool(re.search(r"%25[0-9a-fA-F]{2}", cur))
    expanded = list(variants)
    for v in variants:
        decomposed = unicodedata.normalize("NFKD", v)
        stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in _STRIP_CATS)
        nfkc = unicodedata.normalize("NFKC", stripped)
        if nfkc != v:
            expanded.append(nfkc)
    return expanded, residual


def _collect_scan_strings(obj: Any, out: list[str], depth: int = 0) -> None:
    if depth > 48:
        raise ValueError("MAX_DEPTH_EXCEEDED")
    if isinstance(obj, bool) or obj is None or isinstance(obj, int):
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
            out.append(str(k))
            _collect_scan_strings(v, out, depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        parts: list[str] = []
        for item in obj:
            if isinstance(item, str):
                parts.append(item)
            _collect_scan_strings(item, out, depth + 1)
        if len(parts) >= 2:
            out.append("".join(parts))
            joined = "/".join(p.strip("/") for p in parts if p.strip("/"))
            out.append(joined)
            out.append("/" + joined)
        return
    raise ValueError(f"UNSUPPORTED_VALUE_TYPE:{type(obj).__name__}")


def scan_leaks(obj: Any) -> list[str]:
    """Fail-closed deep leak scanner (16x URL decode + residual flag + NFKD strip)."""
    raw_strings: list[str] = []
    _collect_scan_strings(obj, raw_strings)
    hits: list[str] = []
    for s in raw_strings:
        variants, residual = _normalize_hardened(s)
        if residual:
            hits.append("RESIDUAL_URL_OBFUSCATION")
        for variant in variants:
            hits.extend(LEAK_PATTERN.findall(variant))
    return hits


def assert_finite_json(obj: Any, depth: int = 0) -> None:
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


def validate_tz_iso(ts: str) -> str:
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError(f"INVALID_TIMESTAMP:{ts!r}")
    norm = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
    dt = datetime.fromisoformat(norm)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"NAIVE_TIMESTAMP_FORBIDDEN:{ts!r}")
    return ts


def validate_sha256(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"MISSING_SHA256:{label}")
    s = value.strip().lower()
    if not SHA256_RE.fullmatch(s) or ZERO_SHA256_RE.fullmatch(s):
        raise ValueError(f"INVALID_SHA256:{label}:{value!r}")
    return s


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


def _normalize_skill_refs(
    raw_refs: Any,
    *,
    field_name: str,
    craft_tags: Sequence[str],
    registered_skills: frozenset[str] | None = None,
) -> list[dict[str, str]]:
    """Normalize read_skills/modified_skills strictly from genuine skill names; never from craft_tags."""
    if raw_refs is None:
        return []
    if not isinstance(raw_refs, list):
        raise ValueError(f"{field_name} must be a list")
    tag_set = {t.strip().lower() for t in craft_tags if t.strip()}
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in raw_refs:
        if isinstance(item, Mapping):
            if set(item.keys()) - {"skill_name"}:
                raise ValueError(f"{field_name} items may only contain 'skill_name'")
            name = item.get("skill_name")
        elif isinstance(item, str):
            name = item
        else:
            raise ValueError(f"{field_name} invalid item type: {type(item).__name__}")
        if not isinstance(name, str) or not name.strip() or name != name.strip():
            raise ValueError(f"{field_name} invalid skill_name: {name!r}")
        if name.lower() in tag_set and (registered_skills is None or name not in registered_skills):
            raise ValueError(f"SYNTHETIC_CRAFT_TAG_SKILL_FORBIDDEN:{name!r}")
        if registered_skills is not None and name not in registered_skills:
            raise ValueError(f"UNREGISTERED_SKILL_FORBIDDEN:{name!r}")
        if name not in seen:
            seen.add(name)
            out.append({"skill_name": name})
    return out


def build_native_session(
    *,
    session_id: str,
    timestamp_iso: str,
    turns: Sequence[Mapping[str, Any]],
    outcome_class: str,
    verdict_text: str,
    lessons_extracted: Sequence[str],
    aggregate: Mapping[str, Any] | None = None,
    group_id: str = STAGING_GROUP_ID,
    craft_tags: Sequence[str] = (),
    source_kind: str = "real_work_session",
    source_id: str = "",
    packet_sha256: str | None = None,
    prev_entry_hash: str = GENESIS_HASH,
    registered_skills: frozenset[str] | None = None,
    synthetic_regression: bool = False,
) -> dict[str, Any]:
    """Construct one native SkillClaw `.json` session object (`evolve_server` native schema)."""
    sid = validate_session_id(session_id)
    gid = validate_group_id(group_id)
    ts = validate_tz_iso(timestamp_iso)
    if outcome_class not in VALID_OUTCOME_CLASSES:
        raise ValueError(f"INVALID_OUTCOME_CLASS:{outcome_class!r}")
    if not isinstance(verdict_text, str) or not verdict_text.strip():
        raise ValueError("verdict_text must be non-empty")
    if not turns:
        raise ValueError("turns must be non-empty")
    if prev_entry_hash != GENESIS_HASH:
        validate_sha256(prev_entry_hash, "prev_entry_hash")
    if packet_sha256 is not None:
        packet_sha256 = validate_sha256(packet_sha256, "packet_sha256")
    lessons = [scrub_text(str(x).strip()) for x in lessons_extracted if str(x).strip()]
    if not lessons:
        raise ValueError("lessons_extracted must be non-empty")

    norm_turns: list[dict[str, Any]] = []
    real_scores: list[float] = []
    for idx, t in enumerate(turns):
        if not isinstance(t, Mapping):
            raise ValueError(f"TURN_{idx}_MUST_BE_MAPPING")
        prompt = scrub_text(str(t.get("prompt_text") or ""))
        resp = scrub_text(str(t.get("response_text") or ""))
        if not prompt.strip() or not resp.strip():
            raise ValueError(f"TURN_{idx}_EMPTY_PROMPT_OR_RESPONSE")
        t_calls = list(t.get("tool_calls") or [])
        t_res = list(t.get("tool_results") or [])
        assert_finite_json(t_calls)
        assert_finite_json(t_res)
        r_skills = _normalize_skill_refs(
            t.get("read_skills"),
            field_name="read_skills",
            craft_tags=craft_tags,
            registered_skills=registered_skills,
        )
        m_skills = _normalize_skill_refs(
            t.get("modified_skills"),
            field_name="modified_skills",
            craft_tags=craft_tags,
            registered_skills=registered_skills,
        )
        turn_obj: dict[str, Any] = {
            "prompt_text": prompt,
            "response_text": resp,
            "tool_calls": t_calls,
            "tool_results": t_res,
            "read_skills": r_skills,
            "modified_skills": m_skills,
        }
        if "prm_score" in t and t["prm_score"] is not None:
            sc = _require_non_bool_number(t["prm_score"], f"turns[{idx}].prm_score")
            if not (0.0 <= float(sc) <= 1.0):
                raise ValueError(f"PRM_SCORE_OUT_OF_RANGE:{sc}")
            sc_f = round(float(sc), 6)
            turn_obj["prm_score"] = sc_f
            real_scores.append(sc_f)
        norm_turns.append(turn_obj)

    # Inject verdict + lessons directly into final turn response_text so engine summarizer reads them
    outcome_block = (
        f"\n\n[OUTCOME_RECORD class={outcome_class} verdict={scrub_text(verdict_text.strip())}] "
        f"lessons_extracted={json.dumps(lessons, ensure_ascii=False)}"
    )
    if "[OUTCOME_RECORD " not in norm_turns[-1]["response_text"]:
        norm_turns[-1]["response_text"] = norm_turns[-1]["response_text"].rstrip() + outcome_block

    if aggregate is not None:
        if not isinstance(aggregate, Mapping):
            raise ValueError("aggregate must be a Mapping")
        succ = _require_non_bool_int(aggregate.get("success_count"), "aggregate.success_count")
        fail = _require_non_bool_int(aggregate.get("fail_count"), "aggregate.fail_count")
        if succ < 0 or fail < 0 or (succ == 0 and fail == 0):
            raise ValueError("INVALID_AGGREGATE_COUNTS")
        agg_obj: dict[str, Any] = {"success_count": succ, "fail_count": fail}
        if "mean_score" in aggregate and aggregate["mean_score"] is not None:
            ms = _require_non_bool_number(aggregate["mean_score"], "aggregate.mean_score")
            if not (0.0 <= float(ms) <= 1.0):
                raise ValueError(f"MEAN_SCORE_OUT_OF_RANGE:{ms}")
            agg_obj["mean_score"] = round(float(ms), 6)
    else:
        succ = 1 if outcome_class == "kept" else 0
        fail = 0 if outcome_class == "kept" else 1
        agg_obj = {"success_count": succ, "fail_count": fail}
        if real_scores:
            agg_obj["mean_score"] = round(sum(real_scores) / len(real_scores), 6)

    session_body: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "session_id": sid,
        "timestamp": ts,
        "group_id": gid,
        "promotion_gate": "corps_grade_plus_university_test_staging_only",
        "source_kind": str(source_kind or "real_work_session"),
        "source_id": str(source_id or sid),
        "outcome_class": outcome_class,
        "synthetic_regression": bool(synthetic_regression),
        "turns": norm_turns,
        "aggregate": agg_obj,
        "prev_entry_hash": prev_entry_hash,
    }
    if packet_sha256 is not None:
        session_body["packet_sha256"] = packet_sha256
    if craft_tags:
        session_body["craft_tags"] = sorted({str(c).strip() for c in craft_tags if str(c).strip()})

    leaks = scan_leaks(session_body)
    if leaks:
        raise ValueError(f"LEAK_GATE_REJECTED:{leaks!r}")

    entry_hash = hashlib.sha256(strict_json_dumps(session_body, separators=(",", ":")).encode("utf-8")).hexdigest()
    session_body["entry_hash"] = entry_hash
    return session_body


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


def write_native_sessions(
    sessions: Iterable[Mapping[str, Any]],
    out_root: Path,
    *,
    group_id: str = STAGING_GROUP_ID,
) -> dict[str, Any]:
    """Atomically write `<group_id>/sessions/<session_id>.json` + manifest."""
    if not isinstance(out_root, Path):
        out_root = Path(out_root)
    gid = validate_group_id(group_id)
    _assert_no_symlink_chain(out_root)
    out_root.mkdir(parents=True, exist_ok=True)
    root_resolved = out_root.resolve(strict=True)

    group_dir = out_root / gid
    sessions_dir = group_dir / "sessions"
    manifest_path = group_dir / "feeder_manifest_v2_2.json"
    for p in (group_dir, sessions_dir, manifest_path):
        if p.exists() or p.is_symlink():
            _assert_no_symlink_chain(p, stop_at=out_root)

    staged: list[tuple[str, bytes, Mapping[str, Any]]] = []
    seen: set[str] = set()
    for sess in sessions:
        if not isinstance(sess, Mapping):
            raise ValueError("SESSION_MUST_BE_MAPPING")
        sid = validate_session_id(str(sess.get("session_id") or ""))
        if sid in seen:
            raise ValueError(f"DUPLICATE_SESSION_ID:{sid}")
        seen.add(sid)
        if validate_group_id(str(sess.get("group_id") or "")) != gid:
            raise ValueError("GROUP_ID_MISMATCH")
        if not isinstance(sess.get("turns"), list) or not sess["turns"]:
            raise ValueError(f"NATIVE_TURNS_REQUIRED:{sid}")
        leaks = scan_leaks(sess)
        if leaks:
            raise ValueError(f"FINAL_WRITE_LEAK_BLOCKED:{leaks!r}")
        raw = (strict_json_dumps(sess, indent=2) + "\n").encode("utf-8")
        staged.append((sid, raw, sess))

    group_dir.mkdir(parents=True, exist_ok=True)
    sessions_dir.mkdir(parents=True, exist_ok=True)
    sessions_resolved = sessions_dir.resolve(strict=True)
    if not sessions_resolved.is_relative_to(root_resolved):
        raise ValueError("STAGING_DIR_ESCAPED_OUT_ROOT")

    entries: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(dir=group_dir, prefix=".stage_v22_") as td:
        td_path = Path(td)
        moves: list[tuple[Path, Path]] = []
        for sid, raw, sess in staged:
            target = sessions_dir / f"{sid}.json"
            if target.is_symlink() or not target.resolve(strict=False).is_relative_to(sessions_resolved):
                raise ValueError(f"PATH_CONTAINMENT_VIOLATION:{sid}")
            tmp_f = td_path / f"{sid}.json"
            tmp_f.write_bytes(raw)
            moves.append((tmp_f, target))
            entries.append({
                "session_id": sid,
                "relpath": f"{gid}/sessions/{sid}.json",
                "bytes": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "outcome_class": sess.get("outcome_class"),
                "referenced_skills": sorted({
                    r["skill_name"]
                    for t in sess["turns"]
                    for r in (t.get("read_skills", []) + t.get("modified_skills", []))
                }),
                "synthetic_regression": bool(sess.get("synthetic_regression", False)),
            })

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "group_id": gid,
            "sessions_count": len(entries),
            "leak_hits": 0,
            "entries": entries,
        }
        tmp_m = td_path / "feeder_manifest_v2_2.json"
        tmp_m.write_text(strict_json_dumps(manifest, indent=2) + "\n", encoding="utf-8")
        for s_p, d_p in moves:
            shutil.move(str(s_p), str(d_p))
        shutil.move(str(tmp_m), str(manifest_path))
    return manifest


def archive_before_delete(
    session_paths: Sequence[Path],
    out_root: Path,
    *,
    archived_utc: str,
    group_id: str = STAGING_GROUP_ID,
    delete_consumed: bool = False,
) -> dict[str, Any]:
    """Archive exact consumed .json session bytes to a hash-chained ledger BEFORE optional deletion."""
    gid = validate_group_id(group_id)
    validate_tz_iso(archived_utc)
    _assert_no_symlink_chain(out_root)
    group_dir = out_root / gid
    sessions_dir = (group_dir / "sessions").resolve(strict=True)
    archive_dir = group_dir / "archive"
    archive_sessions = archive_dir / "sessions"
    ledger_path = archive_dir / "archive_ledger.jsonl"
    archive_sessions.mkdir(parents=True, exist_ok=True)
    archive_resolved = archive_sessions.resolve(strict=True)

    existing_records: list[dict[str, Any]] = []
    if ledger_path.exists():
        if ledger_path.is_symlink():
            raise ValueError("SYMLINK_ARCHIVE_LEDGER_FORBIDDEN")
        for line in ledger_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                existing_records.append(json.loads(line))
    ok_chain, chain_msg = verify_archive_chain(existing_records)
    if not ok_chain:
        raise ValueError(f"ARCHIVE_CHAIN_CORRUPTED:{chain_msg}")

    prev_hash = existing_records[-1]["entry_hash"] if existing_records else GENESIS_HASH
    seq = len(existing_records)
    new_records: list[dict[str, Any]] = []

    for sp in session_paths:
        _assert_no_symlink_chain(sp, stop_at=out_root)
        resolved = sp.resolve(strict=True)
        if not resolved.is_relative_to(sessions_dir) or resolved.suffix != ".json":
            raise ValueError(f"UNSAFE_SESSION_SOURCE_FOR_ARCHIVE:{sp}")
        raw = resolved.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
        leaks = scan_leaks(obj)
        if leaks:
            raise ValueError(f"ARCHIVE_LEAK_BLOCKED:{leaks!r}")
        raw_sha = hashlib.sha256(raw).hexdigest()
        sid = validate_session_id(str(obj.get("session_id") or resolved.stem))
        arch_name = f"{sid}.{raw_sha[:12]}.json"
        arch_dst = archive_sessions / arch_name
        if not arch_dst.resolve(strict=False).is_relative_to(archive_resolved):
            raise ValueError("ARCHIVE_DEST_ESCAPED")
        arch_dst.write_bytes(raw)
        if hashlib.sha256(arch_dst.read_bytes()).hexdigest() != raw_sha:
            raise ValueError("ARCHIVE_POST_WRITE_SHA_MISMATCH")

        seq += 1
        rec_body = {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "seq": seq,
            "prev_hash": prev_hash,
            "archived_utc": archived_utc,
            "session_id": sid,
            "source_relpath": f"{gid}/sessions/{resolved.name}",
            "archive_relpath": f"{gid}/archive/sessions/{arch_name}",
            "raw_bytes": len(raw),
            "raw_sha256": raw_sha,
            "consumed_deleted": bool(delete_consumed),
        }
        entry_hash = hashlib.sha256(strict_json_dumps(rec_body, separators=(",", ":")).encode("utf-8")).hexdigest()
        rec = dict(rec_body, entry_hash=entry_hash)
        prev_hash = entry_hash
        new_records.append(rec)

    all_records = existing_records + new_records
    ledger_payload = "\n".join(strict_json_dumps(r, separators=(",", ":")) for r in all_records) + ("\n" if all_records else "")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=archive_dir, delete=False) as tf:
        tf.write(ledger_payload)
        tmp_p = Path(tf.name)
    shutil.move(str(tmp_p), str(ledger_path))

    if delete_consumed:
        for sp in session_paths:
            sp.unlink()

    return {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "archived_count": len(new_records),
        "total_ledger_entries": len(all_records),
        "head_hash": prev_hash,
        "consumed_deleted": bool(delete_consumed),
    }


def verify_archive_chain(records: Sequence[Mapping[str, Any]]) -> tuple[bool, str]:
    prev = GENESIS_HASH
    for idx, rec in enumerate(records, start=1):
        if rec.get("seq") != idx or rec.get("prev_hash") != prev:
            return False, f"ARCHIVE_BROKEN_AT:{idx}"
        body = {k: v for k, v in rec.items() if k != "entry_hash"}
        expected = hashlib.sha256(strict_json_dumps(body, separators=(",", ":")).encode("utf-8")).hexdigest()
        if expected != rec.get("entry_hash"):
            return False, f"ARCHIVE_HASH_TAMPER_AT:{idx}"
        prev = str(rec["entry_hash"])
    return True, "ARCHIVE_CHAIN_OK"


def simulate_native_evolve_grouping(sessions_dir: Path) -> dict[str, Any]:
    """Mirror evolve_server list_session_keys (`*.json`) & `_skills_referenced` grouping."""
    json_files = sorted(sessions_dir.glob("*.json"))
    groups: dict[str, list[str]] = {}
    no_skill: list[str] = []
    skipped_empty: list[str] = []
    for jf in json_files:
        data = json.loads(jf.read_text(encoding="utf-8"))
        turns = data.get("turns")
        if not isinstance(turns, list) or not turns:
            skipped_empty.append(jf.name)
            continue
        skills: set[str] = set()
        for t in turns:
            for ref in list(t.get("read_skills") or []) + list(t.get("modified_skills") or []):
                sn = ref.get("skill_name") if isinstance(ref, Mapping) else None
                if isinstance(sn, str) and sn.strip():
                    skills.add(sn.strip())
        sid = str(data.get("session_id") or jf.stem)
        if not skills:
            no_skill.append(sid)
        else:
            for sn in sorted(skills):
                groups.setdefault(sn, []).append(sid)
    return {
        "sessions_in": len(json_files),
        "groups_out": len(groups),
        "groups": groups,
        "no_skill_sessions": no_skill,
        "skipped_empty_sessions": skipped_empty,
    }


def build_synthetic_regression_session(
    *,
    registered_skill_name: str = "dreamnet-preflight-hygiene-gate",
    timestamp_iso: str = "2026-12-30T02:18:00Z",
) -> dict[str, Any]:
    """Standing regression fixture required by Cycle 24 S1: synthetic native session that MUST group."""
    return build_native_session(
        session_id="sess_synth_regression_known_pattern",
        timestamp_iso=timestamp_iso,
        outcome_class="kept",
        verdict_text="PASS (synthetic standing grouping regression)",
        lessons_extracted=[
            "Native *.json with turns[].read_skills[].skill_name groups cleanly on evolve_server."
        ],
        craft_tags=["failgate", "evidence_labeling"],
        source_kind="synthetic_regression_fixture",
        source_id="cycle24_standing_regression",
        synthetic_regression=True,
        turns=[
            {
                "prompt_text": f"Verify standing regression gate using registered skill {registered_skill_name}.",
                "response_text": "Executed preflight gate checks cleanly with zero leaks.",
                "tool_calls": [{"name": "run_preflight_gate", "arguments": {"skill": registered_skill_name}}],
                "tool_results": [{"tool_name": "run_preflight_gate", "content": {"verdict": "PASS", "leak_hits": 0}}],
                "read_skills": [{"skill_name": registered_skill_name}],
                "modified_skills": [],
                "prm_score": 0.925,
            }
        ],
        aggregate={"success_count": 1, "fail_count": 0, "mean_score": 0.925},
        registered_skills=frozenset({registered_skill_name}),
    )


def build_cycle23_schema_mismatch_failure_delta(
    *,
    timestamp_iso: str = "2026-12-30T02:19:00Z",
) -> dict[str, Any]:
    """Cycle 24 S4(d): convert Cycle 23's 28-session zero-group failure into a real labeled v2.2 delta."""
    return build_native_session(
        session_id="sess_failure_delta_cycle23_28drain_schema_mismatch",
        timestamp_iso=timestamp_iso,
        outcome_class="broken",
        verdict_text="BROKEN (Cycle 23 28-session drain yielded 0 skill groups due to feeder v2.1 shape mismatch)",
        lessons_extracted=[
            "evolve_server list_session_keys reads *.json only, never *.jsonl.",
            "Aggregation groups strictly on turns[].read_skills[].skill_name and ignores free-floating verdict fields.",
            "Always keep a hash-chained archive copy before engine deletion of consumed feedstock.",
        ],
        craft_tags=["packet_discipline", "evidence_labeling"],
        source_kind="real_failure_delta",
        source_id="cycle23_28_session_drain_004718Z",
        packet_sha256="1ccc7d550c02234ce0ae754e3392f1874bf49c7297460fb01ce21755774393c4",
        turns=[
            {
                "prompt_text": "Inspect why the 28-session drain at 2026-12-30T00:47:18Z extracted 0 skill groups and deleted feedstock without archives.",
                "response_text": "Before-state feeder v2.1 emitted *.jsonl with inner records[] instead of *.json with turns[], causing 28/28 empty trajectories; v2.2 converts schema to native *.json, maps verdict into aggregate + final response_text, omits unmeasured prm_score, and adds archive_before_delete.",
                "tool_calls": [{"name": "inspect_drain_receipt", "arguments": {"drained_count": 28, "groups_out": 0}}],
                "tool_results": [{"tool_name": "inspect_drain_receipt", "content": {"root_cause": "schema_mismatch_missing_turns", "deleted_unarchived": 28}}],
                "read_skills": [],
                "modified_skills": [],
            }
        ],
        aggregate={"success_count": 0, "fail_count": 1},
    )