"""Turn a ticket's patch-pipeline report attachments into one small, UI-friendly summary.

Inputs are the parsed JSON of up to four attachments (any may be None):

    val    reports_json_validation_summary.json   (exists once the "after" tests have run)
    merge  reports_json_auto_merge_decision.json
    unit_before / integ_before   reports_json_{unit,integration}_before_result.json
    final  reports_json_final_report.json   (the pipeline's own verdict: outcome, severity, fix version, recommendation)

The file layout varies between tickets, so every lookup is tolerant: anything
missing becomes None ("unknown / not run"), never an exception.
"""

from __future__ import annotations

import re

# Bump when the rules below change, so cached summaries are rebuilt.
VERSION = 3

# Verdict values used throughout:  True = passed, False = failed,
# "error" = could not run (infrastructure error / inconclusive), None = not run or not applicable.
INFRA_HINTS = ("sandbox_produced_no_result", "setup_failure", "deadline", "infra", "no_tests_executed", "timeout", "did not return")


def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def _bool(x):
    """True / False / None from the various ways the reports spell a pass or fail."""
    if isinstance(x, bool):
        return x
    if isinstance(x, str):
        s = x.strip().lower()
        if s in ("passed", "pass", "ok", "success", "true"):
            return True
        if s in ("failed", "fail", "error", "false"):
            return False
    return None


def _int(x):
    return x if isinstance(x, int) and not isinstance(x, bool) else None


def _counts(d) -> dict | None:
    d = _dict(d)
    out = {k: _int(d.get(k)) for k in ("total", "passed", "failed", "skipped")}
    return out if any(v is not None for v in out.values()) else None


def _first(*values):
    """First value that is not None (so a real False is kept)."""
    return next((v for v in values if v is not None), None)


def _short(x, n=220):
    return x[:n] + ("…" if len(x) > n else "") if isinstance(x, str) and x else None


def _before_verdict(before_result, val_stage, val_scores, name):
    """Before-patch verdict: prefer the dedicated result file, fall back to the validation summary."""
    br = _dict(before_result)
    outcome = br.get("outcome")
    if isinstance(outcome, str):
        o = outcome.strip().lower()
        if o in ("passed", "pass"):
            return True
        if o in ("failed", "fail", "error"):
            reason = str(br.get("reason") or "").lower()
            return "error" if any(h in reason for h in INFRA_HINTS) else False
        return None                                    # skipped / unavailable
    return _first(_bool(val_scores.get(f"{name}_before_passed")), _bool(_dict(val_stage.get("before")).get("status")))


def _stage(val, merge, before_result, name: str) -> dict:
    """One test family ('unit' or 'integration'): before/after verdicts, counts, regression."""
    vs, ms = _dict(_dict(val).get("scores")), _dict(_dict(merge).get("scores"))
    vstage = _dict(_dict(_dict(val).get("validation")).get(name))
    before, after = _dict(vstage.get("before")), _dict(vstage.get("after"))
    br = _dict(before_result)

    evidence = ms.get(f"{name}_validation_evidence")
    if evidence == "infrastructure_error":
        after_v = "error"
    elif evidence == "unavailable":
        after_v = None                                 # e.g. integration tests disabled for this package
    else:
        after_v = _first(_bool(vs.get(f"{name}_after_passed")), _bool(after.get("status")),
                         _bool(ms.get(f"{name}_after_passed")) if evidence == "executed" else None)

    return {
        "before": _before_verdict(before_result, vstage, vs, name),
        "after": after_v,
        "before_counts": _counts(before.get("test_counts")) or _counts(br.get("tests")),
        "after_counts": _counts(after.get("test_counts")),
        "regression": _dict(after.get("regression")).get("status"),
        "reason": _short(ms.get(f"{name}_validation_reason")) or _short(br.get("reason")),
    }


def _malware(vs, ms, merge):
    verdict = ms.get("malware_verdict")
    if isinstance(verdict, str):
        v = verdict.strip().upper()
        if v == "CLEAN":
            return True
        if v in ("MALICIOUS", "SUSPICIOUS"):
            return False
        if v == "INCONCLUSIVE":
            return "error"
    return None


_SECRETISH = re.compile(r"\b(?:sk|pk|ghp|glpat|xox[abp])[-_][A-Za-z0-9_*\-]{6,}")


def _text(x, n=400):
    """A short, single string for display. Anything that looks like an API key is blanked: error text in these reports can contain one."""
    s = _short(x, n)
    return _SECRETISH.sub("[redacted]", s) if s else None


def _num(x):
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else None


def _outcome(final):
    """What the pipeline concluded overall, from reports_json_final_report.json. None when there is no such report.
    Deliberately leaves out the free-text failure reasons (summary.poc.*.failure): they can quote credentials."""
    if not isinstance(final, dict) or not final:
        return None
    v, r, s = _dict(final.get("verdict")), _dict(final.get("research")), _dict(final.get("scores"))
    vd, pm, cx = _dict(final.get("vulnerability_details")), _dict(r.get("patch_metadata")), _dict(r.get("complexity_report"))
    pt, em = _dict(final.get("patching")), _dict(v.get("auto_merge_eligibility"))
    warns = _dict(cx.get("backport_risk")).get("warnings")
    sev = vd.get("severity")
    return {
        "status": v.get("status") if isinstance(v.get("status"), str) else None,
        "overall": v.get("overall") if isinstance(v.get("overall"), str) else None,
        "ready": v.get("ready_for_deployment") if isinstance(v.get("ready_for_deployment"), bool) else None,
        "quality": v.get("patch_quality") if isinstance(v.get("patch_quality"), str) else None,
        "recommendation": _text(v.get("recommendation")),
        "pipeline": final.get("pipeline_status") if isinstance(final.get("pipeline_status"), str) else None,
        "research_outcome": r.get("research_outcome") if isinstance(r.get("research_outcome"), str) else None,
        "research_reason": _text(r.get("research_outcome_reason")),
        "severity": sev.strip().upper() if isinstance(sev, str) and sev.strip() else None,
        "cvss": _num(vd.get("cvss_score")), "cwe": _text(vd.get("cwe"), 30), "cwe_name": _text(vd.get("cwe_name"), 80),
        "fp_odds": _int(vd.get("fp_odds")),
        "fix_version": _text(pm.get("fix_version"), 120), "patch_source": _text(r.get("patch_source") or pm.get("patch_source"), 30),
        "complexity": cx.get("score") if isinstance(cx.get("score"), str) else None, "complexity_summary": _text(cx.get("summary"), 300),
        "backport_warnings": [_text(w, 160) for w in warns[:4] if isinstance(w, str)] if isinstance(warns, list) else [],
        "confidence": pt.get("patch_confidence") if isinstance(pt.get("patch_confidence"), str) else None,
        "attempts": _int(r.get("patch_creator_attempts")), "repairs": _int(r.get("patch_repair_retries")), "build_retries": _int(r.get("build_retries")),
        "duration": _num(final.get("duration_seconds")),
        "mr_url": _text(pt.get("mr_url"), 300),
        "already_fixed": _dict(r.get("target_info")).get("already_fixed") if isinstance(_dict(r.get("target_info")).get("already_fixed"), bool) else None,
        "unavailable": [x for x in (em.get("unavailable_evidence") or []) if isinstance(x, str)] if isinstance(em.get("unavailable_evidence"), list) else [],
        "poc": s.get("poc_outcome") if isinstance(s.get("poc_outcome"), str) else None,
    }


def _fill_unit_from_final(unit: dict, final) -> None:
    """When the dedicated report files are missing, take the unit-test verdicts the final report carries (only if the tests actually ran)."""
    sm = _dict(_dict(final).get("summary"))
    for slot, key in (("before", "unit_before"), ("after", "unit_tests")):
        s = _dict(sm.get(key))
        if unit[slot] is None and s.get("ran") is True:
            v = _first(_bool(s.get("outcome")), _bool(s.get("passed")))
            if v is not None:
                unit[slot] = v
                counts = _counts({"total": s.get("total"), "passed": s.get("passed_tests"), "failed": s.get("failed"), "skipped": s.get("skipped_tests")})
                if counts and unit.get(f"{slot}_counts") is None:
                    unit[f"{slot}_counts"] = counts


def summarize(val, merge, unit_before=None, integ_before=None, final=None) -> dict:
    vs, ms = _dict(_dict(val).get("scores")), _dict(_dict(merge).get("scores"))
    unit = _stage(val, merge, unit_before, "unit")
    integ = _stage(val, merge, integ_before, "integration")
    _fill_unit_from_final(unit, final)
    elig = _dict(_dict(merge).get("eligibility")) or _dict(_dict(_dict(final).get("verdict")).get("auto_merge_eligibility"))

    # Security: a false flag with no security score just means the analysis never ran.
    sec = _first(_bool(vs.get("security_passed")), _bool(ms.get("security_passed")))
    if sec is False and ms.get("security") is None:
        sec = None
    # Fuzz: the pipeline reports level None when it never ran.
    fuzz = _first(_bool(vs.get("fuzz_passed")), _bool(ms.get("fuzz_passed")))
    if fuzz is False and ms.get("fuzz_level") is None:
        fuzz = None
    checks = {
        "security": sec,
        "fuzz": fuzz,
        "malware": _malware(vs, ms, merge),
        "build": _bool(ms.get("build_passed")),
        "smoke": _bool(ms.get("smoke_test_passed")),
    }

    # Overall state is about the tests (plus the build that precedes them); the other checks are shown separately.
    tests = [unit["before"], unit["after"], integ["before"], integ["after"], checks["build"]]
    if any(v is False for v in tests):
        state = "failed"
    elif any(v == "error" for v in tests):
        state = "error"
    elif unit["after"] is True and integ["after"] in (True, None):
        state = "passed"
    elif any(v is True for v in tests):
        state = "pending"       # something passed, but the after-patch tests have not completed
    else:
        state = "unknown"

    gates = elig.get("failed_gates")
    warnings = elig.get("warnings")
    return {
        "unit": unit,
        "integration": integ,
        **checks,
        "version": VERSION,
        "state": state,
        "has_validation": bool(val),
        "eligible": elig.get("eligible") if isinstance(elig.get("eligible"), bool) else None,
        "tier": elig.get("tier"),
        "failed_gates": [g for g in gates if isinstance(g, str)] if isinstance(gates, list) else [],
        "warnings": [w for w in warnings if isinstance(w, str)] if isinstance(warnings, list) else [],
        "reason": elig.get("reason") if isinstance(elig.get("reason"), str) else None,
        "patch_source": _dict(merge).get("patch_source"),
        "research_outcome": _dict(merge).get("research_outcome"),
        "outcome": _outcome(final),
    }
