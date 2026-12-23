#!/usr/bin/env python3
"""Merge Semgrep, Trivy, gitleaks, and OSV-Scanner output into findings.json, findings.sarif, and summary.md."""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
from collections import Counter

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEMGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def load(raw, name):
    path = os.path.join(raw, f"{name}.json")
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path) as fh:
        return json.load(fh)


def rel(path, target):
    path = path or ""
    for prefix in ("/src/", target.rstrip("/") + "/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path.lstrip("./")


def path_class(path):
    p = path.lower()
    if re.search(r"(^|/)(test|tests|__tests__|cypress|spec)(/|$)", p) or re.search(r"\.(spec|test)\.[jt]sx?$", p):
        return "test"
    if p.endswith((".tf", "dockerfile")) or "/terraform/" in f"/{p}" or "infrastructure/" in p:
        return "infra"
    if "codefixes/" in p or p.startswith("data/static/"):
        return "fixture"
    return "app"


def fid(*parts):
    return "VK-" + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:8]


def from_semgrep(doc, target):
    out = []
    for r in (doc or {}).get("results", []):
        md = r.get("extra", {}).get("metadata", {})
        path = rel(r["path"], target)
        rule = r["check_id"].split(".")[-1]
        line = r.get("start", {}).get("line")
        cwe = md.get("cwe") or []
        out.append({
            "id": fid("semgrep", rule, path, line),
            "category": "sast",
            "tools": ["semgrep"],
            "rule": rule,
            "ruleFull": r["check_id"],
            "severity": SEMGREP_SEV.get(r.get("extra", {}).get("severity"), "medium"),
            "title": rule.replace("-", " "),
            "message": r.get("extra", {}).get("message", "").strip(),
            "file": path,
            "line": line,
            "cwe": cwe if isinstance(cwe, list) else [cwe],
            "owasp": md.get("owasp") or [],
            "pathClass": path_class(path),
        })
    return out


def from_trivy(doc, target):
    out = []
    for res in (doc or {}).get("Results", []) or []:
        tgt = rel(res.get("Target", ""), target)
        for v in res.get("Vulnerabilities") or []:
            out.append({
                "id": fid("sca", tgt, v["PkgName"], v.get("InstalledVersion"), v["VulnerabilityID"]),
                "category": "sca",
                "tools": ["trivy"],
                "rule": v["VulnerabilityID"],
                "vulnIds": sorted({v["VulnerabilityID"]}),
                "severity": (v.get("Severity") or "UNKNOWN").lower().replace("unknown", "info"),
                "title": v.get("Title") or v["VulnerabilityID"],
                "message": (v.get("Description") or "")[:500],
                "file": tgt,
                "line": None,
                "package": v["PkgName"],
                "installedVersion": v.get("InstalledVersion"),
                "fixedVersion": v.get("FixedVersion") or None,
                "fixAvailable": bool(v.get("FixedVersion")),
                "pathClass": path_class(tgt),
            })
        for m in res.get("Misconfigurations") or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            out.append({
                "id": fid("iac", tgt, m.get("ID"), line),
                "category": "iac",
                "tools": ["trivy"],
                "rule": m.get("ID"),
                "severity": (m.get("Severity") or "UNKNOWN").lower().replace("unknown", "info"),
                "title": m.get("Title") or m.get("ID"),
                "message": (m.get("Message") or m.get("Description") or "")[:500],
                "file": tgt,
                "line": line,
                "pathClass": path_class(tgt),
            })
    return out


def from_gitleaks(doc, target):
    out = []
    for g in doc or []:
        path = rel(g.get("File", ""), target)
        out.append({
            "id": fid("secret", g.get("RuleID"), path, g.get("StartLine")),
            "category": "secret",
            "tools": ["gitleaks"],
            "rule": g.get("RuleID"),
            "severity": "high" if g.get("RuleID") == "private-key" else "medium",
            "title": g.get("Description") or g.get("RuleID"),
            "message": "Possible hard-coded credential (value redacted).",
            "file": path,
            "line": g.get("StartLine"),
            "pathClass": path_class(path),
        })
    return out


def merge_osv(doc, findings, target):
    """Attach OSV confirmations to Trivy findings; add OSV-only findings."""
    by_key = {}
    for f in findings:
        if f["category"] == "sca":
            by_key[(f["file"], f["package"], f["installedVersion"], f["rule"])] = f
    added = []
    for res in (doc or {}).get("results", []):
        src = rel(res.get("source", {}).get("path", ""), target)
        for p in res.get("packages", []):
            name, ver = p["package"]["name"], p["package"]["version"]
            sev_by_id = {}
            for grp in p.get("groups", []):
                for i in grp.get("ids", []):
                    sev_by_id[i] = grp.get("max_severity")
            for v in p.get("vulnerabilities", []):
                ids = {v["id"], *v.get("aliases", [])}
                match = next((by_key[k] for i in ids if (k := (src, name, ver, i)) in by_key), None)
                if match:
                    if "osv" not in match["tools"]:
                        match["tools"].append("osv")
                    match["vulnIds"] = sorted(set(match.get("vulnIds", [])) | ids)
                    continue
                score = sev_by_id.get(v["id"])
                try:
                    s = float(score)
                    sev = "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
                except (TypeError, ValueError):
                    sev = "medium"
                f = {
                    "id": fid("sca", src, name, ver, v["id"]),
                    "category": "sca",
                    "tools": ["osv"],
                    "rule": v["id"],
                    "vulnIds": sorted(ids),
                    "severity": sev,
                    "title": v.get("summary") or v["id"],
                    "message": (v.get("details") or "")[:500],
                    "file": src,
                    "line": None,
                    "package": name,
                    "installedVersion": ver,
                    "fixedVersion": None,
                    "fixAvailable": None,
                    "pathClass": path_class(src),
                }
                by_key[(src, name, ver, v["id"])] = f
                added.append(f)
    return findings + added


def to_sarif(findings, commit):
    rules, results = {}, []
    for f in findings:
        rid = f"{f['category']}/{f['rule']}"
        rules.setdefault(rid, {
            "id": rid,
            "shortDescription": {"text": str(f["title"])[:200]},
            "properties": {"tags": [f["category"], *f.get("cwe", [])][:10]},
        })
        loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
        msg = f["title"]
        if f["category"] == "sca":
            msg = f"{f['package']}@{f['installedVersion']}: {f['rule']} ({f['title']}). Fixed in: {f.get('fixedVersion') or 'n/a'}"
        results.append({
            "ruleId": rid,
            "level": SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": str(msg)[:1000]},
            "locations": [loc],
            "partialFingerprints": {"vulnKitId": f["id"]},
            "properties": {"severity": f["severity"], "tools": f["tools"], "pathClass": f["pathClass"]},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vuln-kit", "informationUri": "https://github.com/jelinn/vuln-mgmt-droid", "rules": list(rules.values())}},
            "versionControlProvenance": [{"revisionId": commit}] if commit != "unknown" else [],
            "results": results,
        }],
    }


def summary_md(doc):
    s = doc["summary"]
    lines = [f"# Scan summary ({doc['target']} @ {doc['commit']})", "",
             f"Total findings: **{s['total']}**", "",
             "| Severity | Count |", "|---|---|"]
    lines += [f"| {k} | {s['bySeverity'].get(k, 0)} |" for k in SEV_ORDER]
    lines += ["", "| Category | app | test | fixture | infra |", "|---|---|---|---|---|"]
    for cat, by in sorted(s["byCategoryAndPathClass"].items()):
        lines.append(f"| {cat} | " + " | ".join(str(by.get(c, 0)) for c in ("app", "test", "fixture", "infra")) + " |")
    top = [f for f in doc["findings"] if f["pathClass"] == "app" and f["severity"] in ("critical", "high")][:25]
    lines += ["", "## Critical and high findings in application code", "", "| ID | Sev | Cat | Rule | Location |", "|---|---|---|---|---|"]
    for f in top:
        where = f"{f['file']}:{f['line']}" if f.get("line") else f"{f['file']} ({f.get('package')}@{f.get('installedVersion')})"
        lines.append(f"| {f['id']} | {f['severity']} | {f['category']} | {f['rule']} | {where} |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--commit", default="unknown")
    a = ap.parse_args()

    findings = []
    findings += from_semgrep(load(a.raw, "semgrep"), a.target)
    findings += from_trivy(load(a.raw, "trivy"), a.target)
    findings += from_gitleaks(load(a.raw, "gitleaks"), a.target)
    findings = merge_osv(load(a.raw, "osv"), findings, a.target)

    seen, unique = set(), []
    for f in findings:
        if f["id"] not in seen:
            seen.add(f["id"])
            unique.append(f)
    unique.sort(key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9, f["category"], f["file"], f.get("line") or 0))

    by_cat = {}
    for f in unique:
        by_cat.setdefault(f["category"], Counter())[f["pathClass"]] += 1
    doc = {
        "schema": "vuln-kit/findings@1",
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "target": os.path.basename(a.target.rstrip("/")),
        "commit": a.commit,
        "toolsRun": sorted(n for n in ("semgrep", "trivy", "gitleaks", "osv") if load(a.raw, n) is not None),
        "summary": {
            "total": len(unique),
            "bySeverity": dict(Counter(f["severity"] for f in unique)),
            "byCategory": dict(Counter(f["category"] for f in unique)),
            "byCategoryAndPathClass": {k: dict(v) for k, v in by_cat.items()},
        },
        "findings": unique,
    }
    with open(os.path.join(a.out, "findings.json"), "w") as fh:
        json.dump(doc, fh, indent=2)
    with open(os.path.join(a.out, "findings.sarif"), "w") as fh:
        json.dump(to_sarif(unique, a.commit), fh, indent=2)
    with open(os.path.join(a.out, "summary.md"), "w") as fh:
        fh.write(summary_md(doc))
    print(f"  wrote {len(unique)} findings -> {a.out}/findings.json, findings.sarif, summary.md")


if __name__ == "__main__":
    main()
