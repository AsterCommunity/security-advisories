#!/usr/bin/env python3
"""Render the published GitHub security advisories of AsterCommunity products
into this repository's markdown pages, OSV records and index.

Everything here is a projection: the advisories on the product repositories
are the source of truth, the output is generated, and hand edits get
overwritten on the next run.

Usage:
    python3 -I scripts/generate.py           # (re)render everything
    python3 -I scripts/generate.py --check   # exit 1 when output would change

Reads published advisories only, through read-only GitHub API calls.
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

PRODUCTS = {
    "AsterYggdrasil": {"ecosystem": "AsterYggdrasil"},
    "AsterDrive": {"ecosystem": "AsterDrive"},
    "AsterForge": {"ecosystem": "crates.io"},  # crate names come from each advisory
    "aster-automation": {"ecosystem": "AsterCommunity/aster-automation"},
}

ASA_RE = re.compile(r"^ASA-\d{4}-\d{4}\b")


def gh(path: str) -> dict | list:
    out = subprocess.run(
        ["gh", "api", f"repos/AsterCommunity/{path}", "--paginate"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out)


# --- CVSS vectors and the 3.1 base score (FIRST spec) for CSAF records ---


def text(value: object) -> str:
    """Projection strings: the API returns null for fields that are not set."""
    return value if isinstance(value, str) else ""


def _cvss_section(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def cvss_vectors(adv: dict) -> tuple[str, str, float | None]:
    """Return (v3 vector, v4 vector, v4 score) from a GitHub advisory.

    GitHub exposes CVSS 4.0 only through `cvss_severities.cvss_v4`; the legacy
    `cvss` object carries a 3.x vector or explicit nulls. The API already
    computes the 4.0 base score, so it is passed through, never recomputed.
    """
    sev = _cvss_section(adv.get("cvss_severities"))
    v3_info = _cvss_section(sev.get("cvss_v3"))
    v4_info = _cvss_section(sev.get("cvss_v4"))
    legacy = _cvss_section(adv.get("cvss"))
    v3 = text(v3_info.get("vector_string"))
    v4 = text(v4_info.get("vector_string"))
    v4_score = v4_info.get("score")
    legacy_vector = text(legacy.get("vector_string"))
    if legacy_vector.startswith("CVSS:4."):
        v4 = v4 or legacy_vector
        if v4_score is None:
            v4_score = legacy.get("score")
    elif legacy_vector and not v3:
        v3 = legacy_vector
    if isinstance(v4_score, bool) or not isinstance(v4_score, (int, float)):
        v4_score = None
    return v3, v4, v4_score

CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},  # reference: RedHatProductSecurity/cvss constants3.py
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.50}},  # scope-changed uses the higher weights (reference get_value special case)
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def cvss_roundup(value: float) -> float:
    quantized = round(value * 100000)
    if quantized % 10000 == 0:
        return quantized / 100000.0
    return (quantized // 10000 + 1) / 10.0


def cvss_base_score(vector: str) -> float:
    metrics = {}
    for part in vector.split("/"):
        key, _, value = part.partition(":")
        metrics[key] = value
    scope_changed = metrics.get("S") == "C"
    av = CVSS_WEIGHTS["AV"][metrics["AV"]]
    ac = CVSS_WEIGHTS["AC"][metrics["AC"]]
    pr_table = CVSS_WEIGHTS["PR"]["C" if scope_changed else "U"]
    pr = pr_table[metrics["PR"]]
    ui = CVSS_WEIGHTS["UI"][metrics["UI"]]
    impact_weights = CVSS_WEIGHTS["CIA"]
    iss = 1 - (1 - impact_weights[metrics["C"]]) * (1 - impact_weights[metrics["I"]]) * (1 - impact_weights[metrics["A"]])
    isc = min(iss, 0.915)
    if scope_changed:
        impact = 7.52 * (isc - 0.029) - 3.25 * (isc - 0.02) ** 15
    else:
        impact = 6.42 * isc
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    factor = 1.08 if scope_changed else 1.0
    return cvss_roundup(min(factor * (impact + exploitability), 10.0))


# Known FIRST reference vectors: a wrong implementation fails loudly here.
for _vector, _expected in (
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 8.8),
):
    _got = cvss_base_score(_vector)
    assert _got == _expected, f"CVSS self-check failed: {_vector} -> {_got}, expected {_expected}"


def parse_asa(description: str) -> str | None:
    first = description.splitlines()[0].strip() if description else ""
    return first if ASA_RE.fullmatch(first) else None


def parse_range(vulnerable: str) -> tuple[str, str]:
    """>= X, < Y' -> (introduced, fixed); a missing lower bound becomes '0'."""
    lower = re.search(r">=\s*([^,]+)", vulnerable)
    upper = re.search(r"<\s*(.+)", vulnerable)
    return (lower.group(1).strip() if lower else "0", upper.group(1).strip() if upper else "")


def front_matter(fields: dict[str, str]) -> str:
    lines = ["---"]
    for key, value in fields.items():
        lines.append(f"{key}: {json.dumps(value, ensure_ascii=False)}")
    lines.append("---")
    return "\n".join(lines)


def render_markdown(product: str, adv: dict, asa: str, ecosystem_default: str, body: str) -> str:
    vulns = adv.get("vulnerabilities") or []
    ranges = "; ".join(v.get("vulnerable_version_range", "") for v in vulns)
    patched = ", ".join(sorted({v.get("patched_version") or "" for v in vulns} - {""}))
    if not patched:
        patched = ", ".join(sorted({parse_range(v.get("vulnerable_version_range", ""))[1] for v in vulns} - {""}))
    cve = adv.get("cve_id") or ""
    v3_vector, v4_vector, _ = cvss_vectors(adv)
    meta = {
        "id": asa,
        "product": product,
        "title": text(adv.get("summary")),
        "severity": text(adv.get("severity")),
        "cvss": v4_vector or v3_vector,
        "cwes": [c.get("cwe_id") for c in adv.get("cwes") or []],
        "ghsa": text(adv.get("ghsa_id")),
        "cve": cve,
        "published": text(adv.get("published_at")),
        "updated": text(adv.get("updated_at")),
        "ecosystem": ecosystem_default,
        "patched": patched,
        "affected_ranges": ranges,
    }
    url = f"https://github.com/AsterCommunity/{meta['product']}/security/advisories/{adv['ghsa_id']}"
    parts = [front_matter(meta), "", f"# {asa}: {text(adv.get('summary'))}", "", body, "", "---", "",
             f"Advisory ID: {asa}", f"GitHub advisory: {url}"]
    if cve:
        parts += [f"CVE: {cve}"]
    return "\n".join(parts) + "\n"


def render_osv(product: str, adv: dict, asa: str, ecosystem_default: str) -> dict:
    affected = []
    for v in adv.get("vulnerabilities") or []:
        introduced, fixed = parse_range(v.get("vulnerable_version_range", ""))
        events = [{"introduced": introduced}]
        if fixed:
            events.append({"fixed": fixed})
        package = {"name": (v.get("package") or {}).get("name", ecosystem_default)}
        if ecosystem_default == "crates.io":
            package["ecosystem"] = "crates.io"
        else:
            package["ecosystem"] = ecosystem_default
        affected.append({
            "package": package,
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
            "database_specific": {"source": adv.get("ghsa_id")},
        })
    aliases = [asa] + ([adv["cve_id"]] if adv.get("cve_id") else [])
    v3_vector, v4_vector, _ = cvss_vectors(adv)
    severity = []
    if v3_vector:
        severity.append({"type": "CVSS_V3", "score": v3_vector})
    if v4_vector:
        severity.append({"type": "CVSS_V4", "score": v4_vector})
    record = {
        "schema_version": "1.6.2",
        "id": adv["ghsa_id"],
        "modified": adv.get("updated_at", adv.get("published_at", "")),
        "published": adv.get("published_at", ""),
        "aliases": aliases,
        "summary": text(adv.get("summary")),
        "details": (adv.get("description") or "").replace("\r\n", "\n").replace("\r", "\n"),
        "severity": severity,
        "affected": affected,
        "database_specific": {
            "advisory_url": f"https://github.com/AsterCommunity/{product}/security/advisories/{adv['ghsa_id']}",
        },
    }
    if adv.get("cwes"):
        record["database_specific"]["cwes"] = [c.get("cwe_id") for c in adv["cwes"]]
    return record



def render_csaf(product: str, adv: dict, asa: str) -> dict:
    vulns = adv.get("vulnerabilities") or []
    range_name = "; ".join(v.get("vulnerable_version_range", "") for v in vulns)
    product_id = f"{product}:{asa}"
    scores = []
    v3_vector, _v4_vector, _v4_score = cvss_vectors(adv)
    # CSAF 2.0 only defines cvss_v2 / cvss_v3; a CVSS 4.0 vector stays in the
    # markdown projection and the OSV record until CSAF gains a 4.0 field.
    if v3_vector:
        scores.append({
            "products": [product_id],
            "cvss_v3": {
                "version": "3.1",
                "vectorString": v3_vector,
                "baseScore": cvss_base_score(v3_vector),
            },
        })
    ghsa_url = f"https://github.com/AsterCommunity/{product}/security/advisories/{adv['ghsa_id']}"
    vulnerability = {
        "title": text(adv.get("summary")),
        "description": (adv.get("description") or "").replace("\r\n", "\n").replace("\r", "\n"),
        "references": [{"category": "external", "summary": "GitHub advisory", "url": ghsa_url}],
    }
    if adv.get("cve_id"):
        vulnerability["cve"] = adv["cve_id"]
    if scores:
        vulnerability["scores"] = scores
    remediation = "Fixed in " + ", ".join(sorted({parse_range(v.get("vulnerable_version_range", ""))[1] for v in vulns} - {""}))
    vulnerability["remediations"] = [{
        "category": "vendor_fix",
        "details": remediation,
        "product_ids": [product_id],
    }]
    published = adv.get("published_at", "")
    return {
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "distribution": {"tlp": {"label": "CLEAR"}},
            "lang": "en",
            "publisher": {
                "category": "vendor",
                "name": "AsterCommunity",
                "namespace": "https://astercosm.com",
            },
            "references": [{"category": "self", "summary": f"Advisory {asa} on security.astercosm.com", "url": f"https://security.astercosm.com/advisories/{product}/{asa}/"}],
            "title": f"{asa}: {text(adv.get('summary'))}",
            "tracking": {
                "current_release_date": published,
                "initial_release_date": published,
                "generator": {"engine": {"name": "astercommunity-security-advisories-generator", "version": "1.0"}},
                "id": asa,
                "status": "final",
                "version": "1",
            },
        },
        "product_tree": {
            "branches": [
                {
                    "category": "vendor",
                    "name": "AsterCommunity",
                    "branches": [
                        {
                            "category": "product_name",
                            "name": product,
                            "branches": [
                                {
                                    "category": "product_version_range",
                                    "name": range_name,
                                    "product": {
                                        "product_id": product_id,
                                        "name": f"{product} ({range_name})",
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        },
        "vulnerabilities": [vulnerability],
    }


def render_index(entries: list[dict]) -> str:
    out = ["# AsterCommunity security advisories", "",
           "Generated projection of the published GitHub security advisories of AsterCommunity products.",
           "The advisories on the product repositories are the source of truth; this index and every file here are generated. Hand edits are overwritten.", ""]
    by_product: dict[str, list[dict]] = {}
    for e in entries:
        by_product.setdefault(e["product"], []).append(e)
    for product in sorted(by_product):
        out += [f"## {product}", "", "| Advisory | Title | Severity | CVE | GitHub advisory |", "|---|---|---|---|---|"]
        for e in sorted(by_product[product], key=lambda x: x["id"]):
            cve = e["cve"] or "-"
            out.append(f"| {e['id']} | {e['title']} | {e['severity']} | {cve} | [{e['ghsa']}]({e['url']}) |")
        out.append("")
    return "\n".join(out)


def main() -> int:
    check = "--check" in sys.argv
    entries: list[dict] = []
    desired: dict[pathlib.Path, str] = {}

    for product, cfg in PRODUCTS.items():
        advisories = gh(f"{product}/security-advisories")
        for adv in advisories:
            if adv.get("state") != "published":
                continue
            body_full = adv.get("description") or ""
            asa = parse_asa(body_full)
            if not asa:
                print(f"SKIP {product}: published advisory without an ASA id line: {adv.get('ghsa_id')}")
                continue
            body = "\n".join(body_full.splitlines()[1:]).strip()
            md = render_markdown(product, adv, asa, cfg["ecosystem"], body)
            osv = json.dumps(render_osv(product, adv, asa, cfg["ecosystem"]), indent=2, ensure_ascii=False) + "\n"
            desired[REPO_ROOT / "advisories" / product / f"{asa}.md"] = md
            desired[REPO_ROOT / "osv" / product / f"{asa}.json"] = osv
            csaf = json.dumps(render_csaf(product, adv, asa), indent=2, ensure_ascii=False) + "\n"
            desired[REPO_ROOT / "csaf" / product / f"{asa}.json"] = csaf
            url = f"https://github.com/AsterCommunity/{product}/security/advisories/{adv['ghsa_id']}"
            entries.append({
                "product": product, "id": asa, "title": text(adv.get("summary")),
                "severity": text(adv.get("severity")), "cve": text(adv.get("cve_id")),
                "ghsa": adv.get("ghsa_id"), "url": url,
            })

    desired[REPO_ROOT / "INDEX.md"] = render_index(entries)

    changed = 0
    for path, content in sorted(desired.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        old = path.read_text() if path.exists() else None
        if old != content:
            changed += 1
            if not check:
                path.write_text(content)
                print(f"W {path.relative_to(REPO_ROOT)}")

    for pattern in ("advisories/*/*.md", "osv/*/*.json", "csaf/*/*.json"):
        for path in REPO_ROOT.glob(pattern):
            if path not in desired:
                changed += 1
                if not check:
                    path.unlink()
                    print(f"D {path.relative_to(REPO_ROOT)}")

    verb = "would change" if check else "changed"
    print(f"{len(entries)} advisories, {changed} files {verb}")
    return 1 if check and changed else 0


if __name__ == "__main__":
    sys.exit(main())
