#!/usr/bin/env python3
"""Generate the NIST 800-53 rule reference from the catalog and the check code.

  gen_nist_docs.py            -> docs/NIST_800_53.md and docs/nist_800_53.html

Run it after changing guard/nist_rules (catalog.json, frameworks.json or a check) so the reference matches the code.
"""
import html
import inspect
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "function"))

from guard.cis_rules.catalog import CATALOG as CIS  # noqa: E402
from guard.nist_rules import catalog as nist  # noqa: E402
from guard.nist_rules.checks import CHECKS  # noqa: E402
from guard.plugin_api import RESOURCE_CHECKS, SCAN_CHECKS  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
NAMES = nist.FRAMEWORKS
ORDER = {s: i for i, s in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])}
FAMILIES = {"AC": "Access Control", "AU": "Audit and Accountability", "CM": "Configuration Management",
            "CP": "Contingency Planning", "IA": "Identification and Authentication", "RA": "Risk Assessment",
            "SC": "System and Communications Protection", "SI": "System and Information Integrity"}

HOW_TO = """## How the pack works

* Every rule is an ordinary Compass rule: id `NIST-<key>`, plugin `nist_<key>`, categories `NIST 800-53`, `NIST <control>`,
  `MITRE <technique>` and `CIS <recommendation>` so findings filter by any framework. Admins enable, disable, re-rate and
  change settings on the Admin screen like any rule.
* Code: `function/guard/nist_rules/` (`catalog.json` metadata, `frameworks.json` names and the CIS crosswalk,
  `checks/*.py` one function per rule). `builtin_plugins/nist.py` registers them in the scanner.
* Resource checks evaluate the resources Compass already collects (no extra API calls unless the table says so). Scan checks
  call OCI with the scanner's read-only identity (`read all-resources in tenancy`); no new IAM policy is needed.
* The 54 CIS rules now also carry their NIST 800-53 controls and MITRE techniques (crosswalk at the end), so the
  NIST view of the tenancy is CIS + this pack. NIST rules do not repeat a CIS check; the `CIS` column lists the related
  recommendation.

### Running

```powershell
python scripts/build_cis_rules.py terraform/rules.json          # adds/refreshes the NIST rules, keeps admin edits
python -m pytest tests/test_nist_checks.py -q                    # one pass/fail case per rule, no OCI needed
python -I scripts/local_scan.py --rules terraform/rules.json --profile DEFAULT --only NIST-SC-7.1,NIST-AC-6.2 --out ./local-out
python scripts/test_plugin.py nist_sc_7_1 --resource sample_nsg.json   # one resource check against a saved resource
```

Deploying is the usual path: build the function ZIP (`scripts/build_archive.py`) and upload `rules.json`.

## Adding your own rule

1. **Catalog entry** in `function/guard/nist_rules/catalog.json` (the key is `<FAMILY>-<n>.<m>`, e.g. `SC-7.7`):

```json
"SC-7.7": {
  "title": "Subnet routes to an internet gateway and allows public IPs",
  "nist": ["SC-7"], "cis": [], "mitre": ["T1190"], "mitigations": ["M1030"],
  "severity": "MEDIUM",
  "description": "Why it matters.",
  "rule": "Finding when ... (plain words; shown in the rule description).",
  "remediation": "What to change in OCI.",
  "preventive_control": "Optional: how to stop it happening again.",
  "settings": {"allow_name_regex": ""},
  "reads": "Collected subnet records."
}
```

   Control, technique and mitigation ids must exist in `frameworks.json` (add the name there if it is new);
   `catalog.validate()` and the tests check this.

2. **Check** in the matching `checks/*.py` (or a new module imported from `checks/__init__.py`):

```python
@resource("SC-7.7", "subnet")                       # evaluated once per collected subnet
def check_sc_7_7(subnet, ctx):
    \"\"\"One-line statement of the compliant state.\"\"\"
    allow = setting(ctx, "SC-7.7", "allow_name_regex")   # admin value from the rule, else the catalog default
    if subnet.get("is_public") and subnet.get("routes_to_internet_gateway") and not (allow and re.search(allow, subnet["name"])):
        return Violation(f"Subnet {subnet['name']} is public and routes to the internet",
                         details={"cidr": subnet.get("cidr_block")})

@scan("XX-1.1", scope="tenancy")                    # or scope="regional" (once per region); sharded=True for per-compartment API loops
def check_xx_1_1(ctx):
    client = ctx.client(oci.identity.IdentityClient, region=ctx.home_region)
    ...
    yield Violation("message", resource_id=..., resource_name=..., compartment_id=..., check="sub-id", details={...})
```

   Return `None` when compliant; a `Violation` (or several, each with a distinct `check`) when not. `severity=` on a
   Violation overrides the rule's severity for that finding. Never put secret values in `details`.
   Resource attributes are listed in `docs/RESOURCE_TYPES.md`.

3. **Test** in `tests/test_nist_checks.py`: one failing and one passing case (`test_every_rule_has_a_test` fails until you do).
4. **Rebuild** rules and this reference: `python scripts/build_cis_rules.py terraform/rules.json examples/rules.json` and
   `python scripts/gen_nist_docs.py`.

For a one-off check you do not want in the product, use *Admin > Custom functions* instead (`docs/CUSTOM_CHECKS.md`):
same `@scan_check` API, uploaded without a rebuild, but limited to the read permissions of the custom function.
"""


def label(kind, ident):
    return f"{ident} {NAMES[kind].get(ident, '')}".rstrip()


def cis_label(code):
    return f"{code} {CIS[code]['name']}"


def spec_of(key):
    name = nist.plugin_name(key)
    return RESOURCE_CHECKS.get(name) or SCAN_CHECKS.get(name)


def kind_of(key):
    types = CHECKS[key]
    if types:
        return "resource: " + ", ".join(types)
    spec = SCAN_CHECKS[nist.plugin_name(key)]
    return f"scan: {spec.scope}" + (", per compartment batch" if spec.sharded else "")


def source_of(key):
    return inspect.getsource(spec_of(key).fn).rstrip()


def keys():
    return sorted(nist.CATALOG, key=nist._order)


def markdown() -> str:
    out = ["# NIST SP 800-53 Rev. 5 rules for OCI", "",
           "Generated by `scripts/gen_nist_docs.py` from `function/guard/nist_rules`. Do not edit by hand.", "",
           f"{len(nist.CATALOG)} rules in this pack, plus NIST/MITRE mappings on the {len(NAMES['cis_crosswalk'])} CIS rules. "
           "Mappings: NIST SP 800-53 Rev. 5 controls, CIS OCI Foundations Benchmark v3.1 recommendations, "
           "MITRE ATT&CK Enterprise (IaaS) techniques and mitigations.", "", HOW_TO,
           "## Summary", "", "| Rule | Finding | Severity | NIST 800-53 | CIS | MITRE ATT&CK | Check |", "|---|---|---|---|---|---|---|"]
    for k in keys():
        e = nist.CATALOG[k]
        out.append(f"| [NIST-{k}](#nist-{k.lower().replace('.', '')}) | {e['title']} | {e['severity']} | {', '.join(e['nist'])} | "
                   f"{', '.join(e.get('cis', [])) or '-'} | {', '.join(e.get('mitre', []))} | {kind_of(k)} |")
    family = None
    for k in keys():
        e = nist.CATALOG[k]
        fam = k.split("-")[0]
        if fam != family:
            family = fam
            out += ["", f"## {fam} - {FAMILIES.get(fam, fam)}"]
        out += ["", f"### NIST-{k}", "", f"**{e['title']}**", "",
                "| | |", "|---|---|",
                f"| Severity | {e['severity']} |",
                f"| NIST 800-53 | {'; '.join(label('nist', c) for c in e['nist'])} |",
                f"| CIS OCI v3.1 (related) | {'; '.join(cis_label(c) for c in e.get('cis', [])) or '-'} |",
                f"| MITRE techniques | {'; '.join(label('mitre', t) for t in e.get('mitre', [])) or '-'} |",
                f"| MITRE mitigations | {'; '.join(label('mitigations', m) for m in e.get('mitigations', [])) or '-'} |",
                f"| Check | `{nist.plugin_name(k)}` ({kind_of(k)}) |",
                f"| OCI reads | {e.get('reads', '-')} |",
                f"| Settings | {('`' + json.dumps(e['settings']) + '`') if e.get('settings') else '-'} |",
                "", f"**Why it matters.** {e['description']}", "", f"**Rule.** {e['rule']}", "",
                f"**Remediation.** {e['remediation']}"]
        if e.get("preventive_control"):
            out += ["", f"**Prevention.** {e['preventive_control']}"]
        out += ["", "```python", source_of(k), "```"]
    out += ["", "## CIS to NIST 800-53 and MITRE ATT&CK crosswalk", "",
            "These mappings are added to the existing CIS rules' categories and references.", "",
            "| CIS | Recommendation | NIST 800-53 | MITRE ATT&CK |", "|---|---|---|---|"]
    for code, m in sorted(NAMES["cis_crosswalk"].items(), key=lambda x: tuple(int(p) for p in x[0].split("."))):
        out.append(f"| CIS-{code} | {CIS[code]['name']} | {', '.join(m['nist'])} | {', '.join(m['mitre']) or '-'} |")
    return "\n".join(out) + "\n"


CSS = """
:root{--bg:#0b1020;--panel:#121a30;--line:#24304f;--text:#e6ebf5;--muted:#93a1bf;--accent:#5aa9ff;
--crit:#ff5d6c;--high:#ff9f43;--med:#f7d154;--low:#59d185;--code:#0a0f1d}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{padding:24px 32px 12px}h1{margin:0 0 4px;font-size:22px}header p{margin:0;color:var(--muted)}
.bar{display:flex;gap:10px;flex-wrap:wrap;padding:12px 32px;position:sticky;top:0;background:var(--bg);border-bottom:1px solid var(--line);z-index:2}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px 10px;font:inherit}
input{flex:1;min-width:240px}.count{color:var(--muted);align-self:center}
main{padding:16px 32px 48px}details{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin:0 0 8px}
summary{cursor:pointer;padding:10px 14px;display:grid;grid-template-columns:110px 1fr 90px;gap:12px;align-items:center;list-style:none}
summary::-webkit-details-marker{display:none}.id{font-family:ui-monospace,Consolas,monospace;color:var(--accent)}
.sev{font-size:12px;font-weight:600;text-align:center;border-radius:4px;padding:2px 6px;color:#111}
.CRITICAL{background:var(--crit)}.HIGH{background:var(--high)}.MEDIUM{background:var(--med)}.LOW{background:var(--low)}
.tags{grid-column:2/4;display:flex;gap:6px;flex-wrap:wrap}.tag{font-size:11px;border:1px solid var(--line);border-radius:10px;padding:0 7px;color:var(--muted)}
.body{padding:4px 18px 16px;border-top:1px solid var(--line)}table{border-collapse:collapse;width:100%;margin:10px 0}
td,th{border:1px solid var(--line);padding:6px 8px;vertical-align:top;text-align:left}th{color:var(--muted);font-weight:500;width:170px}
pre{background:var(--code);border:1px solid var(--line);border-radius:6px;padding:12px;overflow:auto;font:12px/1.45 ui-monospace,Consolas,monospace}
h2{font-size:17px;margin:28px 0 10px}.guide{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:4px 18px 12px}
.guide pre{white-space:pre-wrap}code{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.xw td:first-child{white-space:nowrap;font-family:ui-monospace,Consolas,monospace}
"""

JS = """
const q=document.getElementById('q'),fam=document.getElementById('fam'),sev=document.getElementById('sev'),n=document.getElementById('n');
function apply(){const t=q.value.toLowerCase();let c=0;document.querySelectorAll('details.rule').forEach(d=>{
const ok=(!t||d.dataset.text.includes(t))&&(!fam.value||d.dataset.fam===fam.value)&&(!sev.value||d.dataset.sev===sev.value);
d.style.display=ok?'':'none';if(ok)c++});n.textContent=c+' rules'}
[q,fam,sev].forEach(e=>e.addEventListener('input',apply));apply();
"""


def esc(s):
    return html.escape(str(s))


def html_page() -> str:
    rows = []
    for k in keys():
        e = nist.CATALOG[k]
        tags = [*(f"NIST {c}" for c in e["nist"]), *(f"CIS {c}" for c in e.get("cis", [])), *(f"MITRE {t}" for t in e.get("mitre", []))]
        cis = "<br>".join(f"{esc(c)} {esc(CIS[c]['name'])}" for c in e.get("cis", [])) or "-"
        table = [("NIST 800-53", "<br>".join(esc(label("nist", c)) for c in e["nist"])), ("CIS OCI v3.1 (related)", cis),
                 ("MITRE techniques", "<br>".join(esc(label("mitre", t)) for t in e.get("mitre", [])) or "-"),
                 ("MITRE mitigations", "<br>".join(esc(label("mitigations", m)) for m in e.get("mitigations", [])) or "-"),
                 ("Why it matters", esc(e["description"])), ("Rule", esc(e["rule"])), ("Remediation", esc(e["remediation"])),
                 ("Prevention", esc(e.get("preventive_control", "-"))), ("Check", f"<code>{nist.plugin_name(k)}</code> ({esc(kind_of(k))})"),
                 ("OCI reads", esc(e.get("reads", "-"))), ("Settings", f"<code>{esc(json.dumps(e['settings']))}</code>" if e.get("settings") else "-")]
        text = " ".join([k, e["title"], *tags, e["description"], e["rule"]]).lower()
        rows.append(
            f'<details class="rule" data-fam="{k.split("-")[0]}" data-sev="{e["severity"]}" data-text="{esc(text)}">'
            f'<summary><span class="id">NIST-{esc(k)}</span><span>{esc(e["title"])}</span><span class="sev {e["severity"]}">{e["severity"]}</span>'
            f'<span class="tags">{"".join(f"<span class=tag>{esc(t)}</span>" for t in tags)}</span></summary>'
            f'<div class="body"><table>{"".join(f"<tr><th>{a}</th><td>{b}</td></tr>" for a, b in table)}</table>'
            f'<pre>{esc(source_of(k))}</pre></div></details>')
    xw = "".join(f"<tr><td>CIS-{esc(c)}</td><td>{esc(CIS[c]['name'])}</td><td>{esc(', '.join(m['nist']))}</td>"
                 f"<td>{esc(', '.join(m['mitre']) or '-')}</td></tr>"
                 for c, m in sorted(NAMES["cis_crosswalk"].items(), key=lambda x: tuple(int(p) for p in x[0].split("."))))
    fams = "".join(f'<option value="{f}">{f} {esc(n)}</option>' for f, n in FAMILIES.items())
    guide = esc(HOW_TO)
    return (f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>Compass NIST 800-53 rules</title><style>{CSS}</style></head><body>"
            f"<header><h1>Compass NIST SP 800-53 Rev. 5 rules for OCI</h1><p>{len(nist.CATALOG)} rules mapped to NIST 800-53, "
            f"CIS OCI Foundations Benchmark v3.1 and MITRE ATT&amp;CK, with the Python check that finds each issue. "
            f"Generated from function/guard/nist_rules.</p></header>"
            f"<div class=bar><input id=q placeholder='Search id, control (AC-6), technique (T1190), CIS (2.1), text'>"
            f"<select id=fam><option value=''>All families</option>{fams}</select>"
            f"<select id=sev><option value=''>All severities</option>{''.join(f'<option>{s}</option>' for s in ORDER if s != 'INFO')}</select>"
            f"<span class=count id=n></span></div><main>{''.join(rows)}"
            f"<h2>CIS to NIST 800-53 and MITRE ATT&amp;CK crosswalk</h2><p>Added to the existing CIS rules' categories and references.</p>"
            f"<table class=xw><tr><th>CIS</th><th>Recommendation</th><th>NIST 800-53</th><th>MITRE ATT&amp;CK</th></tr>{xw}</table>"
            f"<h2>How it works and adding your own rule</h2><div class=guide><pre>{guide}</pre></div>"
            f"</main><script>{JS}</script></body></html>")


def main() -> int:
    errs = nist.validate()
    if errs:
        print("\n".join(errs))
        return 1
    (ROOT / "docs" / "NIST_800_53.md").write_text(markdown(), encoding="utf-8", newline="\n")
    (ROOT / "docs" / "nist_800_53.html").write_text(html_page(), encoding="utf-8", newline="\n")
    print(f"docs/NIST_800_53.md and docs/nist_800_53.html: {len(nist.CATALOG)} rules")
    return 0


if __name__ == "__main__":
    sys.exit(main())
