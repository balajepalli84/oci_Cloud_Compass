"""NIST SP 800-53 Rev. 5 controls that OCI configuration can show, as native Compass rules.

  catalog.json     one entry per rule: title, NIST/CIS/MITRE mappings, severity, rule, remediation, settings
  frameworks.json  control, technique and mitigation names, and the CIS -> NIST/MITRE crosswalk
  catalog.py       turns the catalog into rule definitions (id "NIST-<key>", plugin "nist_<key>")
  checks/          one plugin per rule, grouped by area

To add a rule: add an entry to catalog.json, write a check decorated with @resource("<key>", "<type>") or
@scan("<key>") in checks/, then run scripts/build_cis_rules.py. See docs/NIST_800_53.md.
"""
