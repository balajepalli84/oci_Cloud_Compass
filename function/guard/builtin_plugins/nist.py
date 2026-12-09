"""Built-in plugin: the NIST SP 800-53 checks (one plugin per rule, see guard/nist_rules)."""
import guard.nist_rules.checks  # noqa: F401  (registers the plugins)
