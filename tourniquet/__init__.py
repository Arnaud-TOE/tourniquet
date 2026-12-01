"""Tourniquet: probe-withheld virtual patching.

An AI agent drafts a WAF rule from a vulnerability advisory and its fix diff, without ever
seeing the public test probe. A deterministic Coraza + OWASP CRS judge then decides, on a
hidden probe and frozen benign traffic, whether the rule may be published.
"""

__version__ = "0.1.0"
