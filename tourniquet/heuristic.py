"""E1: a no-model baseline. Regexes over the fix diff pick a route and a parameter, then apply a generic
deny-list. It exists to show what the model adds; it is deliberately simple and fixed before any run.
"""

from __future__ import annotations

import re
from collections import Counter

from .rules import RuleIR

_ROUTE = [
    re.compile(r"""@\w+\.(?:route|get|post|put|patch|delete)\(\s*['"](/[^'"\s]*)['"]"""),  # flask, aiohttp
    re.compile(r"""\b(?:app|router|routes|api|bp)\.(?:get|post|put|patch|delete|all|route)\(\s*['"`](/[^'"`\s]*)"""),
    re.compile(r"""@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?["'](/[^"']*)["']"""),
    re.compile(r"""HandleFunc\(\s*"(/[^"]*)\""""),
    re.compile(r"""\bpath\(\s*['"]([^'"]+/)['"]"""),                                                   # django
]
_PARAM = [
    re.compile(r"""request\.(?:args|form|values|GET|POST|query_params)(?:\.get)?[\[(]\s*['"](\w+)['"]"""),
    re.compile(r"""request\.rel_url\.query(?:\.get)?[\[(]\s*['"](\w+)['"]"""),
    re.compile(r"""\breq\.(?:query|body|params)\.(\w+)"""),
    re.compile(r"""\$_(?:GET|POST|REQUEST|COOKIE)\[\s*['"](\w+)['"]"""),
    re.compile(r"""getParameter\(\s*"(\w+)"\)"""),
    re.compile(r"""@RequestParam\(\s*(?:value\s*=\s*|name\s*=\s*)?"(\w+)\""""),
    re.compile(r"""FormValue\(\s*"(\w+)"\)"""),
]
# Generic "dangerous input" deny-list: traversal, CR/LF, shell and markup metacharacters, quotes.
DENY = r"""\.\.[/\\]|[\r\n]|[;|`$<>]|['"]"""


def _changed(diff: str) -> list[str]:
    return [ln[1:] for ln in diff.splitlines() if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]


def propose(diff: str) -> RuleIR:
    lines = _changed(diff)
    every = diff.splitlines()
    routes: Counter[str] = Counter()
    params: Counter[str] = Counter()
    for ln in every:
        for rx in _ROUTE:
            for m in rx.finditer(ln):
                if len(m.group(1).strip("/")) > 0 and "{" not in m.group(1) and "<" not in m.group(1):
                    routes[m.group(1)] += 1
    for ln in lines:
        for rx in _PARAM:
            for m in rx.finditer(ln):
                params[m.group(1)] += 1
    if not routes:
        return RuleIR(decision="ABSTAIN", abstain_reason="ADVISORY_TOO_THIN",
                      rationale="E1 heuristic: no route declaration found in the fix diff.")
    route = routes.most_common(1)[0][0]
    target = f"ARGS:{params.most_common(1)[0][0]}" if params else "ARGS"
    return RuleIR.model_validate({
        "decision": "RULE",
        "rationale": f"E1 heuristic: route {route} and input {target} found in the fix diff; generic deny-list.",
        "scope": {"methods": ["GET", "POST"], "path": {"match": "suffix", "value": route}},
        "conditions": [{"target": target, "operator": "rx", "value": DENY, "transforms": ["urlDecodeUni"]}],
    })
