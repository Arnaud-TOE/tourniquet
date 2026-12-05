# Third-party components and data

Tourniquet's own code (everything under `tourniquet/`, `judge/*.go`, `site/`, `tests/`) was written during the
Zyrelyx Global AI Hackathon sprint (Dec 1–7, 2026) and is released under Apache-2.0 (see `LICENSE`).
It builds on the following third-party work, used unmodified.

## Engines and libraries

| Component | Version | License | Used for |
|---|---|---|---|
| [OWASP Coraza](https://github.com/corazawaf/coraza) (`coraza/v3`) | v3.8.1 | Apache-2.0 | The WAF engine that judges every request |
| [coraza-coreruleset](https://github.com/corazawaf/coraza-coreruleset) (embeds **OWASP CRS v4**) | v4.25.0 | Apache-2.0 | Stock CRS baseline (PL1, PL2) |
| [libinjection-go](https://github.com/corazawaf/libinjection-go) | v0.3.3 | BSD-style | SQLi/XSS detection used by CRS operators |
| [mergefs](https://github.com/jcchavezs/mergefs) | v0.1.1 | Apache-2.0 | Loading embedded CRS files |
| Indirect Go modules compiled into the judge (`goccy/go-json`, `goccy/go-yaml`, `tidwall/*`, `kaptinlin/*`, `petar-dambovaliev/aho-corasick`, `gotnospirit/*`, `valllabh/ocsf-schema-golang`, `golang.org/x/{net,sync,text}`, `google.golang.org/protobuf`, `rsc.io/binaryregexp`) | see `judge/go.sum` | MIT / Apache-2.0 / BSD-style | Coraza dependencies |
| [Go toolchain](https://go.dev) | 1.27.4 | BSD-style | Building the judge |
| [pydantic](https://github.com/pydantic/pydantic) | ≥2.7 | MIT | Typed data model |
| [PyYAML](https://github.com/yaml/pyyaml) | ≥6.0 | MIT | Reading nuclei templates |
| [httpx](https://github.com/encode/httpx) | ≥0.27 | BSD-3-Clause | Fetching advisories and diffs |
| [pytest](https://pytest.org), [ruff](https://github.com/astral-sh/ruff), [mypy](https://mypy-lang.org) | dev only | MIT | Tests and linting |

## Data

| Source | License / terms | How it is used |
|---|---|---|
| [ProjectDiscovery nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), commit pinned in `data/pool/manifest.json` | MIT | The hidden test probes. Pool templates are copied unmodified into `data/pool/templates/`. |
| [NVD](https://nvd.nist.gov) CVE API | Public domain (U.S. government work); NVD is not affiliated with this project and does not endorse it | Advisory text shown to the agent (scrubbed) |
| [GitHub Advisory Database](https://github.com/advisories) | CC-BY-4.0 | Advisory text shown to the agent (scrubbed); source URL kept in `data/inputs/<CVE>/advisory.json` |
| Upstream fix commits referenced by the advisories | Each project's own license | Scrubbed fix diffs in `data/inputs/<CVE>/fix.diff`, source URLs in `fix_meta.json` |

## Models

| Model | Provider | Used for |
|---|---|---|
| Gemini (exact model id and date recorded per run) | Google, Gemini API free tier | Drafting rule proposals. Free-tier inputs may be used by Google to improve its products; all inputs here are public data. |
| `nvidia/nemotron-3-ultra-550b-a55b` | NVIDIA NIM (OpenAI-compatible API) | Drafting rule proposals for agent v4.3 |

## Fonts

| Font | License | Used for |
|---|---|---|
| [Geist, Geist Mono](https://github.com/vercel/geist-font) via Google Fonts | SIL OFL 1.1 | The site and the film |

## Prior work we acknowledge (not used as code)

AWS RuleForge (arXiv 2604.01977), Miggo WAF Copilot, Edgescan WAF 2.0, VibeWAF (AgenticOS 2026) and the
OWASP Virtual Patching Cheat Sheet. Tourniquet differs in that the rule is drafted **without the probe**, and only
the Coraza engine decides acceptance.

Tourniquet is not affiliated with OWASP, Coraza, ProjectDiscovery, NIST or GitHub.
