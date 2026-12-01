from tourniquet.models import HttpRequest
from tourniquet.sources.leak import check, probe_values
from tourniquet.sources.scrub import scrub_advisory, scrub_diff

ADVISORY = """# SQL injection in /api/export

The `sort` parameter of `/api/export` is concatenated into a query.

### Impact
Unauthenticated attackers can read the database.

### PoC
```
curl 'http://host/api/export?sort=id,(select pg_sleep(5))'
```

### Patches
Fixed in 2.4.1.
"""

DIFF = """diff --git a/src/export.py b/src/export.py
--- a/src/export.py
+++ b/src/export.py
@@ -1 +1 @@
-q = f"ORDER BY {sort}"
+q = "ORDER BY " + ALLOWED[sort]
diff --git a/tests/test_export.py b/tests/test_export.py
--- a/tests/test_export.py
+++ b/tests/test_export.py
@@ -0,0 +1 @@
+payload = "id,(select pg_sleep(5))"
diff --git a/CHANGELOG.md b/CHANGELOG.md
--- a/CHANGELOG.md
+++ b/CHANGELOG.md
@@ -0,0 +1 @@
+- fix sqli
"""


def test_poc_section_is_removed_but_patches_section_kept():
    text, removed = scrub_advisory(ADVISORY)
    assert "pg_sleep" not in text
    assert "Fixed in 2.4.1" in text
    assert "The `sort` parameter" in text
    assert any("PoC" in r for r in removed)


def test_test_files_and_changelog_are_removed_from_diff():
    text, kept, removed, truncated = scrub_diff(DIFF)
    assert kept == ["src/export.py"]
    assert set(removed) == {"tests/test_export.py", "CHANGELOG.md"}
    assert "pg_sleep" not in text
    assert not truncated


def _probe():
    return [HttpRequest(id="p", method="GET", uri="/api/export?sort=id,(select%20pg_sleep(5))",
                        headers={"Host": ["target.local"]})]


def test_leak_detects_payload_value_but_not_bare_path():
    values, paths = probe_values(_probe())
    assert "id,(select pg_sleep(5))" in values
    assert paths == ["/api/export"]
    clean = check(_probe(), "The sort parameter of /api/export is injectable.")
    assert not clean.leaked
    assert clean.path_mentioned == ["/api/export"]
    dirty = check(_probe(), "Example: sort=id,(select pg_sleep(5))")
    assert dirty.leaked
