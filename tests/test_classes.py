from tourniquet.classes import is_auth_class


def test_auth_class_from_template_name_and_specific_tags_only():
    assert is_auth_class("Dragonfly Manager < 2.4.1 - Missing Authentication on Jobs API", {"cve", "unauth"})
    assert is_auth_class("Sonarr < 4.0.16 - X-Forwarded-For Authentication Bypass", set())
    assert is_auth_class("Some App - Info Leak", {"auth-bypass"})
    # nuclei's generic "unauth" tag and "Unauthenticated <other vuln>" are not the authentication class
    assert not is_auth_class("Recce <= 1.49.0 - Unauthenticated SQL Execution", {"unauth", "sqli"})
    assert not is_auth_class("Cacti - Local File Inclusion", {"unauth", "lfi"})
