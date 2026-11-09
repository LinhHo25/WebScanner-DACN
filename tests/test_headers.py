from scanner.checks.headers import SecurityHeadersCheck, parse_set_cookie
from scanner.models import Page, Severity


def page(url="http://localhost/", headers=None, cookies=(), ctype="text/html"):
    h = {"content-type": ctype, **(headers or {})}
    return Page(url=url, status_code=200, depth=0, content_type=ctype, headers=h, set_cookies=list(cookies))


GOOD = {
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


def run(*pages):
    return SecurityHeadersCheck().run("http://localhost/", list(pages))


def params(findings, type_=None):
    return sorted(f.param for f in findings if type_ in (None, f.type))


def test_all_headers_missing_on_http():
    f = run(page())
    # HSTS không áp dụng cho HTTP
    assert params(f) == [
        "Content-Security-Policy", "Referrer-Policy", "X-Content-Type-Options", "X-Frame-Options",
    ]  # fmt: skip
    assert {x.type for x in f} == {"missing-security-header"}


def test_good_headers_no_findings():
    assert run(page(headers=GOOD)) == []


def test_hsts_required_only_on_https():
    assert "Strict-Transport-Security" not in params(run(page(headers=GOOD)))
    f = run(page(url="https://localhost/", headers=GOOD))
    assert params(f) == ["Strict-Transport-Security"]
    ok = run(page(url="https://localhost/", headers={**GOOD, "strict-transport-security": "max-age=31536000"}))
    assert ok == []


def test_frame_ancestors_replaces_x_frame_options():
    h = {k: v for k, v in GOOD.items() if k != "x-frame-options"}
    h["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
    assert run(page(headers=h)) == []


def test_wrong_nosniff_value_is_reported():
    f = run(page(headers={**GOOD, "x-content-type-options": "sniff"}))
    assert params(f) == ["X-Content-Type-Options"]
    assert "sniff" in f[0].evidence


def test_non_html_page_skips_header_checks():
    assert run(page(ctype="application/json")) == []


def test_cookie_without_flags():
    f = run(page(headers=GOOD, cookies=["sid=abc123"]))
    assert params(f, "insecure-cookie") == ["sid", "sid", "sid"]
    by_sev = {x.severity for x in f}
    assert by_sev == {Severity.MEDIUM, Severity.LOW, Severity.INFO}  # HttpOnly / SameSite / Secure (http)
    assert all(x.param == "sid" for x in f)


def test_cookie_secure_severity_is_low_on_https():
    f = run(page(url="https://localhost/", headers={**GOOD, "strict-transport-security": "x"},
                 cookies=["sid=1; HttpOnly; SameSite=Lax"]))
    assert [(x.severity, "Secure" in x.evidence) for x in f] == [(Severity.LOW, True)]


def test_cookie_with_all_flags_and_case_insensitive():
    f = run(page(headers=GOOD, cookies=["sid=1; Path=/; HTTPONLY; secure; samesite=Strict"]))
    assert f == []


def test_cookie_value_is_redacted_in_evidence():
    f = run(page(headers=GOOD, cookies=["sid=SUPERSECRET; Path=/"]))
    assert f and all("SUPERSECRET" not in x.evidence for x in f)


def test_cookies_checked_even_on_non_html():
    f = run(page(ctype="application/json", cookies=["a=1"]))
    assert params(f) == ["a", "a", "a"]


def test_parse_set_cookie():
    name, attrs = parse_set_cookie("id=a3fWa; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure; HttpOnly; SameSite=Lax")
    assert name == "id"
    assert attrs["secure"] == "" and "httponly" in attrs and attrs["samesite"] == "Lax"
