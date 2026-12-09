from __future__ import annotations

from govverify.page import brand_spots, extract

from .conftest import EXAMPLES


def test_clone_page_facts() -> None:
    f = extract((EXAMPLES / "pages" / "reportfraud-clone.html").read_text(encoding="utf-8"))
    assert f.asks_for == ["drivers_license", "passport", "ssn"]
    assert f.banner
    assert f.form_actions == ["https://collect.example.invalid/submit"]
    assert any("Federal Trade Commission" in s for s in brand_spots(f))


def test_news_page_has_no_brand_spot_for_body_mentions() -> None:
    f = extract((EXAMPLES / "pages" / "news-article.html").read_text(encoding="utf-8"))
    assert f.asks_for == []
    assert not f.banner
    assert not any("Federal Trade Commission" in s for s in brand_spots(f))


def test_fields_from_attributes() -> None:
    html = (
        '<form><input name="routing_number"><input placeholder="Social Security Number">'
        '<input aria-label="Passport"><input type="hidden" name="ssn"></form>'
    )
    f = extract(html)
    assert f.asks_for == ["bank_login", "passport", "ssn"]


def test_password_on_bank_page() -> None:
    f = extract("<p>Sign in to your bank</p><form><input name='u'><input type='password' name='p'></form>")
    assert "bank_login" in f.asks_for


def test_script_text_is_ignored() -> None:
    f = extract("<script>var t='An official website of the United States government'</script><p>hi</p>")
    assert not f.banner
    assert f.text == "hi"


def test_broken_html_does_not_raise() -> None:
    f = extract("<form><label for=x>SSN<input id=x name=a")
    assert f.forms == 1
