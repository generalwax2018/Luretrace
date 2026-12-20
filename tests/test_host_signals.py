"""Credential-page host signals: lookalike brand domains, free hosting, risky TLDs, bare IPs.

These are weak on their own, so each must stay under the suspicious threshold alone, and real
sites that merely resemble the patterns must not be flagged as brand lookalikes.
"""
import pytest

from luretrace.models import Hop
from luretrace.signals import brand_lookalike_domain, evaluate, label_for, total


def login_hop(url: str, index: int = 1, password: bool = True) -> Hop:
    return Hop(index=index, requested_url=url, final_url=url, status=200, title="Welcome",
               has_password_field=password, has_email_field=True, text_excerpt="Welcome back")


@pytest.mark.parametrize("url,brand,kind", [
    ("https://microsoft-login.example.com/", "Microsoft", None),  # registrable is example.com: no match
    ("https://microsoft-login.com/", "Microsoft", "contains"),
    ("https://micros0ft.com/", "Microsoft", "homoglyph"),
    ("https://micros0ft-account-verify.com/", "Microsoft", "homoglyph"),
    ("https://microsft.com/", "Microsoft", "typosquat"),
    ("https://gooogle.com/", "Google", "typosquat"),
    ("https://g00gle.com/", "Google", "homoglyph"),
    ("https://d0cusign.net/", "DocuSign", "homoglyph"),
])
def test_lookalike_domains(url, brand, kind):
    found = brand_lookalike_domain(url)
    if kind is None:
        assert found is None
    else:
        assert found == (brand, kind)


@pytest.mark.parametrize("url", [
    "https://login.microsoftonline.com/", "https://www.microsoft.com/", "https://accounts.google.com/",
    "https://mail.google.com/", "https://acme.okta.com/", "https://acme.oktapreview.com/",
    "https://www.dropbox.com/login", "https://app.docusign.com/",
    # ordinary words one letter away from a short brand name
    "https://octa.example/", "https://oktav.com/", "https://example.com/", "https://black.com/",
    "https://sharepoint.com/", "https://github.com/login",
])
def test_real_and_unrelated_domains_are_not_lookalikes(url):
    assert brand_lookalike_domain(url) is None


def names(signals):
    return {s.name for s in signals}


def test_each_host_signal_is_weak_alone():
    for url, expected in [
        ("https://acme-portal.vercel.app/login", "credential_page_on_free_hosting"),
        ("https://acme-portal.top/login", "credential_page_risky_tld"),
    ]:
        signals = evaluate([login_hop(url, index=0)], complete=True)
        assert expected in names(signals)
        assert label_for(total(signals)) == "clean"


def test_ip_literal_credential_page_scores_but_stays_below_malicious():
    signals = evaluate([login_hop("http://203.0.113.9/login", index=0)], complete=True)
    assert "credential_page_on_ip" in names(signals)
    assert label_for(total(signals)) == "clean"  # 25 < 30: one weak signal never convicts


def test_lookalike_login_reached_by_following_a_link_is_flagged():
    first = Hop(index=0, requested_url="https://share.example.net/doc", final_url="https://share.example.net/doc",
                status=200, title="Shared file", text_excerpt="A file was shared with you")
    login = login_hop("https://micros0ft-account-verify.com/signin")
    signals = evaluate([first, login], complete=True)
    assert {"brand_lookalike_domain", "credential_form_after_hop"} <= names(signals)
    assert label_for(total(signals)) == "suspicious"


def test_trusted_login_domains_skip_host_signals():
    hop = login_hop("https://sso.partner-vercel.vercel.app/login", index=0)
    signals = evaluate([hop], complete=True, trusted_login_domains=["partner-vercel.vercel.app"])
    assert not (names(signals) & {"credential_page_on_free_hosting", "brand_lookalike_domain"})


def test_pages_without_credential_fields_get_no_host_signals():
    hop = Hop(index=0, requested_url="https://micros0ft.com/", final_url="https://micros0ft.com/",
              status=200, title="Welcome", text_excerpt="Nothing to see")
    assert not (names(evaluate([hop], complete=True)) & {"brand_lookalike_domain"})
