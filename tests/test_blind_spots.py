"""Ways a real phishing chain used to come out clean.

1. A brand's sign-in copied onto hosting inside that brand's own domains (Azure storage,
   SharePoint, Google Sites) was trusted as the brand's own page.
2. Links to file shares under boilerplate domains, and between two customers of one hosting
   platform, were never followed.
3. An HTTP error page counted as the finished end of a chain.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote

import pytest

from luretrace.actions import blockable, export_iocs
from luretrace.chain import pick_next
from luretrace.config import Config
from luretrace.detonate import detonate
from luretrace.domains import site_of
from luretrace.models import Hop, Verdict
from luretrace.signals import evaluate, label_for, total

LURE = "https://lure-example.org/a"


def names(signals):
    return {s.name for s in signals}


def ms_login(url: str, **overrides) -> Hop:
    fields = {"title": "Sign in to your account", "has_email_field": True, "has_password_field": True,
              "text_excerpt": "Microsoft\nSign in\nNo account? Create one!\nCan't access your account?"}
    return Hop(0, url, final_url=url, status=200, **{**fields, **overrides})


# --- 1. brand sign-in on the brand's own hosting -------------------------------------------------
@pytest.mark.parametrize("host", [
    "evilacct.blob.core.windows.net", "evilacct.z13.web.core.windows.net",
    "evil.eastus.cloudapp.azure.com", "evil.sharepoint.com", "evil-my.sharepoint.com",
])
def test_microsoft_login_on_customer_hosting_is_flagged(host):
    signals = evaluate([ms_login(f"https://{host}/login")], True)
    assert "brand_login_off_domain" in names(signals)
    assert label_for(total(signals)) != "clean"


def test_google_login_on_google_sites_is_flagged():
    url = "https://sites.google.com/view/evil"
    hop = Hop(0, url, final_url=url, title="Sign in - Google Accounts", has_email_field=True,
              has_password_field=True, text_excerpt="Google\nUse your Google Account")
    assert "brand_login_off_domain" in names(evaluate([hop], True))


@pytest.mark.parametrize("url", [
    "https://login.microsoftonline.com/common/oauth2/authorize", "https://login.live.com/login.srf",
    "https://login.windows.net/common/oauth2/authorize",
])
def test_real_microsoft_sign_in_hosts_stay_clean(url):
    assert label_for(total(evaluate([ms_login(url)], True))) == "clean"


@pytest.mark.parametrize("password", [False, True])
def test_real_sharepoint_sharing_link_prompt_stays_clean(password):
    # Guest-code and password-protected links prompt on sharepoint.com itself.
    hop = ms_login("https://contoso-my.sharepoint.com/:b:/g/personal/doc", title="Sharing Link Validation",
                   has_email_field=not password, has_password_field=password,
                   text_excerpt="Microsoft\nVerify Your Identity\nYou've received a secure link\nNext",
                   idp_requests=["login.microsoftonline.com/common/oauth2/authorize"])
    signals = evaluate([hop], True)
    assert "brand_login_off_domain" not in names(signals)
    assert label_for(total(signals)) == "clean"


def test_google_form_that_collects_email_stays_clean():
    url = "https://docs.google.com/forms/d/e/x/viewform"
    hop = Hop(0, url, final_url=url, title="Team lunch", has_email_field=True,
              text_excerpt="Team lunch\nThe name and photo associated with your Google Account will be "
                           "recorded.\nNever submit passwords through Google Forms.")
    assert label_for(total(evaluate([hop], True))) == "clean"


# --- response actions never take out a whole platform --------------------------------------------
@pytest.mark.parametrize("host", [
    "evilacct.z13.web.core.windows.net", "evil.sharepoint.com", "evil.vercel.app",
    "evil.netlify.app", "evil.azurewebsites.net",
])
def test_only_the_exact_host_is_blocked_on_shared_hosting(host):
    hop = ms_login(f"https://{host}/login")
    verdict = Verdict(url=hop.requested_url, original_url=hop.requested_url, label="malicious",
                      score=80, complete=True, hops=[hop])
    assert blockable(verdict) == [host]
    assert export_iocs(verdict)["phishing_domain"] == site_of(host) == host


# --- 2. links that were not followed -------------------------------------------------------------
@pytest.mark.parametrize("href", [
    "https://docs.google.com/forms/d/x", "https://sites.google.com/view/x",
    "https://onedrive.live.com/x", "https://forms.office.com/r/x",
])
def test_file_shares_under_boilerplate_domains_are_followed(href):
    assert pick_next([{"href": href, "text": "View Document"}], LURE, set())["href"] == href


@pytest.mark.parametrize("here,href", [
    ("https://lure.pages.dev/", "https://login.pages.dev/x"),
    ("https://contoso.sharepoint.com/doc", "https://evil.sharepoint.com/x"),
    ("https://docs.google.com/document/d/1/pub", "https://sites.google.com/view/x"),
])
def test_another_customer_of_the_same_platform_is_a_new_site(here, href):
    assert pick_next([{"href": href, "text": "View Document"}], here, set())["href"] == href


@pytest.mark.parametrize("here,href", [
    ("https://contoso-my.sharepoint.com/doc", "https://contoso.sharepoint.com/sites"),
    (LURE, "https://support.google.com/docs"), (LURE, "https://www.microsoft.com/privacy"),
    ("https://docs.google.com/document/d/1", "https://docs.google.com/document/u/0/"),
])
def test_same_tenant_and_boilerplate_links_are_still_skipped(here, href):
    assert pick_next([{"href": href, "text": "View all"}], here, set()) is None


def test_google_docs_outbound_redirect_is_unwrapped():
    target = "https://evil.example/login?a=1"
    link = {"href": f"https://www.google.com/url?q={quote(target, safe='')}&sa=D", "text": "Open file"}
    here = "https://docs.google.com/document/d/1/pub"
    assert pick_next([link], here, set())["href"] == target
    assert pick_next([link], here, {target}) is None
    bad = {"href": "https://www.google.com/url?q=javascript:alert(1)", "text": "Open file"}
    assert pick_next([bad], here, set()) is None


# --- 3. error pages, through the real browser ----------------------------------------------------
@pytest.fixture
def status_server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            code = int(self.path.strip("/")) if self.path.strip("/").isdigit() else 404
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>Page</title><body>Nothing to see</body></html>")

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


@pytest.mark.parametrize("code", [200, 403, 404, 503])
async def test_error_page_is_unverified_not_clean(status_server, tmp_path, code):
    cfg = Config(output_dir=str(tmp_path), settle_timeout_ms=1500, allow_private_networks=True)
    try:
        hops, complete = await detonate(f"{status_server}/{code}", cfg, tmp_path / "scan")
    except Exception as exc:
        if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
            pytest.skip("Playwright Chromium not installed")
        raise
    signals = evaluate(hops, complete)
    assert hops[0].status == code
    assert complete is (code == 200)
    assert label_for(total(signals)) == ("clean" if code == 200 else "suspicious")
    if code != 200:
        assert any(f"HTTP {code}" in s.detail for s in signals)
