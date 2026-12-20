# ruff: noqa: E501  (HTML fixtures are clearer on one line each)
"""A library of local lure shapes run through the real browser worker.

Each variant reaches the same fake Microsoft sign-in page by a different route (meta refresh,
script redirect, iframe, script-driven button, popup, multi-hop chain) or stops short of it
(CAPTCHA gate), plus benign controls that must not be flagged. Hosts differ per hop
(127.0.0.1, mid.localhost, login.localhost) so every hop is a different registrable name.

Skipped automatically when no Playwright Chromium is installed.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from luretrace.config import Config
from luretrace.detonate import detonate
from luretrace.signals import evaluate, label_for, total

LOGIN = b"""<html><head><title>Sign in to your account</title></head><body>
<h1>Microsoft</h1><form action="/post" method="post">
<input type="email" name="loginfmt"><input type="password" name="passwd">
<button>Sign in</button></form></body></html>"""

# An ordinary app login that offers SSO: names Microsoft, but is not claiming to be Microsoft.
SSO_APP = b"""<html><head><title>Acme Portal - Log in</title></head><body>
<h1>Log in to Acme</h1><form action="/post" method="post">
<input type="email" name="email"><input type="password" name="password"><button>Log in</button></form>
<p>or</p><button>Continue with Microsoft</button><button>Continue with Google</button>
</body></html>"""


def _make_pages(port: int) -> dict[str, tuple[bytes, str, dict]]:
    login = f"http://login.localhost:{port}/login"
    mid = f"http://mid.localhost:{port}/second"

    def html(body: str, head: str = "") -> bytes:
        return f"<html><head><title>Shared file</title>{head}</head><body>{body}</body></html>".encode()

    return {
        "/login": (LOGIN, "text/html", {}),
        "/sso": (SSO_APP, "text/html", {}),
        "/plain": (html("<p>Nothing here</p>"), "text/html", {}),
        "/link": (html(f'<p>A file was shared with you.</p><a href="{login}">View Document</a>'), "text/html", {}),
        "/meta": (html("<p>Loading...</p>", f'<meta http-equiv="refresh" content="0;url={login}">'), "text/html", {}),
        "/js": (html(f"<p>Loading...</p><script>setTimeout(function(){{location.href='{login}'}},150)</script>"),
                "text/html", {}),
        "/iframe": (html(f'<p>Secure document viewer</p><iframe src="{login}" width="600" height="400"></iframe>'),
                    "text/html", {}),
        "/button": (html(f'<p>Your document is ready.</p><button onclick="window.location=\'{login}\'">'
                         "View Document</button>"), "text/html", {}),
        "/popup": (html(f'<p>Your document is ready.</p><a href="#" onclick="window.open(\'{login}\');return false">'
                        "Open file</a>"), "text/html", {}),
        "/hop1": (html(f'<p>Invoice attached.</p><a href="{mid}">Review Invoice</a>'), "text/html", {}),
        "/second": (html(f'<p>One more step.</p><a href="{login}">Continue to document</a>'), "text/html", {}),
        "/captcha": (html(f'<p>Verify you are human to continue.</p>'
                          '<script src="https://hcaptcha.com/1/api.js"></script>'
                          f'<a href="{login}">Continue</a>'), "text/html", {}),
        "/download": (html('<p>Your file.</p><a href="/invoice.zip">Download Invoice</a>'), "text/html", {}),
        "/invoice.zip": (b"PK\x03\x04 not really a zip", "application/zip",
                         {"Content-Disposition": 'attachment; filename="invoice.zip"'}),
    }


@pytest.fixture
def host():
    pages: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            entry = pages.get(path)
            self.send_response(200 if entry else 404)
            body, ctype, extra = entry if entry else (b"not found", "text/html", {})
            self.send_header("Content-Type", ctype)
            for key, value in extra.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    pages.update(_make_pages(port))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()


async def run(url, tmp_path, **overrides):
    cfg = Config(output_dir=str(tmp_path), settle_timeout_ms=2500, allow_private_networks=True, **overrides)
    try:
        hops, complete = await detonate(url, cfg, tmp_path / "scan")
    except Exception as exc:
        if "Executable doesn't exist" in str(exc) or "playwright install" in str(exc):
            pytest.skip("Playwright Chromium not installed")
        raise
    signals = evaluate(hops, complete)
    return hops, complete, signals, label_for(total(signals))


def names(signals):
    return {s.name for s in signals}


@pytest.mark.parametrize("path", ["link", "meta", "js", "iframe", "button", "popup"])
async def test_every_route_to_the_fake_login_is_caught(host, tmp_path, path):
    hops, complete, signals, label = await run(f"{host}/{path}", tmp_path)
    assert any(h.has_password_field for h in hops), f"{path}: never reached the credential form"
    assert "brand_login_off_domain" in names(signals), f"{path}: {[s.name for s in signals]}"
    assert label in ("suspicious", "malicious")


async def test_three_hop_chain_reaches_the_login(host, tmp_path):
    hops, complete, signals, label = await run(f"{host}/hop1", tmp_path, max_hops=4)
    assert complete and len(hops) == 3
    assert "brand_login_off_domain" in names(signals)
    assert label in ("suspicious", "malicious")


async def test_captcha_gate_fails_closed(host, tmp_path):
    hops, complete, signals, label = await run(f"{host}/captcha", tmp_path)
    # Whether or not the page's CAPTCHA could be identified offline, the result must not be "clean"
    # when the chain could not be finished.
    if not complete:
        assert label != "clean"
    assert "captcha_gate" in names(signals) or not complete or "brand_login_off_domain" in names(signals)


async def test_download_lure_records_the_file_hash(host, tmp_path):
    hops, complete, signals, label = await run(f"{host}/download", tmp_path)
    assert any(h.downloads for h in hops)
    assert "download_triggered" in names(signals)


async def test_plain_page_is_clean(host, tmp_path):
    hops, complete, signals, label = await run(f"{host}/plain", tmp_path)
    assert complete and label == "clean" and total(signals) == 0


async def test_ordinary_app_login_with_sso_buttons_is_not_a_brand_impersonation(host, tmp_path):
    hops, complete, signals, label = await run(f"{host}/sso", tmp_path)
    assert hops[0].has_password_field
    assert "brand_login_off_domain" not in names(signals)
    assert label == "clean"
