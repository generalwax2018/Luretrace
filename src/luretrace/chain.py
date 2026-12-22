"""Decide which link on a lure page to follow next."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

from .domains import host_of, in_domains, registrable, site_of

FILE_SHARE_DOMAINS = {
    "sharepoint.com", "1drv.ms", "onedrive.live.com", "dropbox.com", "dropboxusercontent.com",
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "box.com",
    "docusign.net", "docusign.com", "wetransfer.com", "we.tl", "canva.com", "notion.site",
    "notion.so", "evernote.com", "adobe.com", "acrobat.com", "egnyte.com", "sharefile.com",
    "smartsheet.com", "figma.com", "padlet.com", "linktr.ee", "github.io", "pages.dev",
    "workers.dev", "web.app", "firebaseapp.com", "blob.core.windows.net", "amazonaws.com",
    "forms.office.com", "forms.cloud.microsoft",
}

# Footer/boilerplate destinations that are never the next step of a lure, except for the file-share
# hosts above that live under them (docs.google.com, onedrive.live.com, forms.office.com...).
BORING_DOMAINS = {
    "microsoft.com", "office.com", "live.com", "google.com", "gstatic.com", "apple.com",
    "w3.org", "aka.ms", "facebook.com", "twitter.com", "x.com", "linkedin.com", "youtube.com",
    "instagram.com", "mozilla.org", "cloudflare.com",
}

# File types worth detonating when a lure page links to them on its own host.
RISKY_DOWNLOAD = re.compile(
    r"(?i)\.(?:zip|rar|7z|iso|img|exe|msi|scr|bat|cmd|ps1|vbs|jse|wsf|lnk|hta|jar|dll|"
    r"docm|xlsm|pptm|svg|mht|one)$"
)

LURE_WORDS = re.compile(
    r"(?i)\b(view|open|review|access|download|read|see|preview|continue|proceed|sign|verify|"
    r"document|file|pdf|invoice|statement|message|voicemail|fax|proposal|contract|click here)\b"
)


def is_file_share(url: str) -> bool:
    return in_domains(url, FILE_SHARE_DOMAINS)


def _unwrap_google_redirect(href: str) -> str:
    """Google Docs, Forms and Sites rewrite outbound links to www.google.com/url?q=<target>."""
    if host_of(href) not in ("www.google.com", "google.com") or urlsplit(href).path != "/url":
        return href
    query = parse_qs(urlsplit(href).query)
    target = (query.get("q") or query.get("url") or [""])[0]
    return target if target.lower().startswith(("http://", "https://")) else href


def _link_site(url: str) -> str:
    """site_of(), but file shares under a boilerplate domain are kept apart, so a Google Doc that
    links to a Google Sites page counts as leaving the site."""
    if is_file_share(url) and registrable(url) in BORING_DOMAINS:
        return host_of(url)
    return site_of(url)


def pick_next(links: list[dict], current_url: str, seen: set[str]) -> dict | None:
    """Choose the most lure-like external link from a page, or None to stop.

    links: [{"href": str, "text": str}, ...] gathered from every frame on the page.
    """
    here = _link_site(current_url)
    candidates = []
    for link in links:
        href = (link.get("href") or "").strip()
        if not href.lower().startswith(("http://", "https://")):
            continue
        href = _unwrap_google_redirect(href)
        if href in seen:
            continue
        if registrable(href) in BORING_DOMAINS and not is_file_share(href):
            continue
        # Same-site links are boilerplate, except a payload served from the lure's own host.
        if _link_site(href) == here and not RISKY_DOWNLOAD.search(urlsplit(href).path):
            continue
        text = link.get("text") or ""
        score = 2 * len(LURE_WORDS.findall(text)) + (1 if LURE_WORDS.search(href) else 0)
        candidates.append((score, href, text))
    if not candidates:
        return None
    candidates.sort(key=lambda c: -c[0])
    best = candidates[0]
    distinct = {_link_site(c[1]) for c in candidates}
    # Follow a keyword match, or the only external destination on a sparse page.
    if best[0] > 0 or len(distinct) == 1:
        return {"href": best[1], "text": best[2]}
    return None
