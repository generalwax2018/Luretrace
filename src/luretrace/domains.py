from __future__ import annotations

from urllib.parse import urlsplit

import tldextract

# Use the suffix list bundled with tldextract; never fetch at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=())


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def registrable(url_or_host: str) -> str:
    """Return the registrable domain (eTLD+1), e.g. login.evil.co.uk -> evil.co.uk."""
    host = host_of(url_or_host) if "://" in url_or_host else url_or_host.lower()
    ext = _extract(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


# Platforms that give every customer their own subdomain. Two hosts here belong to unrelated
# parties, so the registrable domain says nothing about who runs the page.
TENANT_PLATFORMS = frozenset({
    "sharepoint.com", "blob.core.windows.net", "web.core.windows.net", "azurewebsites.net",
    "cloudapp.azure.com", "azurefd.net", "azureedge.net", "s3.amazonaws.com", "cloudfront.net",
    "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com", "github.io", "gitlab.io",
    "netlify.app", "vercel.app", "herokuapp.com", "onrender.com", "replit.app", "glitch.me",
    "blogspot.com", "weebly.com", "wixsite.com", "webflow.io", "framer.app", "notion.site",
})


def site_of(url_or_host: str) -> str:
    """Who runs this page: the exact host on a tenant platform, else the registrable domain."""
    if not in_domains(url_or_host, TENANT_PLATFORMS):
        return registrable(url_or_host)
    host = host_of(url_or_host) if "://" in url_or_host else url_or_host.lower()
    # contoso-my.sharepoint.com is the OneDrive side of the contoso.sharepoint.com tenant.
    if host.endswith("-my.sharepoint.com"):
        return host.replace("-my.sharepoint.com", ".sharepoint.com")
    return host


def in_domains(url_or_host: str, domains) -> bool:
    """True if the host equals or is a subdomain of any entry in domains."""
    host = host_of(url_or_host) if "://" in url_or_host else url_or_host.lower()
    return any(host == d or host.endswith("." + d) for d in (x.lower() for x in domains))
