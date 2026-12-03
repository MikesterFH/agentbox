"""LiteLLM (a company's model gateway): its model list and the upstream CA bundle, host side."""
import json
import ssl
import urllib.request
from pathlib import Path

import certifi


def fetch_models(url: str, key: str, cafile: str | None, opener=urllib.request.urlopen) -> list[str]:
    """Model ids from LiteLLM's /v1/models, fetched with the real key on the host."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    if cafile:
        ctx.load_verify_locations(cafile)
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # as lenient as the proxy, or LiteLLM silently drops out
    r = urllib.request.Request(url.rstrip("/") + "/v1/models", headers={"Authorization": f"Bearer {key}"})
    with opener(r, timeout=5, context=ctx) as f:
        return [m["id"] for m in json.load(f)["data"]]


def ca_bundle(extra: list[str], dest: Path) -> Path:
    """The public CAs plus extra ones (a company CA), for verifying upstream servers."""
    dest.write_text(Path(certifi.where()).read_text() + "".join(Path(p).read_text() for p in extra))
    return dest
