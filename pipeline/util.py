"""Small shared helpers: config, HTTP, URL and name normalisation, JSON IO."""
import json
import os
import re
import time
import unicodedata
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = ROOT / "config" / "sources.yaml"
DATA_PATH = ROOT / "docs" / "data" / "incidents.json"
STATE_PATH = ROOT / "state" / "seen.json"
FILTER_LOG_PATH = ROOT / "state" / "filter-log.json"

UA = "Mozilla/5.0 (compatible; au-cyber-incident-tracker/1.0; +https://github.com)"
SESSION = requests.Session()
SESSION.headers.update({"User-Agent": UA, "Accept-Language": "en-AU,en;q=0.9"})


def load_config():
    with open(CONFIG_PATH, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def http_get(url, timeout=25, retries=2):
    """GET with a browser-ish user agent. Backs off and retries on 429/503
    (rate limiting), honouring Retry-After up to 30s. Raises on other errors."""
    for attempt in range(retries + 1):
        resp = SESSION.get(url, timeout=timeout)
        if resp.status_code in (429, 503) and attempt < retries:
            wait = resp.headers.get("Retry-After", "")
            time.sleep(min(30, int(wait)) if wait.isdigit() else 10 * (attempt + 1))
            continue
        resp.raise_for_status()
        return resp


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(path) + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today():
    return datetime.now(timezone.utc).date()


def parse_day(value):
    """'2026-12-04' (or longer ISO) -> date, else None."""
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


# ---------------------------------------------------------------- URLs

TRACKING_PARAMS = re.compile(r"^(utm_|fbclid|gclid|mc_|ref$|ref_src|cmpid|ito|sr_share)", re.I)


def canonical_url(url):
    """Strip tracking params, fragments, AMP paths and trailing slashes so the
    same article shared via different links collapses to one key."""
    if not url:
        return ""
    parts = urlsplit(url.strip())
    host = parts.netloc.lower().removeprefix("www.")
    path = re.sub(r"/amp/?$", "", parts.path).rstrip("/") or "/"
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query) if not TRACKING_PARAMS.match(k)])
    return urlunsplit((parts.scheme.lower() or "https", host, path, query, ""))


def domain_of(url):
    return urlsplit(url).netloc.lower().removeprefix("www.")


def is_primary_domain(url, primary_domains):
    host = domain_of(url)
    return any(host == d or host.endswith("." + d) for d in primary_domains)


# ---------------------------------------------------------------- names

SUFFIXES = r"\b(limited|ltd|pty|plc|inc|incorporated|group|holdings|corporation|corp|co|company|the)\b"


def norm_text(text):
    text = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    text = text.lower().replace("&", " and ").replace("'", "")
    return re.sub(r"[^a-z0-9 ]+", " ", text)


def org_key(name, aliases):
    """Canonical dedupe key for an organisation name.
    'Woolworths Group Ltd' -> 'woolworths'; aliases map stubborn variants."""
    raw = re.sub(r"\s+", " ", norm_text(name)).strip()
    if raw in aliases:
        return aliases[raw]
    key = re.sub(r"\s+", " ", re.sub(SUFFIXES, " ", raw)).strip()
    return aliases.get(key, key)


def title_key(title):
    """Normalised headline, used to catch the same wire story (e.g. AAP)
    republished across many sites under different URLs."""
    t = re.sub(r"\s+[-|]\s+[^-|]{2,40}$", "", title or "")  # drop ' - Outlet' suffix
    words = norm_text(t).split()
    return " ".join(words[:14])


def slugify(text):
    return re.sub(r"[^a-z0-9]+", "-", norm_text(text)).strip("-")[:60]
