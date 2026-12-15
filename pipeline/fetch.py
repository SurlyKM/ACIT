"""Source fetchers. Each returns a list of 'items' (candidate articles) shaped:

    {"url", "title", "outlet", "published", "snippet", "source", "kind"}

kind is "article" for a single story, or "tracker" for a whole tracker page
(which also carries "text": the page text with its links kept inline).
A failing source is logged and skipped so one broken feed never stops a run.
"""
import calendar
import hashlib
import re
from datetime import date, timedelta
from urllib.parse import quote, urljoin

import feedparser
from bs4 import BeautifulSoup

from .util import domain_of, http_get, parse_day, today

GN_URL = "https://news.google.com/rss/search?q={q}&hl=en-AU&gl=AU&ceid=AU:en"
ASX_LIST = "https://asx.api.markitdigital.com/asx-research/1.0/markets/announcements?page={p}&itemsPerPage=100"
ASX_FILE = "https://cdn-api.markitdigital.com/apiman-gateway/ASX/asx-research/1.0/file/{key}"


def _strip_html(html):
    return re.sub(r"\s+", " ", BeautifulSoup(html or "", "html.parser").get_text(" ")).strip()


def _entry_date(entry):
    for key in ("published_parsed", "updated_parsed"):
        if entry.get(key):
            return date(*entry[key][:3]).isoformat()
    return today().isoformat()


def month_windows(start, end):
    """after:/before: ranges, one per month, so seed searches reach back past
    the ~100-result cap of a single Google News query."""
    out, cur = [], date(start.year, start.month, 1)
    while cur <= end:
        last = date(cur.year, cur.month, calendar.monthrange(cur.year, cur.month)[1])
        lo, hi = max(cur, start), min(last, end)
        out.append(f"after:{(lo - timedelta(days=1)).isoformat()} before:{(hi + timedelta(days=1)).isoformat()}")
        cur = last + timedelta(days=1)
    return out


def fetch_google_news(src, mode, start):
    windows = month_windows(start, today()) if mode == "seed" else ["when:2d"]
    items = []
    for template in src["queries"]:
        for window in windows:
            q = template.replace("{window}", window)
            feed = feedparser.parse(http_get(GN_URL.format(q=quote(q))).content)
            for e in feed.entries:
                outlet = (e.get("source") or {}).get("title") or ""
                title = e.get("title", "")
                if outlet and title.endswith(" - " + outlet):
                    title = title[: -len(outlet) - 3]
                items.append({
                    "url": e.get("link", ""), "title": title, "outlet": outlet or "Google News",
                    "published": _entry_date(e), "snippet": _strip_html(e.get("summary"))[:500],
                    "source": src["name"], "kind": "article", "fetchable": False,
                })
    return items


def fetch_asx(src, mode, start):
    """ASX market announcements, newest first. The feed reaches back about three
    weeks (10,000 items), so daily runs read a few pages and seed reads them all.
    Only headlines matching the cyber pattern are kept; each links to the PDF."""
    pattern = re.compile(src.get("match", r"cyber|ransomware|unauthori[sz]ed access|data breach|hack"), re.I)
    stop = (today() - timedelta(days=3)) if mode != "seed" else start
    items = []
    for page in range(100):
        rows = (http_get(ASX_LIST.format(p=page)).json().get("data") or {}).get("items") or []
        if not rows:
            break
        for r in rows:
            if not pattern.search(r.get("headline", "")):
                continue
            name = ((r.get("companyInfo") or [{}])[0].get("displayName") or r.get("symbol", "")).title()
            items.append({
                "url": ASX_FILE.format(key=r["documentKey"]), "title": f"{name} ({r.get('symbol')}): {r['headline']}",
                "outlet": "ASX announcement", "published": r["date"][:10], "snippet": "",
                "source": src["name"], "kind": "article", "fetchable": "pdf", "primary": True,
            })
        if parse_day(rows[-1]["date"]) < stop:
            break
    return items


def decode_google(url):
    """Google News RSS links are redirect pages. Turn one into the publisher's real
    URL so links on the site go straight to the story and the article body can be read.
    Returns None if it can't be decoded (the Google link is then kept)."""
    try:
        from googlenewsdecoder import gnewsdecoder
        res = gnewsdecoder(url, interval=1)
        return res.get("decoded_url") if res.get("status") else None
    except Exception:
        return None


def fetch_rss(src, mode, start, au_keywords):
    feed = feedparser.parse(http_get(src["url"]).content)
    items = []
    use_body = src.get("fetch_body", True)
    for e in feed.entries:
        # Without page fetches, keep more of the feed's own summary for the model.
        title = e.get("title", "")
        snippet = _strip_html(e.get("summary") or (e.get("content") or [{}])[0].get("value"))[: 500 if use_body else 3000]
        if src.get("au_filter"):
            hay = f"{title} {snippet}".lower()
            if not any(k in hay for k in au_keywords):
                continue
        dated = bool(e.get("published_parsed") or e.get("updated_parsed"))
        items.append({
            "url": e.get("link", ""), "title": title, "outlet": src["name"],
            "published": _entry_date(e), "snippet": snippet,
            "source": src["name"], "kind": "article", "fetchable": use_body,
            "undated": not dated,  # no feed date: the run date must never become the incident date
        })
    return items


def fetch_html_links(src, mode, start):
    soup = BeautifulSoup(http_get(src["url"]).text, "html.parser")
    pattern = re.compile(src.get("match", "."), re.I)
    items, seen = [], set()
    for a in soup.find_all("a", href=True):
        text = re.sub(r"\s+", " ", a.get_text(" ")).strip()
        url = urljoin(src["url"], a["href"])
        if len(text) < 15 or not pattern.search(text) or url in seen:
            continue
        seen.add(url)
        # The page gives no date. The run date is used only for queue order; the
        # incident date must come from the article text (undated ones look back 90 days).
        items.append({
            "url": url, "title": text, "outlet": src["name"], "published": today().isoformat(),
            "snippet": "", "source": src["name"], "kind": "article", "fetchable": True, "undated": True,
        })
    return items


def page_text_with_links(html, base_url):
    """Visible text, with each link rendered as 'text [url]' so the model can
    cite the original sources a tracker links to."""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "noscript", "svg", "form"]):
        tag.decompose()
    for a in soup.find_all("a", href=True):
        href = urljoin(base_url, a["href"])
        if href.startswith("http") and domain_of(href) != domain_of(base_url):
            a.replace_with(f"{a.get_text(' ').strip()} [{href}]")
    return re.sub(r"\n\s*\n+", "\n", soup.get_text("\n")).strip()


def fetch_tracker(src, mode, start, state):
    resp = http_get(src["url"])
    text = page_text_with_links(resp.text, src["url"])
    digest = hashlib.sha256(text.encode()).hexdigest()
    hashes = state.setdefault("tracker_hashes", {})
    if mode != "seed" and hashes.get(src["url"]) == digest:
        return []  # unchanged since last run: nothing new to read
    hashes[src["url"]] = digest
    return [{
        "url": src["url"], "title": src["name"], "outlet": src["name"],
        "published": today().isoformat(), "snippet": "", "text": text,
        "source": src["name"], "kind": "tracker", "fetchable": False,
    }]


def article_text(url, limit=6000, kind=True):
    """Readable text of an article (or an ASX PDF), used ONLY as model input and
    never stored or republished."""
    if kind == "pdf":
        try:
            from io import BytesIO
            from pypdf import PdfReader
            reader = PdfReader(BytesIO(http_get(url, timeout=30).content))
            text = " ".join((p.extract_text() or "") for p in reader.pages[:3])
            return re.sub(r"\s+", " ", text)[:limit]
        except Exception:
            return ""
    try:
        soup = BeautifulSoup(http_get(url, timeout=20).text, "html.parser")
    except Exception:
        return ""
    paras = [p.get_text(" ").strip() for p in soup.find_all("p")]
    return re.sub(r"\s+", " ", " ".join(p for p in paras if len(p) > 40))[:limit]


def collect(config, mode, state, log):
    start = parse_day(config["settings"]["start_date"])
    au_kw = [k.lower() for k in config.get("au_keywords", [])]
    items, health = [], {}
    for src in config["sources"]:
        if not src.get("enabled", True):
            continue
        try:
            kind = src["type"]
            if kind == "google_news":
                got = fetch_google_news(src, mode, start)
            elif kind == "asx":
                got = fetch_asx(src, mode, start)
            elif kind == "rss":
                got = fetch_rss(src, mode, start, au_kw)
            elif kind == "html_links":
                got = fetch_html_links(src, mode, start)
            elif kind == "tracker":
                got = fetch_tracker(src, mode, start, state)
            else:
                log(f"  ? unknown source type {kind} for {src['name']}")
                continue
            health[src["name"]] = {"ok": True, "items": len(got)}
            log(f"  ok   {src['name']}: {len(got)} items")
            items.extend(got)
        except Exception as exc:  # one bad source never stops the run
            health[src["name"]] = {"ok": False, "error": str(exc)[:200]}
            log(f"  FAIL {src['name']}: {exc}")
    return items, health
