"""Offline tests for the dedupe logic (no network, no API key).
Run:  python -m pytest tests  (or  python tests/test_merge.py)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pipeline.merge import find_match, merge_into, new_incident
from pipeline.util import canonical_url, org_key, title_key

ALIASES = {"woolies": "woolworths", "nab": "national australia bank"}


def inc(org, day, **kw):
    base = dict(organisation=org, parent_organisation=None, related_organisations=[], third_party=None,
                sector="Retail", government_level=None, state="National", attack_type="Data breach",
                data_types=["name"], records_affected=None, detected_date=None, disclosed_date=day,
                data_confirmed_taken=None, threat_actor=None, ransom_demand=None, data_for_sale=False,
                asx_listed=None, official_statement=False, summary=f"{org} incident", source_urls=[],
                _published=day)
    base.update(kw)
    return base


def src(url, primary=False):
    return {"url": url, "outlet": "x", "title": "t", "date": "2026-12-04", "primary": primary}


def test_org_keys():
    assert org_key("Woolworths Group Ltd", ALIASES) == "woolworths"
    assert org_key("Woolies", ALIASES) == "woolworths"
    assert org_key("NAB", ALIASES) == "national australia bank"


def test_url_and_title_keys():
    assert canonical_url("https://www.abc.net.au/news/x/?utm_source=t&id=1#top") == "https://abc.net.au/news/x?id=1"
    assert title_key("Woolworths hit by breach - ABC News") == title_key("Woolworths hit by breach | 9News")


def test_ten_outlets_one_incident():
    store = []
    for n, name in enumerate(["Woolworths", "Woolworths Group", "Woolies", "Woolworths Supermarkets"] * 3):
        new = inc(name, "2026-12-0" + str(4 + n % 3), records_affected=10_000_000 + n)
        m = find_match(new, store, 21, ALIASES)
        if m:
            merge_into(m, new, src(f"https://site{n}.com/a"), ALIASES)
        else:
            store.append(new_incident(new, src(f"https://site{n}.com/a"), ALIASES))
    assert len(store) == 1
    assert len(store[0]["sources"]) == 12
    assert store[0]["records_affected"] == 10_000_011  # largest figure wins


def test_different_orgs_and_far_dates_stay_apart():
    store = [new_incident(inc("Woolworths", "2026-12-04"), src("https://a.com"), ALIASES)]
    assert find_match(inc("Coles", "2026-12-04"), store, 21, ALIASES) is None
    assert find_match(inc("Woolworths", "2026-10-01"), store, 21, ALIASES) is None
    # Generic words alone never match ("Bank" vs "Regional Australia Bank").
    store.append(new_incident(inc("Regional Australia Bank", "2026-12-10"), src("https://b.com"), ALIASES))
    assert find_match(inc("Bank", "2026-12-10"), store, 21, ALIASES) is None


def test_primary_summary_wins():
    rec = new_incident(inc("Australia Post", "2026-12-08", summary="news version"), src("https://news.com"), ALIASES)
    merge_into(rec, inc("Australia Post", "2026-12-08", summary="official version"), src("https://auspost.com.au", True), ALIASES)
    assert rec["summary"] == "official version"
    assert rec["sources"][0]["primary"] is True


def test_repair_undated_duplicates():
    from pipeline.merge import repair_undated
    real = new_incident(inc("NSW Health", "2026-11-04"), src("https://abc.net.au/a"), ALIASES)
    dupe = new_incident(inc("NSW Health", "2026-12-15"), None, ALIASES)
    dupe["sources"] = [{"url": "https://tracker/x", "outlet": "T", "title": "t", "date": None, "primary": False}]
    other = new_incident(inc("Canva", "2026-12-15"), None, ALIASES)
    other["sources"] = [{"url": "https://tracker/y", "outlet": "T", "title": "t", "date": None, "primary": False}]
    store = [real, dupe, other]
    assert repair_undated(store, ALIASES) == ["NSW Health"]
    assert len(store) == 2 and real in store and other in store       # no twin for Canva: left alone
    assert any(s["url"] == "https://tracker/x" and s["date"] == "2026-11-04" for s in real["sources"])


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("pass", name)
