"""End-to-end test of a whole pipeline run with a FAKE model (no network, no API key).

Every scenario here is a real bug or edge case this project has hit:
  - knock-ons (Ingham's) must not become cards; they ride on the attacked org's card
  - old-incident follow-ups, denied claims and non-incidents must not become cards
  - undated tracker entries must never be stamped with the run date
  - headline-only stories wait for a second outlet before becoming a card
  - excluded card ids are removed and never re-created
  - undated duplicates are repaired, alias duplicates merged, impossible dates fixed

Run:  python tests/test_pipeline_e2e.py
"""
import json
import sys
import tempfile
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pipeline import extract, fetch, run  # noqa: E402


def card(org, day, srcs, **kw):
    base = dict(id=f"{org.lower().replace(' ', '-')}-{day}", organisation=org, keys=[org.lower()], parent_organisation=None,
                related_organisations=[], third_parties=[], sector="Retail", government_level=None, state="NSW",
                attack_types=["Data breach"], data_types=[], records_affected=None, detected_date=None,
                disclosed_date=day, data_confirmed_taken=None, threat_actors=[], ransom_demands=[], data_for_sale=False,
                asx_listed=None, summary="s", summary_from_primary=False, first_seen=day, milestones=[], sources=srcs,
                status="confirmed", knock_on=[])
    base.update(kw)
    return base


def S(url, date, outlet="x"):
    return {"url": url, "outlet": outlet, "title": "t", "date": date, "primary": False}


def inc(org, disc, event="new incident", **kw):
    d = dict(organisation=org, parent_organisation=None, related_organisations=[], third_party=None, sector="Retail",
             government_level=None, state="NSW", attack_type="Data breach", data_types=[], records_affected=None,
             detected_date=None, disclosed_date=disc, data_confirmed_taken=None, threat_actor=None, ransom_demand=None,
             data_for_sale=False, asx_listed=None, official_statement=False, summary=f"{org} summary", source_urls=[],
             report_note="", milestones=[], event_type=event, status="confirmed", knock_on=[])
    d.update(kw)
    return d


def article(url, title, outlet, day="2026-12-15"):
    return {"url": url, "title": title, "outlet": outlet, "published": day, "snippet": "", "kind": "article",
            "fetchable": True, "source": "G"}


def run_once(tmp, items, tracker_out, article_out, cfg_patch=None):
    # Freeze "today" to the day after the fixture dates. Without this the test
    # depends on the real date: a week after 15 Dec the pending headlines expire
    # and the test fails even though the pipeline is right.
    run.today = lambda: date(2026, 12, 16)
    fetch.collect = lambda cfg, mode, state, log: (list(items), {})
    fetch.decode_google = lambda url: None
    fetch.article_text = lambda url, limit=6000, kind=True: "full text" if "/body/" in url else ""
    extract.extract_tracker = lambda tr, start: tracker_out
    extract.extract_article = lambda it, body, start="2026-10-01": article_out.get(it["url"], [])
    extract.same_incident = lambda new, cands: None
    if cfg_patch:
        orig = run.load_config
        run.load_config = lambda: cfg_patch(orig())
    sys.argv = ["run", "--mode", "daily"]
    run.main()
    if cfg_patch:
        run.load_config = orig
    return json.load(open(run.DATA_PATH))["incidents"]


def test_full_run():
    tmp = Path(tempfile.mkdtemp())
    run.DATA_PATH, run.STATE_PATH, run.FILTER_LOG_PATH = tmp / "incidents.json", tmp / "seen.json", tmp / "flog.json"
    existing = [
        card("Woolworths Group", "2026-12-04", [S("https://w/1", "2026-12-04")], keys=["woolworths"]),
        card("NSW Health", "2026-11-03", [S("https://smh/1", "2026-11-04")], keys=["nsw health"]),
        card("NSW Health", "2026-12-15", [S("https://tracker", None)], keys=["nsw health"]),        # undated dupe
        card("AFG", "2026-12-11", [S("https://afg/1", "2026-12-11")], keys=["afg"]),
        card("Australian Finance Group", "2026-12-11", [S("https://afg/2", "2026-12-11")], keys=["australian finance"]),
        card("National Australia Bank", "2026-12-08", [S("https://nab/1", "2026-12-09")], keys=["national australia bank"],
             detected_date="2026-12-09"),
        card("Ingham's", "2026-12-15", [S("https://g/ing", "2026-12-15")], keys=["inghams"], id="inghams-2026-12-15"),
    ]
    json.dump({"meta": {}, "incidents": existing}, open(run.DATA_PATH, "w"))
    json.dump({"urls": {}, "titles": {}, "tracker_hashes": {}, "backlog": [], "pending": {}}, open(run.STATE_PATH, "w"))

    items = [
        {"url": "https://tracker", "title": "Assured", "outlet": "Assured", "published": "2026-12-15", "text": "x" * 5000,
         "kind": "tracker", "fetchable": False, "source": "T", "snippet": ""},
        article("https://news/body/ingham", "Ingham's warns Woolworths attack will cost it $20m", "Yahoo"),
        article("https://news/body/optus", "Optus seeks closure of data breach class action", "AFR"),
        article("https://news/body/golf", "Golf Australia denies breach", "ABC"),
        article("https://g/head1", "Lorna Jane hit by data breach", "Outlet A"),       # headline only (no body)
        article("https://g/head2", "Muji customers caught up in breach", "Outlet B"),  # headline only
    ]
    tracker_out = [inc("NSW Health", None, source_urls=["https://mr/1"]), inc("Ghost Org", None)]
    article_out = {
        "https://news/body/ingham": [inc("Woolworths Group", "2026-12-04", event="update",
                                         knock_on=[{"organisation": "Ingham's", "impact": "supply disruption, up to $20m"}])],
        "https://news/body/optus": [inc("Optus", "2022-09-22", event="old incident follow-up")],
        "https://news/body/golf": [inc("Golf Australia", "2026-11-19", event="denied claim")],
        "https://g/head1": [inc("Lorna Jane", "2026-12-15")],
        "https://g/head2": [inc("Muji", "2026-12-15")],
    }
    out = run_once(tmp, items, tracker_out, article_out)
    names = [i["organisation"] for i in out]
    woolies = next(i for i in out if i["organisation"] == "Woolworths Group")

    assert "Ingham's" not in names, "excluded knock-on card still present"
    assert woolies["knock_on"] and woolies["knock_on"][0]["organisation"] == "Ingham's", "knock-on not recorded on Woolworths"
    assert "Optus" not in names and "Golf Australia" not in names, "follow-up / denied became a card"
    assert "Ghost Org" not in names, "undated tracker entry became a card"
    assert names.count("NSW Health") == 1 and next(i for i in out if i["organisation"] == "NSW Health")["disclosed_date"] == "2026-11-03"
    assert sum(n in ("AFG", "Australian Finance Group") for n in names) == 1, "alias merge"
    assert next(i for i in out if i["organisation"] == "National Australia Bank")["disclosed_date"] == "2026-12-09"
    assert "Lorna Jane" not in names and "Muji" not in names, "single headline became a card"
    assert all(i["disclosed_date"] for i in out) and all(s["date"] for i in out for s in i["sources"]), "undated card or source"
    pending = json.load(open(run.STATE_PATH))["pending"]
    assert {"lorna jane", "muji"} <= set(pending), pending

    # ---- second run: a different outlet reports Lorna Jane (headline only) -> corroborated, card created.
    # The same outlet again for Muji -> still waits. A new Ingham's knock-on story must not re-create the card.
    items2 = [article("https://g/head3", "Lorna Jane confirms breach", "Outlet C"),
              article("https://g/head4", "Muji breach details", "Outlet B"),
              article("https://news/body/ingham2", "Ingham's cuts guidance after Woolworths hack", "AFR")]
    article_out2 = {"https://g/head3": [inc("Lorna Jane", "2026-12-15")],
                    "https://g/head4": [inc("Muji", "2026-12-15")],
                    "https://news/body/ingham2": [inc("Ingham's", "2026-12-15", event="knock-on")]}
    out = run_once(tmp, items2, [], article_out2)
    names = [i["organisation"] for i in out]
    lj = next(i for i in out if i["organisation"] == "Lorna Jane")
    assert {s["url"] for s in lj["sources"]} == {"https://g/head1", "https://g/head3"}, lj["sources"]
    assert "Muji" not in names, "same outlet twice is not corroboration"
    assert "Ingham's" not in names, "knock-on re-created"
    print("pass test_full_run (2 runs, 14 checks)")


if __name__ == "__main__":
    test_full_run()
