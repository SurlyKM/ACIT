"""Entry point.  python -m pipeline.run --mode daily|seed [--dry-run]

daily: last ~2 days of news, plus tracker pages if they changed.
seed:  one-off backfill from settings.start_date using month-by-month
       searches and the tracker pages.
--dry-run: fetch and dedupe only, print what WOULD be sent to the model.
"""
import argparse
from datetime import timedelta

from collections import Counter

from . import extract, fetch
from .check import check_data
from .merge import (add_source, find_by_name, find_match, fix_dates, merge_aliased, merge_into, new_incident,
                    repair_undated)
from .prefilter import PreFilter
from .util import (DATA_PATH, FILTER_LOG_PATH, STATE_PATH, canonical_url, domain_of, is_primary_domain,
                   load_config, now_iso, org_key, parse_day, read_json, title_key, today, write_json)

OUTLET_NAMES = {
    "abc.net.au": "ABC News", "itnews.com.au": "iTnews", "cyberdaily.au": "Cyber Daily",
    "announcements.asx.com.au": "ASX announcement", "asx.com.au": "ASX", "sbs.com.au": "SBS",
    "theguardian.com": "The Guardian", "smh.com.au": "SMH", "afr.com": "AFR",
    "news.com.au": "news.com.au", "bleepingcomputer.com": "BleepingComputer",
    "therecord.media": "The Record", "insurancejournal.com": "Insurance Journal",
}


def outlet_for(url):
    host = domain_of(url)
    return OUTLET_NAMES.get(host) or (host.split(".gov.au")[0].split(".")[-1].upper() + " (gov)" if host.endswith(".gov.au") else host)


def _names_match_key(a, b):
    from .merge import _names_match
    return _names_match(a, b) >= 0.88


def log(msg):
    print(msg, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["daily", "seed"], default="daily")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    cfg = load_config()
    settings = cfg["settings"]
    aliases = {k.lower(): v.lower() for k, v in (cfg.get("aliases") or {}).items()}
    primary_domains = cfg.get("primary_domains", [])
    start = parse_day(settings["start_date"])
    window = int(settings["merge_window_days"])

    state = read_json(STATE_PATH, {"urls": {}, "titles": {}, "tracker_hashes": {}})
    state.setdefault("backlog", [])
    state.setdefault("pending", {})   # headline-only incidents waiting for a second source
    excluded = {str(e["id"]): e.get("reason", "") for e in (cfg.get("exclude") or []) if isinstance(e, dict) and e.get("id")}
    not_cards = Counter()
    data = read_json(DATA_PATH, {"meta": {}, "incidents": []})
    incidents = data["incidents"]
    stats = data["meta"].get("pipeline", {"articles_processed": 0, "duplicates_skipped": 0})

    log(f"Fetching sources ({args.mode})")
    items, health = fetch.collect(cfg, args.mode, state, log)
    # Articles deferred by earlier runs come back first, even if they've fallen out
    # of the search window. Older than backlog_days and they're let go.
    keep_after = (today() - timedelta(days=int(settings.get("backlog_days", 14)))).isoformat()
    backlog = [b for b in state["backlog"] if (b.get("published") or "") >= keep_after]
    if backlog:
        log(f"  +    backlog from earlier runs: {len(backlog)} items")
    items = backlog + items

    # ---- Layer 1 dedupe: same link or same headline = same article.
    fresh, run_urls, run_titles, skipped = [], set(), set(), 0
    for it in items:
        if it["kind"] == "tracker":
            fresh.append(it)
            continue
        pub = parse_day(it["published"])
        if pub and pub < start:
            continue
        url_k, title_k = canonical_url(it["url"]), title_key(it["title"])
        if url_k in state["urls"] or url_k in run_urls or (title_k and (title_k in state["titles"] or title_k in run_titles)):
            skipped += 1
            continue
        run_urls.add(url_k)
        run_titles.add(title_k)
        fresh.append(it)

    # ---- Pre-filter: skip non-incidents, attach repeat coverage without a model call.
    pf = PreFilter(cfg.get("prefilter") or {}, aliases, window)
    filter_log = read_json(FILTER_LOG_PATH, [])
    tally, kept, model_why = Counter(), [], Counter()
    for it in fresh:
        decision, rule, target = pf.decide(it, incidents)
        if decision == "model":
            if it["kind"] == "article":
                model_why[rule] += 1
            kept.append(it)
            continue
        tally[decision] += 1
        filter_log.append({"date": it["published"], "decision": decision + (" (shadow)" if pf.shadow else ""),
                           "rule": rule, "title": it["title"][:200], "url": it["url"]})
        if pf.shadow:
            kept.append(it)  # shadow mode: log only, behave as before
            continue
        if decision == "attach" and not args.dry_run:
            url = it["url"]
            if "news.google.com" in url:
                url = fetch.decode_google(url) or url
            add_source(target, {"url": url, "outlet": it["outlet"], "title": it["title"][:200], "date": it["published"],
                                "primary": is_primary_domain(url, primary_domains)})
            state["urls"][canonical_url(url)] = it["published"]
        if not args.dry_run:
            state["urls"][canonical_url(it["url"])] = it["published"]
            state["titles"][title_key(it["title"])] = it["published"]
    rules = Counter(e["rule"].split(" '")[0].split(" of ")[0] for e in filter_log[-(tally["skip"] + tally["attach"]):]) if tally else {}
    log(f"Pre-filter{' (SHADOW, nothing skipped)' if pf.shadow else ''}: {tally['skip']} skipped, {tally['attach']} attached as sources, "
        f"{sum(1 for i in kept if i['kind'] == 'article')} to the model" + (f"  [{', '.join(f'{k}: {v}' for k, v in rules.items())}]" if rules else ""))
    if model_why:
        log(f"  sent to the model because: {', '.join(f'{k}: {v}' for k, v in model_why.most_common())}")
    stats["prefilter_skipped"] = stats.get("prefilter_skipped", 0) + (0 if pf.shadow else tally["skip"])
    stats["prefilter_attached"] = stats.get("prefilter_attached", 0) + (0 if pf.shadow else tally["attach"])
    fresh = kept

    trackers = [i for i in fresh if i["kind"] == "tracker"]
    # Queue order: primary sources (ASX) first, then OLDEST first, so the backlog
    # drains in order and nothing ages out while newer stories jump the queue.
    articles = sorted((i for i in fresh if i["kind"] == "article"), key=lambda i: (not i.get("primary"), i["published"]))
    cap = int(settings["max_items_per_run"]) * (3 if args.mode == "seed" else 1)
    deferred_items = articles[cap:]
    deferred = len(deferred_items)
    articles = articles[:cap]
    # Remember what didn't fit (without page text) so the next run starts with it.
    if not args.dry_run:
        state["backlog"] = [{k: v for k, v in i.items() if k != "text"} for i in deferred_items]
    log(f"{len(articles)} new articles, {skipped} duplicates skipped, {deferred} deferred to the backlog, {len(trackers)} tracker pages")

    if args.dry_run:
        for it in articles:
            log(f"  {it['published']}  {it['outlet'][:20]:20}  {it['title'][:90]}")
        return

    def absorb(found, source, published, undated=False, headline_only=False):
        for inc in found:
            # Only real incidents become cards. Knock-ons ride on the attacked org's card
            # (the model returns that org as an "update" with a knock_on list).
            if inc.get("event_type") not in ("new incident", "update"):
                not_cards[inc.get("event_type", "?")] += 1
                continue
            # An undated page's run date is not evidence of when the incident happened.
            inc["_published"] = None if undated else published
            if undated and not inc["disclosed_date"]:
                # No date anywhere: never create a card. Add it to a same-named incident or skip.
                twin = find_by_name(inc["organisation"], incidents, aliases)
                if twin:
                    for s in source(inc):
                        add_source(twin, dict(s, date=s.get("date") if not undated else twin.get("disclosed_date")))
                else:
                    log(f"  skipped undated report with no match: {inc['organisation']}")
                continue
            day = parse_day(inc["disclosed_date"]) or parse_day(published)
            if day and day < start:
                continue
            match = find_match(inc, incidents, window, aliases, extract.same_incident)
            src = source(inc)
            if match:
                merge_into(match, inc, src[0] if src else None, aliases)
                for extra in src[1:]:
                    add_source(match, extra)
                claim_pending(match)
                continue
            key = org_key(inc["organisation"], aliases)
            if headline_only:
                # One headline is not enough evidence for a new card: wait for a second source.
                p = state["pending"].get(key)
                outlets = {s["outlet"] for s in (p or {}).get("sources", [])}
                if not p or all(s["outlet"] in outlets for s in src):
                    p = p or {"incident": inc, "sources": [], "first": published}
                    p["sources"] += [s for s in src if s["url"] not in {x["url"] for x in p["sources"]}]
                    state["pending"][key] = p
                    continue
                # a second, different outlet: corroborated, fall through and create the card
            rec = new_incident(inc, src[0] if src else None, aliases)
            if rec["id"] in excluded:
                not_cards["excluded"] += 1
                continue
            for extra in src[1:]:
                add_source(rec, extra)
            incidents.append(rec)
            claim_pending(rec)

    def claim_pending(rec):
        """A pending headline for this organisation becomes a source on the card."""
        for k in list(state["pending"]):
            if any(_names_match_key(k, rk) for rk in rec["keys"]):
                for s in state["pending"].pop(k)["sources"]:
                    add_source(rec, s)

    # ---- Trackers: every incident with the ORIGINAL links the tracker cites.
    for tr in trackers:
        log(f"Reading tracker {tr['title']} ({len(tr['text']):,} characters of text)")
        if len(tr["text"]) < 2000:
            log("  page text is very short: it probably loads its list with JavaScript, so a plain fetch can't read it")
        try:
            found = extract.extract_tracker(tr, settings["start_date"])
        except Exception as exc:  # one bad tracker never stops the run
            log(f"  tracker failed: {exc}")
            state["tracker_hashes"].pop(tr["url"], None)  # so it is retried next run
            continue
        log(f"  {len(found)} incidents found")

        # Undated entries: never stamp them with today's date. Attach the tracker
        # link to the same-named incident (any date), or skip if there is none.
        dated = []
        for inc in found:
            if inc["disclosed_date"]:
                dated.append(inc)
                continue
            twin = find_by_name(inc["organisation"], incidents, aliases)
            if twin:
                for u in inc["source_urls"]:
                    add_source(twin, {"url": u, "outlet": outlet_for(u), "title": f"{twin['organisation']}: original source",
                                      "date": twin.get("disclosed_date"), "primary": is_primary_domain(u, primary_domains)})
                add_source(twin, {"url": tr["url"], "outlet": tr["title"], "title": "Listed in breach tracker",
                                  "date": twin.get("disclosed_date"), "primary": False})
            else:
                log(f"  skipped undated tracker entry with no match: {inc['organisation']}")
        found = dated

        def tracker_sources(inc, tr=tr):
            srcs = [{"url": u, "outlet": outlet_for(u), "title": f"{inc['organisation']}: original source",
                     "date": inc["disclosed_date"], "primary": is_primary_domain(u, primary_domains)}
                    for u in inc["source_urls"]]
            srcs.append({"url": tr["url"], "outlet": tr["title"], "title": "Listed in breach tracker",
                         "date": inc["disclosed_date"], "primary": False})
            return srcs
        absorb(found, tracker_sources, tr["published"])

    # ---- Articles.
    for n, it in enumerate(articles, 1):
        google_url = None
        if "news.google.com" in it["url"]:
            real = fetch.decode_google(it["url"])
            if real:
                google_url, it["url"], it["fetchable"] = it["url"], real, True
                if canonical_url(real) in state["urls"]:  # already read via another feed
                    state["urls"][canonical_url(google_url)] = it["published"]
                    stats["duplicates_skipped"] += 1
                    continue
        body = fetch.article_text(it["url"], kind=it["fetchable"]) if it.get("fetchable") else ""
        headline_only = not body and not it.get("primary") and len(it.get("snippet") or "") < 200
        try:
            found = extract.extract_article(it, body, settings["start_date"])
        except Exception as exc:
            log(f"  extract failed for {it['url']}: {exc}")
            state["backlog"].append({k: v for k, v in it.items() if k != "text"})  # retried next run
            continue
        primary = it.get("primary") or is_primary_domain(it["url"], primary_domains)

        def article_source(inc, it=it, primary=primary):
            return [{"url": it["url"], "outlet": it["outlet"], "title": it["title"][:200],
                     "date": it["published"], "primary": primary or inc["official_statement"],
                     "note": inc.get("report_note") or ""}]
        absorb(found, article_source, it["published"], undated=it.get("undated", False), headline_only=headline_only)
        state["urls"][canonical_url(it["url"])] = it["published"]
        if google_url:
            state["urls"][canonical_url(google_url)] = it["published"]
        state["titles"][title_key(it["title"])] = it["published"]
        stats["articles_processed"] += 1
        if n % 10 == 0:
            log(f"  {n}/{len(articles)} processed, {len(incidents)} incidents")

    stats["duplicates_skipped"] += skipped

    # ---- Housekeeping and output.
    cutoff = (today() - timedelta(days=int(settings["seen_retention_days"]))).isoformat()
    for bucket in ("urls", "titles"):
        state[bucket] = {k: v for k, v in state[bucket].items() if (v or "") >= cutoff}

    if not_cards:
        log(f"Not cards (classified by the model): {', '.join(f'{k}: {v}' for k, v in not_cards.most_common())}")
    removed = [i for i in incidents if i["id"] in excluded]
    for i in removed:
        incidents.remove(i)
    if removed:
        log(f"Removed {len(removed)} excluded card(s): {', '.join(i['organisation'] for i in removed)}")
    expire = (today() - timedelta(days=7)).isoformat()
    state["pending"] = {k: v for k, v in state["pending"].items() if (v.get("first") or "") >= expire}
    if state["pending"]:
        log(f"Waiting for a second source: {', '.join(v['incident']['organisation'] for v in state['pending'].values())}")
    repaired = repair_undated(incidents, aliases)
    if repaired:
        log(f"Repaired {len(repaired)} undated duplicate(s): {', '.join(repaired)}")
    aliased = merge_aliased(incidents, aliases)
    if aliased:
        log(f"Merged {len(aliased)} card(s) by alias: {'; '.join(aliased)}")
    for inc in incidents:
        fix_dates(inc)
    incidents.sort(key=lambda i: i.get("disclosed_date") or "", reverse=True)
    for inc in incidents:
        inc.pop("_published", None)
    check_data(incidents, settings["start_date"], log)
    data = {
        "meta": {
            "updated": now_iso(),
            "start_date": settings["start_date"],
            "default_view_start": settings["default_view_start"],
            "population": settings["population"],
            "incident_count": len(incidents),
            "source_count": sum(len(i["sources"]) for i in incidents),
            "pipeline": stats,
            "source_health": health,
            "note": "Facts extracted automatically from public reporting. Check the linked sources.",
        },
        "incidents": incidents,
    }
    write_json(DATA_PATH, data)
    write_json(STATE_PATH, state)
    write_json(FILTER_LOG_PATH, filter_log[-500:])  # audit trail: what the pre-filter skipped or attached
    log(f"Done: {len(incidents)} incidents, {data['meta']['source_count']} sources")


if __name__ == "__main__":
    main()
