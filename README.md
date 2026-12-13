# AU Cyber Incident Tracker

A public, self-updating tracker of reported Australian cyber incidents. A GitHub
Action collects news and official statements twice a day, a small language model
turns each article into structured facts, duplicates are merged into one incident
per event, and a static GitHub Pages site charts it all with clickable sources.
The site installs as a phone app (PWA) from Chrome or Safari.

- **Newsroom theme** = layout A (light, newspaper style)
- **Xmas theme** = layout B (dark festive infographic). The default in December, and switchable any time.

## Set up (about 10 minutes)

1. Create a **public** repo called `au-cyber-incident-tracker` and upload everything in this folder (keep the folder structure, including `.github/`).
2. **Settings → Secrets and variables → Actions**
   - New repository **secret** `LLM_API_KEY` = your API key.
   - Optional repository **variable** `LLM_MODEL` (defaults to `claude-haiku-5-5`).
3. **Settings → Actions → General → Workflow permissions** → *Read and write permissions* (the Action commits the data back).
4. **Settings → Pages** → Source: *Deploy from a branch*, Branch: `main`, Folder: `/docs`.
5. **Actions → Update incidents → Run workflow** → mode **seed**. This backfills from 1 Oct 2026. After that it runs by itself at about 6:47am and 6:47pm Sydney time.
6. Open the run log and check the source list at the top: every source prints `ok` or `FAIL`. Fix or disable any failing URL in `config/sources.yaml`.

Until the first run finishes, the site shows `docs/data/sample.json` (incidents researched by hand on 13 Dec 2026) with a banner saying so.

## How it works

```
config/sources.yaml   every source, setting and name alias (edit this, not code)
pipeline/fetch.py     Google News RSS, plain RSS, gov notice pages, tracker pages
pipeline/extract.py   model prompts: article → incident facts (JSON), plus a same-incident tie-breaker
pipeline/merge.py     dedupe layer 2: match an incident to an existing one and merge sources
pipeline/run.py       orchestrates a run, dedupe layer 1, caps, writes the JSON
state/seen.json       URLs and headlines already processed (committed by the Action)
docs/                 the website + PWA (index.html, styles.css, app.js, sw.js, manifest)
docs/data/incidents.json   the output, also served as the public raw JSON link
tests/test_merge.py   offline dedupe tests: python tests/test_merge.py
```

### Run flow

1. **Fetch.** `fetch.collect()` walks `sources.yaml`. Each fetcher returns candidate items. A broken source is logged and skipped, never fatal.
   - Google News queries use `when:2d` daily, and month-by-month `after:/before:` windows in seed mode so they can reach back past the ~100-result cap.
   - Tracker pages are converted to text with links kept inline (`text [url]`) so the model can cite the **original** sources the tracker links to. Daily runs skip a tracker whose page hash has not changed.
2. **Dedupe layer 1 (articles).** A URL is canonicalised (tracking params, AMP and trailing slashes stripped). Headlines are normalised (outlet suffix dropped, first 14 words). Anything already in `seen.json`, or seen earlier in the same run, is skipped. This catches the same wire story syndicated across many sites.
3. **Cap.** Newest first, at most `max_items_per_run` articles (4x in seed). The rest are left unseen and picked up next run, so nothing is lost.
4. **Extract.** `extract.py` sends the headline, snippet and article text to the model and gets back strict JSON. Every field is clamped to an allowed value (`_clean`), so bad output can't break the page. Article text is used only as model input and is never stored.
5. **Dedupe layer 2 (incidents).** `merge.find_match()` builds an organisation key (`Woolworths Group Ltd`, `Woolies` and `Woolworths` all become `woolworths`, plus the aliases in config), then looks for an incident within `merge_window_days`:
   - an exact or contained name match merges straight away;
   - generic words alone ("Bank", "Council") never match;
   - an unclear match (fuzzy score 0.6 to 0.88) goes to the model with up to five candidates to decide.

   A merge adds the article as another source. It also keeps the largest record count, the earliest dates, and the union of data types, suppliers and actors. A primary-source summary replaces a news one.
6. **Write.** `docs/data/incidents.json` and `state/seen.json` are committed by the Action, which redeploys Pages.

### Primary sources

A source is marked **PRIMARY** when its domain is in `primary_domains` (ASX announcements, any `*.gov.au`) or when the model flags the text as the organisation's own statement.

## The page

`docs/app.js` is plain JavaScript with no libraries, so the installed app works offline. One `F` object holds every filter. Each panel is a function in `P` that gets the filtered incidents and returns HTML. Every bar, tile, node and tile button carries `data-f` / `data-v`, and one click handler turns those into a filter. Clicking the same thing again clears it, and the chips under the filters show what's active.

Stats and where they come from:

| Panel | Calculation |
|---|---|
| Records exposed, Biggest five | sum / top of `records_affected` (records, not unique people), compared with the population figure in config |
| What leaked, Identity kit | counts of `data_types`; identity kit = DOB **and** home address exposed together |
| Stolen vs disrupted | `data_confirmed_taken` true / false / unknown |
| Supplier share, graph | incidents with `third_parties`; hubs are suppliers or parents linking victims |
| Government by level | `government_level` Federal / State / Local |
| Threat actors | `threat_actors`, `ransom_demands`, `data_for_sale` |
| ASX-listed | `asx_listed` |
| Detection to disclosure | median of `disclosed_date - detected_date` where both are reported |
| Day of week, Week on week | from `disclosed_date`; week on week = last 7 days to the "To" date vs the 7 before |
| Most covered | number of merged sources per incident, plus repeat articles skipped |

## Tuning

- Add a source: append it to `sources.yaml` (types: `google_news`, `rss`, `html_links`, `tracker`).
- Two names not merging? Add an alias, e.g. `commbank: commonwealth bank`.
- Over-merging separate events at one company? Lower `merge_window_days`.
- Test the fetchers without spending API credit: `python -m pipeline.run --dry-run`.

## Caveats

Facts are machine-extracted from public reporting and can be incomplete or wrong. Every card links its sources, so check them before quoting a figure. Only facts, headlines and links are stored. No article text is republished.
