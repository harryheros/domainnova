# DomainNova Changelog

Releases, newest first. The weekly data updates are the
`chore: auto-update` commits; current statistics are in
[data/stats.json](./data/stats.json).

## 3.9.5 (2026-12-26)

- **`domains_metadata.yaml` can be read again.** Since 2026-11-19, when it
  gained `origin_detail`, a CT query such as `%.gov.cn` was written without
  quotes, and a YAML reader stopped there: the whole file was unusable. Every
  value is now quoted. The JSON and CSV were not affected, and hold the same
  rows.
- **The finished files are read back before they are published**
  (`check_outputs.py`). The JSON, CSV and YAML must hold the same rows, every
  published domain must be in them, `stats.json` must count what the lists
  hold, and no region's list may have lost 20% or more since the last commit
  (a manual run with `allow_shrink` set to `yes` accepts that). Otherwise the
  build stops and the last good files stay online.
- **A `.cn` name that no longer exists is removed.** `.cn` names are listed
  in CN without a DNS match, and one that never answered was kept each week
  as if it had been placed. That reset the count towards removal, so it was
  never removed, and as a candidate it was promoted after four weeks. Only a
  placement that once had an answer is now kept, and a week without one
  counts neither for nor against a candidate. The next builds may remove some
  `.cn` names; one that exists but does not answer us stays listed.
- **A domain removed by a build is not published by it**, whatever the reason
  for its removal.
- **The quality page says what the placements rest on**: how many on a DNS
  match in this build, on the `.cn` name alone, or on a last placement kept
  for up to 28 days. It said every extended and discovery domain had been
  checked in that build.
- Tests: `sources/scripts/test_v395_reliability.py`.

## 3.9.4 (2026-12-02)

- **International editions are not published in any region.** Some
  services built for users outside the regions covered here answer
  clients in China from servers in mainland China, so the DNS check
  placed them in CN. `sources/manual/seed_offshore.txt` lists such
  domains, but only the discovery agents and the manual check read that
  file; the build did not, so a domain on it that was also in
  `extended.txt` was published in CN. The build now publishes no domain
  on the list, nor any domain under one, in any region, and the quality
  page counts those it held back (`data/stats.json` → `offshore`).
- **The manual check fails on a conflict with that list**: an entry of
  `seed_cn.txt`, `extended.txt` or a regional seed list that is, or sits
  under, a domain on it would otherwise be dropped without notice.
- **Lists**: four domains added to `seed_offshore.txt`; one entry each
  removed from `extended.txt` and `seed_cn.txt`, being on it.
- Tests: `sources/scripts/test_v394_offshore.py`.

## 3.9.3 (2026-12-01)

- **A missing IPNova region list stops the build.** When one region's list
  could not be downloaded (or was cut short), the build treated the region
  as having no networks and published anyway: that region's list kept only
  its seeds (KR would have gone from 886 domains to about 162), and its
  discovery domains lost their promotion streaks. The build now stops
  before anything is written; the published lists and the pipeline state
  stay as they were, the failure notice opens an issue, and the next run
  tries again. `CN.txt` now has the same size floor as the other regions.
- **robots.txt as RFC 9309 says**: the link crawl treated a robots.txt
  that answered with a server error (5xx), or a site that did not answer
  at all, as allowing everything. Both now mean the site is skipped; a
  missing robots.txt (4xx) still allows it.
- Tests: `sources/scripts/test_v393_fixes.py`.

## 3.9.2 (2026-11-23)

- **Data versions are pinned by commit, not by tag.** 3.9.0 tagged every
  build that changed the data `data-YYYY-MM-DD`, adding a tag per build
  (three on 2026-11-23 alone) next to the release tags. A weekly update's
  commit pins the lists just as well, so the tags are no longer made
  (`data_tag.py` and its workflow step are removed), and the README and
  `data/QUALITY.md` say how to pin a version by commit. The three tags made
  so far were deleted; their commits are b5d4e10, 59f6b3d and 3bbf795.

## 3.9.1 (2026-11-23)

- **The regional view asks from where the region's people are.** Its
  first build asked each region from the first /24 of its largest IPNova
  range, which for SG was a cloud provider's 43.0.0.0/9 and for HK a
  transit operator's 63.216.0.0/13: addresses used worldwide, so
  geographic DNS answered as for a client somewhere else, and only 2 of
  73 SG seeds (and 41 of 126 HK seeds) were found in their own region.
  Each region is now asked from a block of its main consumer ISP (HK
  113.252.0.0/14, MO 60.246.0.0/16, TW 1.160.0.0/12, JP 126.0.0.0/8, KR
  121.128.0.0/10, SG 116.14.0.0/15) while IPNova has it in the region,
  and from the largest range otherwise; QUALITY.md says which.
- **Why seeds are not found.** The calibration table on QUALITY.md now
  says which guard stopped the seeds that were not found, and
  `data/stats.json` → `local_view.seed_examples` lists a few of each, so
  the next build shows where the view goes wrong instead of only how
  often. Nothing from the view is published yet.
- README reorganised: the data and how to pin a version first, then how
  a domain is placed, how it is resolved and how the dataset evolves, with
  the build's settings under "Run it yourself". The scoring table listed
  the +20 ccTLD bonus for `.hk`, `.mo` and `.tw` only; `.jp`, `.kr` and
  `.sg` have it too.

## 3.9.0 (2026-11-20)

- **Discovery looks for the smaller regions too.** The IP-neighbor agent
  resolved only the CN seeds and kept only CN addresses, so all of its
  reverse-IP lookups (about 50 a week, the free quota) went to CN
  servers, and HK, MO, SG and TW grew only through link crawl. The
  lookups are now shared between regions (CN 15, HK 10, SG 10, MO 6,
  TW 6, JP 3): each region resolves its own seeds and keeps only
  addresses in its own IPNova ranges; slots a region cannot fill go to
  the others, and lookups alternate between regions so that one region
  cannot spend the week's budget of new domains. Seeds of every region
  are resolved with the same client subnet as the build, so the agent
  only looks next to servers the build itself places in the region.
- **Link crawl reads the smaller regions' sites more often.** 100 of the
  300 home pages read each week are a rotating slice of the HK, MO, SG
  and TW seeds (about 410 sites, so each is read every four weeks
  instead of every eight; the other 2,000 or so known sites, every ten
  weeks instead of eight), and candidates are queued by regional ccTLD,
  scarcest region first (`.mo`, `.sg`, `.hk`, `.tw`, then `.jp`, `.kr`,
  `.cn`), so the budget is not spent on `.cn` names first. A domain
  linked from several sites is credited to the first site read, now
  more often one of these seeds. `--all` is unchanged.
- **On trial: the regional view (nothing published from it).** The
  build resolves every domain as a client in China would, and asked that
  way only 1 to 3 of every 20 sampled HK, MO, SG, TW, JP and KR seeds
  land in their own region; the rest are there only because they are
  curated. Each build now also asks seeds and names under those regions'
  ccTLDs as a client in their own region (`_local_view.py`), through
  public resolvers that pass the subnet on (Quad9, then Google; never
  our own resolver, whose location would answer for every subnet when a
  name server ignores it; skipped with `DOMAINNOVA_PUBLIC_DOH=off`).
  A global service also answers from its node in the region asked that
  way, so an answer counts only if it is not on a network where the
  control names (global services, and global CDNs' customers) answer
  that region, not on a global CDN, not placed elsewhere by the build,
  and does not follow the asker (asked from a probe region, it answers
  there), and only after two weeks in a row. The result goes to
  `data/stats.json` → `local_view` and a section of `QUALITY.md`: how
  many seeds the view finds, how many control checks get through (it
  should be none), the verdicts, and what it would add. Whether it may
  change the lists will be decided on that record.
- **Every data version can be cited.** Each build that changes the data
  is now tagged `data-YYYY-MM-DD` (UTC) after it is pushed, so a paper,
  an audit or another tool can pin the exact lists it used. Tags are
  never moved: a second build on the same day that changes the data
  again gets `.2`, `.3` and so on. The tag message records the published
  counts, the build time and the code version
  (`sources/scripts/data_tag.py`). A failed tag push does not fail the
  build. (Removed in 3.9.2: data versions are pinned by commit.)
- **A public data-quality page, `data/QUALITY.md`**, rewritten by every
  build from its own outputs (`build_quality_report.py`): published
  domains by region and tier, how they were found (`origin`), which
  resolver answered, the foreign-service networks and the domains held
  back because of them, seed health, this build's promotions and
  removals, and the domains removed on review by reason. As of the
  2026-11-19 build: 4,985 published, 38.6% curated by hand and 53.4%
  found by link crawl; our own resolver answered 92% of all domains
  checked.
- README: `data/domains.csv` was listed among the published files, but it
  is the build's working file and is not committed; the README now says
  so.

## 3.8.1 (2026-11-19)

- **Registrable names come from the Public Suffix List.** 3.8.0 reduced
  every candidate to its registrable name with a hand-written table that
  knew only a few ccTLDs (CN, HK, MO, TW, JP, KR, SG, UK, AU) and took the
  last two labels elsewhere, so a link to `abc.com.my` was nominated as
  `com.my`. Two such names were published: `com.my` in SG and
  `sakura.ne.jp` (a shared-hosting suffix) in JP. The
  [Public Suffix List](https://publicsuffix.org/) is now kept in the
  repository (`sources/third_party/`, MPL-2.0) and read with the standard
  library (`sources/scripts/_psl.py`), wildcard and exception rules
  included: `www.city.nagoya.jp` reduces to `city.nagoya.jp`, which the
  old table would have made `nagoya.jp`.
- **A public suffix is never nominated or promoted**, nor is a name under
  a suffix of the list's private section (`x.sakura.ne.jp`,
  `shop.myshopify.com`, `x.ccwu.cc`): those are names that a hosting or
  subdomain service hands out to its users, like the free subdomain
  services already refused. A discovery name purged by these rules is also
  left out of that build's lists; before, it was published once more on
  its way out.
- **The data was cleaned with the same rules** (`clean_agent_domains.py`):
  29 agent-nominated public suffixes were removed, `ccwu.cc` from
  `extended.txt` and 28 from `discovery.txt` (`com.my`, `sakura.ne.jp`,
  `googleapis.com`, `myshopify.com`, `blogspot.com`, `com.br`, `com.tr`,
  `edu.my`, `ac.ae`, `tokyo.jp` and others), each logged in
  `sources/manual/removed.csv`. Domains curated by hand were not touched,
  so `gov.cn`, `edu.cn`, `gov.hk`, `gov.mo`, `gov.sg`, `gov.tw` and
  `edu.tw`, which are listed on purpose, stay. `com.my` and `sakura.ne.jp`
  leave the published lists at the next build.
- 3.8.0 entry below corrected: the clean-up came before the full crawl,
  and its published totals are given as measured.

## 3.8.0 (2026-11-19)

- **Every domain records how it was found.** `data/domains_metadata.*`
  now covers all three tiers (discovery domains were missing, so about 200
  published domains had no metadata row) and adds `origin` and
  `origin_detail`: `manual` for domains curated by hand, or the discovery
  agent that nominated them (`ip-neighbor` with the IP whose neighbours
  were listed, `link-crawl` with the linking site, `ct-logs` with the
  query). The origins of `extended.txt` domains are kept in
  `sources/manual/provenance.csv`; each promotion adds its domains, with
  the discovery.txt header they were listed under.
- **The history was rebuilt from git** (`backfill_provenance.py`) for the
  4,027 `extended.txt` domains: 774 curated by hand (the first version of
  the file and later hand additions), 1,325 found by IP-neighbor discovery,
  248 by CT logs, and 1,680 nominated between 2026-03-28 and 2026-05-07 by
  a former agent that copied candidates from public proxy-routing lists
  (v2fly/domain-list-community and felixonmars/dnsmasq-china-list).
- **Those 1,680 domains are removed.** They had passed this dataset's own
  checks, but a list made for proxy routing is not a source this dataset
  wants to depend on. The published CN list goes from 4,436 to about 2,890
  domains, HK loses 14 and SG 52; the other regions are unchanged. Any of
  them that the dataset's own discovery finds again comes back under that
  origin.
- **New discovery agent, link crawl**
  (`sources/discovery_agents/agent_link_crawl.py`): each week it reads the
  home pages of a rotating slice of known sites (300 per run, robots.txt
  honoured, one request per site) and adds up to 500 linked domains, under a
  header naming the linking site. It runs with the IP-neighbor agent; one
  failing no longer stops the other. Its first run added 500 candidates,
  317 of which passed the checks at once (KR went from 165 to 262 domains).
- **One-off full crawl**: a manual run with `full_crawl=yes` makes link
  crawl read the home page of every known site at once (`--all`, up to
  3,000 new candidates) instead of the weekly slice, which takes about ten
  weeks to cover the same sites. It is meant to refill discovery after the
  clean-up below; the etiquette is unchanged (one request per site,
  robots.txt honoured). A site whose connection breaks off mid-page no
  longer stops the run: the first full crawl ended on one such site with
  nothing written, as the weekly 300-page slice had never met one. The
  full crawl read 2,436 sites and added 3,000 candidates; the build after it
  published 2,199 more domains (CN 1,407, KR 549, JP 88, TW 76, SG 44,
  HK 31, MO 4), for 4,991 in all.
- **More global services are never added to discovery**: Google's tag,
  ad and API domains, LinkedIn, X, Wix, WordPress, GitHub and the common
  public CDNs. Pages embed them everywhere, and some resolve to in-country
  edges for the region's users: the first link crawl placed
  googletagmanager.com, googletagservices.com, googleadservices.com,
  linkedin.com and google.cn in CN, and the full crawl googleoptimize.com.
  Those six were taken out of discovery.txt.
- **What an agent may nominate.** A review of the first promotions found
  site farms, gambling and adult sites, and hundreds of unrelated small
  sites, almost all from IP-neighbor discovery on shared-hosting IPs. The
  rules are now (`sources/scripts/_quality.py`):
  - every candidate is reduced to its registrable name
    (`0757jiafa.cn.alibaba.com` → `alibaba.com`), as suffix matching
    covers the subdomains;
  - names under free subdomain and dynamic-DNS services (`dpdns.org`,
    `3322.org`, `github.io` …), adult and gambling sites, and numeric
    throwaway names on low-cost TLDs (`0026.cc`, `8686868.vip`) are
    refused;
  - the IP-neighbor agent skips an IP that serves 20 or more unrelated
    registrable domains: its neighbours are strangers to the seed, not
    the seed's own services.
  A discovery domain that breaks these rules is purged instead of promoted.
- **Promotion counts weeks, not runs.** A discovery domain's streak counts
  at most one build per ISO week, so manual runs cannot promote a domain
  early. Two manual runs on 2026-11-19 had promoted 8 domains seen for
  less than a week, five of them from one shared server.
- **The existing data was cleaned with the same rules**
  (`clean_agent_domains.py`). Domains curated by hand were not touched.
  From `extended.txt` and `discovery.txt`, 1,547 agent-nominated names were
  removed: 801 from shared-hosting IPs, 704 subdomains already covered by
  a listed domain, 20 numeric throwaway names, 12 under free subdomain
  services and 10 adult or gambling sites. Another 182 subdomains were
  replaced by their registrable name. Every removal and replacement is
  logged, with its reason, in `sources/manual/removed.csv`.
  `extended.txt` now holds 1,116 domains (774 by hand, 174 from
  IP-neighbor, 168 from CT logs). The clean-up came before the full crawl
  above: the build after it published 2,777 domains (from 4,123), 1,807 of
  them in CN (from 3,201), and the full crawl then brought the total to
  4,991. (This entry first gave an estimate of 2,400 to 2,600 for the
  clean-up and placed it after the crawl.)
- **Global services' in-country edges are not regional evidence.** Each
  build resolves a few sentinel domains of global companies (Google,
  YouTube, LinkedIn, Facebook, X; never CDNs) and treats the /24s of their
  in-region answers as foreign edges, unless a seed domain also uses that
  /24 (a shared CDN serves real regional sites too). A domain that reaches
  its region only through foreign edges is not published, and the
  discovery lifecycle counts it as a failure. `data/stats.json` →
  `foreign_edge` lists the networks and the domains held back. This
  catches the next case without anyone checking the lists by hand; the
  root cause of the Google cases, Google's edge in China (AS24424) in
  IPNova's CN list, is fixed in IPNova 4.1.1.
- **Which resolver answered**: each domain in `data/domains.csv` has a
  `resolver` column (`own`, `public`, `fallback`, or empty when nothing
  answered in this build), and `data/stats.json` → `resolver` counts them.
- Correction to 3.4.0: it said the lists behind the former upstream agent
  had licenses incompatible with this dataset. dnsmasq-china-list is under
  the WTFPL, which allows any use; the agent was removed because those lists
  are made for proxy routing, which this dataset is not.
- Contributing: pull requests are accepted under this repository's license
  and the author's commercial licenses.

## 3.7.1 (2026-11-15)

- **Our own resolver is asked again only when it failed.** Since 3.7.0
  every name was asked twice when the first answer had no address,
  including NXDOMAIN and names that simply have no A record, so such a
  name cost two lookups at our resolver, and with the `www.` fallback four,
  before the public resolvers were asked. A second try is now made only
  when there was no answer to use (no HTTP answer, SERVFAIL, REFUSED), the
  case it exists for: a lossy path to a domain's name servers.
- `constants.py`: removed tables that nothing used any more (carrier and
  cloud ASNs, CN CDN providers, infrastructure keywords, non-mainland
  countries). Some of their entries and comments were wrong, such as the
  file header naming Alibaba as the holder of AS45090 (it is Tencent).
- Release history moved from `docs/CHANGELOG_SESSION.md` to this file;
  outdated comments corrected; unused imports and variables removed.
- No change to scoring or to the published data.

## 3.7.0 (2026-11-12)

- **Own resolver first.** With the repository secret `DOMAINNOVA_DOH_URL`
  set, every domain is first resolved through a
  [DNSNova](https://github.com/harryheros/dnsnova) server's
  `ecs.client_path`, which resolves from the domain's own name servers
  with our client subnet; Google and Quad9 (with client subnet) are asked
  only when it has no answer. Without the secret (a fork, a local run) the
  public resolvers are used directly. `DOMAINNOVA_PUBLIC_DOH=off` turns the
  public resolvers off: a domain then keeps its last placement until our
  resolver answers again.
- The IP-neighbor discovery agent uses the same resolver when it is set.
- Removed the third-party rescue DoH node (coodns).
- `sources/scripts/compare_resolvers.py`: resolves every published domain
  through our resolver and Google with the same client subnet and reports,
  in `data/resolver_compare.json`, how often they agree on the region.
- Commercial use now includes use inside a company beyond research;
  inquiries go to [novaod.com/licensing](https://novaod.com/licensing).
- The tagged commit still reported 3.6.1 in `constants.py`; corrected in
  the next commit.

## 3.6.1 (2026-11-03)

- `data/seed_review.json` listed CDN and API domains (`hdslb.com`,
  `byteimg.com`, `douyinvod.com`, …) as unresolved: they publish
  addresses only on subdomains, so all 32 entries in Nov 2026 were
  false alarms. Listed seeds now get the NS check already used for
  dead-domain detection; registered domains go to `subdomain_only`
  (keep), and `domains` holds only names that do not exist (NXDOMAIN).
- Seed lists cleaned by hand: renamed domains updated, defunct names and
  subdomains already covered by a listed parent (`*.gov.mo`, `*.gov.tw`)
  removed.

## 3.6.0 (2026-10-27)

- **Every discovery domain is checked on every build.** v3.5 checked a
  rotating 300-domain sample, so a discovery domain was in `dist/` only
  in the weeks it was sampled: between the July and October snapshots
  ~150 domains left and ~100 joined the CN list for no reason other than
  the rotation. Promotion needs 4 consecutive passes, which took
  4 × len(discovery)/300 weeks (≈11 at 825 domains) and is now 4 weeks.
- **`www.` fallback.** A domain whose bare name has no address record
  (common for government sites: `soumu.go.jp`, `dsat.gov.mo`) was treated
  as unresolvable — seed health reported 35–70 % resolve failures for
  CN/TW/JP/MO and such discovery/extended domains drifted towards the
  dead-domain purge. The resolver now tries `www.<domain>`;
  `seed_health.json` reports how many samples needed it (`via_www`).
- **Discovery intake.** The IP-neighbor agent runs weekly (was monthly).
  Candidates covered by a known domain or a parent of one are skipped and
  a leading `www.` is removed — about a third of discovery.txt was
  subdomains of known domains. The CT-log agent is no longer scheduled
  (it can only find such subdomains). `DISCOVERY_MAX` 2000 → 5000, now
  defined once for the agents and checked against the build by a test.
- discovery.txt cleaned once: 307 entries that were subdomains of a
  seed/extended domain (or of another discovery entry) were removed;
  their parent domains already cover them. extended.txt is unchanged.
- **Seed review report.** `data/seed_review.json` lists seeds that
  resolved to nothing (bare name and `www.`) for 3+ consecutive weekly
  builds, e.g. names that are wrong or unused (`guangdong.gov.cn` — the
  province uses `gd.gov.cn`). Seeds are curated by hand, so nothing is
  changed automatically. `stats.json` gains `seeds_needing_review`.
- **Look-alike filter.** Discovery candidates with `--` inside a label
  (not the `xn--` IDN prefix) are rejected, e.g. `xiaomi--kursk.online`.
- discovery.txt cleaned once more: 61 entries that resolved to nothing in
  the 2026-10-27 build AND were obvious junk (look-alike `--` hosts,
  random-string hosts such as `fc1k34xp.huanleu.com`, all-digit names,
  vanity TLDs) were removed instead of waiting for the 6-run auto-purge.

## 3.5.0 (2026-09-25)

CI / infrastructure:
  - Actions upgraded: checkout v4 → v7, setup-python v5 → v6 (Python 3.13,
    pip cache), cache v4 → v5, github-script v7 → v9. v7 ran on Node 20,
    which GitHub removed from hosted runners on 2026-09-16, so the failure
    notifier could no longer run. Added `concurrency`, `timeout-minutes`,
    push-with-rebase retry, and a unit-test step (tests existed but CI
    never ran them).
  - **Pipeline state now actually persists.** `data/discovery_stats.json`
    was cached under a fixed key; Actions caches are immutable, so every
    save after the first was rejected and the same stale snapshot was
    restored every week. Discovery rotation, purge and dead-domain streaks
    never advanced. State is now saved under a per-run key (restored by
    prefix), only after a fully successful run, with a Thursday keep-alive
    against GitHub's 7-day cache eviction.
  - **Sticky fallback now works in CI.** It reads the previous
    `data/domains.csv`, which is gitignored and was never cached, so it was
    always empty on CI (`sticky_retained` was always 0). It is now part of
    the persisted state. Missing state is logged and reported in
    `stats.json` (`state_restored`).

DNS:
  - Quad9 is queried in RFC 8484 wireformat. Its JSON API (port 5053 only)
    was retired on 2025-05-05, so every Quad9 lookup — half of all primary
    lookups under round-robin — had been failing since.
  - Circuit breaker for the self-hosted rescue DoH node: after 15
    consecutive transport failures it is skipped for the rest of the run
    (`rescue_disabled` in `stats.json`). Previously a down node cost every
    domain JSON + wire attempts with retries and 10s timeouts.

Data safety:
  - Dead-domain check fixed: only an authoritative NXDOMAIN counts as dead.
    The old check also treated "no NS record" as dead, which is the normal
    answer for every subdomain and CNAME name (~380 extended.txt entries).
    It was latent only because the broken state cache kept the 6-run streak
    from ever accumulating.
  - Provider detection falls through to the prefix heuristics when the
    IPNova ASN lookup misses. Restores provider tagging for APNIC blocks
    that IPNova v3.5 correctly relabelled `source: apnic` (no ASN), and
    makes `cdn_masked` work at all (IPNova excludes global-CDN ranges, so
    the ASN path could never match them).

Discovery agents:
  - CT logs: dropped whole-TLD wildcard queries (`%.cn` — crt.sh cannot
    answer them and they were retried with backoff) and free-text
    organisation searches (which pulled spam such as
    `www.xiaomi--kursk.online` into discovery.txt). Queries are now
    `%.<seed>` over unexpired certificates, results restricted to the seed.
  - IP neighbor: removed the key-less ViewDNS HTML scraping fallback; the
    ViewDNS JSON API is used only if a `VIEWDNS_APIKEY` secret is set. The
    agent stops once the HackerTarget quota is exhausted. CN-range lookup
    uses binary search.

Discovery lifecycle:
  - EXTENDED_MAX raised 3,000 -> 5,000. extended.txt (3,007) had passed the
    old cap, so auto-promote was suspended; it resumes with this release.

## 3.4.0 (2026-06-08)

Removed the upstream-list discovery agent and its lineage:
  - Deleted `agent_upstream_fetch.py` (pulled from v2fly/domain-list-community
    and felixonmars/dnsmasq-china-list). Those lists originate as proxy-routing
    rule sources, and their upstream licenses are not compatible with
    redistribution inside this CC BY-NC-SA dataset. (Corrected in 3.8.0:
    dnsmasq-china-list allows any use; the agent was removed because the
    lists are made for proxy routing.)
  - Purged 1975 upstream-sourced candidates from `discovery.txt`
    (2165 → 91 lines); kept the 25 candidates from neutral sources
    (IP-neighbor + CT logs). Already-promoted domains in extended.txt / dist
    are untouched — they live by the build pipeline's own DNS/IP verification,
    independent of how they were first nominated.
  - `update.yml` now runs only the two neutral agents (IP-neighbor over
    IPNova's own CN ranges, and crt.sh CT logs).

Discovery candidate volume will rebuild over time from the two neutral agents
(~250/month combined); the dataset core (seed_*.txt + extended.txt) is
unaffected.

README: removed "proxy routing" framing from the project description and the
Nova-toolkit table; reordered Use Cases so compliance / supply-chain / OSINT
lead; restated "What this is" to make explicit this is a dataset, not a
routing product, and that downstream use is the consumer's responsibility.

## 3.3.0 (2026-05-26)

- **One domain-name rule and one source parser.** The build, the
  metadata builder, the source validator and the discovery agents each
  had their own pattern for a valid domain; one RFC 1123 pattern and one
  parser of the source files (`_source_parser.py`) now serve them all.
- The discovery agents share one HTTP session with the same retry
  policy and one way of adding to `discovery.txt`
  (`discovery_agents/_common.py`).
- IPNova's schema version is compared as numbers, so a future 3.10 is
  not read as older than 3.9.
- Address-to-CIDR and address-to-ASN lookups use binary search.
- A domain whose provider's ASN is a global CDN is marked `cdn_masked`,
  and seed health reports the worse of its consistency and resolution
  status.
- New tests: domain pattern, provider lookup, schema version and version
  consistency.

## 3.2.0 (2026-05-07)

- **Hosting provider and CDN fields.** `data/domains.csv` gains
  `provider`, the cloud or CDN provider found from IPNova's per-CIDR ASN
  data (with a static table where IPNova has none), and `cdn_masked`, 1
  when a global CDN hides the origin region.
- Seed health counts HK and SG institutions served from global CDNs
  (government portals, central banks, exchanges, telecoms, public
  transport) as consistent, through a curated list of domains and
  suffixes such as `.gov.hk` and `.gov.sg`.
- A failed weekly update opens a GitHub issue.
- The weekly commit includes only the published files, by name.

## 3.1.0 (2026-04-30)

First tagged release.

- **Seven regions, scored one by one**: CN, HK, MO, TW, JP, KR and SG,
  each published as `dist/domains_<cc>.txt`. A domain scores 60 in a
  region when at least 60% of its resolved addresses fall in that
  region's IPNova ranges, with a bonus for the region's own ccTLD; the
  lists hold domains scoring 60 or more.
- Three tiers: hand-curated seeds, a reliable extended list and
  automatically discovered candidates, all verified on every build.
- Names are resolved over DNS-over-HTTPS with a client subnet in China,
  so answers follow geographic DNS without querying resolvers in China.
- License: CC BY-NC-SA 4.0, with commercial licenses available.

Seed lists at this release:

- `seed.txt`: 701 → 696 (alipay.hk, tmall.hk and jd.hk moved to
  `seed_hk.txt`; bytedance.com and wechat.com to `seed_offshore.txt`).
  New files: `seed_hk.txt` (3), `seed_mo.txt` (empty), `seed_tw.txt`
  (empty), `seed_offshore.txt` (2).
- `seed_sg.txt`: flat layout → categorized, with Regulatory,
  Infrastructure and Logistics sections. Added acra, edb, enterprise, mas,
  judiciary, sgnic, sgix, spgroup, pub, psa, caas, tech, csa, smrt and
  sbstransit.
- `seed_tw.txt`: ~65 → 125 domains. Added the twnic and edu.tw registry
  anchors, all 22 county and city governments, science parks, B2B
  industry-association hubs, retail (7-eleven, hi-life, familymart),
  manufacturing (mediatek, acer, foxconn, quanta), ndc and msa central
  government; fubon restored.
- `seed_kr.txt`: ~80 → 111 domains. Added the kisa registry;
  infrastructure (kepco, kwater, korail, airport.kr); local government
  (gyeonggi, sejong); telecom and portal (skbroadband, nate); e-commerce
  and logistics (lotteon, cjlogistics, hanjin); media (edaily,
  mt.co.kr); finance (krx, kofia, kfb); manufacturing (kia, posco,
  hanwha, doosan); R&D (etri, kist); education (hanyang, skku.ac.kr);
  entertainment (hybecorp, jype, smtown, ygfamily); government (moef,
  nhis). Fixed skku.edu → skku.ac.kr; removed krnic.or.kr (merged into
  KISA).
- `seed_jp.txt`: ~85 → 120 domains. Added jprs and the jpix exchange;
  fsa (Financial Services Agency); utilities and energy (tepco, kepco,
  chuden, tokyogas); logistics and rail (kuronekoyamato, sagawa,
  nipponexpress, jr-central, jreast, westjr); transport and aviation
  (tokyometro, jal, ana); jpx (Japan Exchange); manufacturing (nec,
  fujitsu, mitsubishielectric, hitachi, canon, toshiba); business
  associations (keidanren, jetro, jcci); isct.ac.jp (new domain of the
  Tokyo Institute of Science); riken. Removed a duplicate chuden.co.jp
  and internet.ne.jp (not infrastructure).
- `seed_hk.txt`: flat ~70 → categorized 85 domains. Removed the
  non-existent hknic.hk and the incorrect bankofchina.com.hk; hke.com.hk
  → hkelectric.com; restored octopus, aastocks, hkstp, fwd,
  winglungbank and yesstyle; added hongkongairlines.
- `seed_mo.txt`: flat ~65 → categorized 68 domains. Removed
  bankofchina.com.hk (an HK domain) and turbojet.com.hk (cross-border);
  restored ipim, mbe, ces and ocm; added gaming-inspection.gov.mo and a
  Gaming / Hospitality section (sands, galaxyentertainment).
- `seed_offshore.txt`: 2 → 7 domains, categorized: added tiktok,
  tiktokcdn, aliexpress, shein and temu.

Technical fixes:

- `seed.txt`: removed foxconn.com (also in `seed_tw.txt`; it belongs to
  TW).
- `validate_manual_sources.py` v2 → v3: regional seed validation,
  cross-region duplicate detection, and CN ∩ regional conflict checks.
- `update.yml`: the stats output covers all 7 regions (it showed only
  cn, hk, mo and tw and silently left out jp, kr and sg).

## Before 3.1.0

Versions 2.0 (2026-03-28) and 3.0 (2026-04-21) have no release; their
changes are in the git history.
