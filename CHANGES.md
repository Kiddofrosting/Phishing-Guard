# PhishGuard Pro — Upgrade Changelog
## Version 3.1.0 — March 2026

### 🔴 Critical Fixes

**Threat Detection / scorer.py**
- OpenPhish feed is no longer downloaded per URL scan request. It is now cached
  in MongoDB via a background scheduler job that runs every 15 minutes. The old
  code would download ~100KB on every single scan, causing severe rate-limiting
  and blocking the server thread.
- PhishTank integration is now active. The API key is read from `PHISHTANK_API_KEY`
  in `.env`. Previously the function was coded but the key was never passed, making
  it dead code in production.

**OSINT Engine / osint_engine.py**
- All six external API calls now run IN PARALLEL via `ThreadPoolExecutor`. The old
  sequential design could block the Flask request thread for 40+ seconds. Target
  total enrichment time is now under 8 seconds.

**Network Map / network_map.py**
- `get_or_create_node()` no longer inflates `count` on every call. Count now
  correctly reflects how many times a node was first seen, not re-visited.
- A 60-second in-process TTL cache prevents repeated heavy MongoDB aggregations
  on every page load. Cache can be manually invalidated via the new admin endpoint.

---

### 🟠 High Priority Fixes

**Network Map**
- Explicit **IP nodes** added between scan and country/ASN nodes. The old graph
  skipped the IP hop, making it impossible to pivot from one IP to multiple domains.
  New edge type `resolves_to` connects scan → IP → country/ASN.
- Scan limit raised from 200 to 500, sorted by score descending. Analyst names
  are now batch-fetched in a single MongoDB query instead of per-scan queries.
- `link_count` field added to edges so edge thickness reflects how many paths
  share the same connection.
- Extended graph stats: `ip_nodes`, `brand_nodes`, `asn_nodes`, `analyst_nodes`.

**OSINT Engine**
- AbuseIPDB check now active. Previously `ABUSEIPDB_URL` was defined but never
  called. Requires `ABUSEIPDB_API_KEY` in `.env` (free tier available).
- URLScan.io submit + passive search now active. Previously dead code. Requires
  `URLSCAN_API_KEY` in `.env` (optional — passive search works without a key).
- All resolved IPs are now geolocated, not just the first. CDN fronting is detected
  when IPs resolve to different hosting organisations.
- RDAP registrar parsing is now fault-tolerant per-field with individual try/except
  blocks. Old code would crash on any non-standard RDAP response.
- The two independent crt.sh HTTP calls (cert transparency + subdomain enum) are
  merged into a single wildcard query, halving rate-limit pressure.
- BGPView ASN enrichment is now active (was defined, never called).
- Passive DNS via HackerTarget free API added — retrieves historical IP resolutions.
- `grab_http_headers()` now captures the full redirect chain without auto-following,
  recording status codes and header changes at each hop.

**Threat Detection**
- Homoglyph detection result is now wired into the scorer (+35 pts). Previously
  `detect_lookalike_domains()` returned homoglyph matches but the scorer never
  used them, so homoglyph attacks had no score impact.
- IOC hash extraction is now non-overlapping. SHA256 (64 hex) is extracted first,
  matched regions are masked, then SHA1 (40 hex), then MD5 (32 hex). Old code
  matched SHA256 hashes in all three buckets simultaneously.
- Campaign fingerprinting now includes hosting ASN and registrar in addition to
  TLD + flag names. This prevents false-positive clusters where unrelated kits
  targeting the same brand on the same TLD were grouped together.
- Levenshtein false-positive suppression: a domain that IS the exact brand name
  is never flagged as a lookalike of itself.

---

### 🟡 Medium Priority Fixes

**Network Map**
- Auto-refresh every 30 seconds using `setTimeout`. The "LIVE" badge now reflects
  actual real-time updates. A manual refresh button is also available.
- Arrow markers added to graph edges for clear directionality.
- Edge line thickness now scales with `link_count` (shared paths appear bolder).
- Double-clicking a scan node opens the full scan report in a new tab.
- Node info panel shows ISP, proxy flag, and country code for IP nodes.
- Node info panel shows a deep-link "Open full report" for scan nodes.

**Threat Detection**
- n-gram path analysis added: common phishing URL path patterns (`/login`, `/verify`,
  `/secure`, `/confirm`, etc.) now contribute up to +20 points.
- Score confidence interval included in scorer output: `confidence_low` and
  `confidence_high` fields show the uncertainty range.
- Score thresholds (SAFE/SUSPICIOUS/DANGEROUS/PHISHING) are now configurable per
  tenant via a MongoDB `settings` collection entry with key `score_thresholds`.
  Hardcoded fallback defaults (30/60/85) still apply if not configured.
- AbuseIPDB score wired into final scorer: high-abuse IPs add up to +20 pts.

**Config / Environment**
- `config.py` now exposes `ABUSEIPDB_API_KEY` and `URLSCAN_API_KEY`.
- `.env.example` updated with all new API keys and documentation.

---

### 🔵 New Files / Additions

| File | Change |
|------|--------|
| `engine/network_map.py` | Full rewrite with IP nodes, caching, dedup fix |
| `engine/osint_engine.py` | Full rewrite with parallel calls, all APIs active |
| `engine/threat_intel.py` | Full rewrite with all detection fixes |
| `engine/scorer.py` | Full rewrite with all signal wiring |
| `utils/scheduler.py` | Added `openphish_cache_refresh` job (every 15 min) |
| `routes/intelligence.py` | Config passing, cache invalidation endpoint, path analysis |
| `templates/network/graph.html` | IP nodes, auto-refresh, arrows, deep-links, extended stats |
| `config.py` | Added `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY` |
| `.env.example` | Documented all new keys |

---

### Migration Notes

1. Add new API keys to your `.env` file (all optional but recommended):
   ```
   ABUSEIPDB_API_KEY=your-key-here
   URLSCAN_API_KEY=your-key-here
   PHISHTANK_API_KEY=your-key-here
   ```

2. The OpenPhish cache will auto-populate on first scheduler tick (within 15 min
   of app start). You can trigger it manually by calling
   `refresh_openphish_cache(mongo)` in a Flask shell session.

3. To configure custom score thresholds, insert into MongoDB:
   ```json
   db.settings.insertOne({
     "key": "score_thresholds",
     "value": { "safe": 30, "suspicious": 60, "dangerous": 85 }
   })
   ```

4. MongoDB index recommendations for best performance:
   ```
   db.scans.createIndex({ "created_at": -1, "score": -1 })
   db.scans.createIndex({ "geo_data.country_code": 1 })
   db.feed_cache.createIndex({ "source": 1 }, { unique: true })
   ```
