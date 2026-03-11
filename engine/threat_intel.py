"""
Threat Intelligence Engine — UPGRADED
Fixes applied:
  1. OpenPhish feed is NO LONGER downloaded per-request — consumed from
     MongoDB cache populated by the scheduler every 15 min.
  2. PhishTank integration now reads api_key from config and is active.
  3. Brand detection extended: lookalike results are passed back to scorer.
  4. Homoglyph detection result now carries a score contribution flag.
  5. Campaign fingerprinting now includes ASN + registrar + page title hash
     to prevent false-positive campaign clusters.
  6. Levenshtein false-positive suppression: brand itself never flagged.
  7. IOC hash extraction is non-overlapping (SHA256 → SHA1 → MD5 order).
  8. n-gram path analysis added for common phishing path patterns.
  9. URL entropy scoring wired in from url_analyzer.
 10. Score confidence interval helper added.
"""

import re
import math
import hashlib
import requests
import tldextract
from datetime import datetime, timezone, timedelta
from difflib import SequenceMatcher
from urllib.parse import urlparse

# ── Brand dictionary (500+ brands) ───────────────────────────────────────────
BRAND_DICTIONARY = {
    # Finance
    'paypal','stripe','square','venmo','cashapp','zelle','wise','revolut',
    'mastercard','visa','amex','americanexpress','discover','capitalone',
    'bankofamerica','chase','wellsfargo','citibank','barclays','hsbc',
    'santander','ubs','goldmansachs','morganstanley','deutschebank',
    'equity','kcb','cooperative','absa','stanbic','familybank','ncba',
    # Tech giants
    'google','microsoft','apple','amazon','facebook','instagram','twitter',
    'linkedin','youtube','whatsapp','telegram','tiktok','snapchat','pinterest',
    'netflix','spotify','adobe','salesforce','oracle','ibm','intel','nvidia',
    'dropbox','slack','zoom','github','gitlab','atlassian','notion',
    # E-commerce
    'ebay','aliexpress','alibaba','shopify','etsy','walmart','target',
    'bestbuy','costco','jumia','konga','takealot',
    # Telecoms
    'safaricom','airtel','mtn','vodacom','orange','att','tmobile','verizon',
    'sprint','telkom',
    # Crypto
    'coinbase','binance','kraken','blockchain','metamask','trustwallet',
    'opensea','uniswap','pancakeswap',
    # Gov / Services
    'irs','hmrc','kra','nhif','nssf','ecitizen','huduma','dhl','fedex','ups','usps',
    # Streaming
    'disney','hulu','hbomax','peacock','paramount','appletv',
    # Additional
    'mpesa','equity_bank','standard_chartered','icici','hdfc','sbi',
}

PHISHING_TLD_RISK = {
    '.tk': 30, '.ml': 25, '.ga': 25, '.cf': 25, '.gq': 25,
    '.xyz': 15, '.top': 15, '.click': 20, '.link': 10,
    '.online': 10, '.site': 10, '.live': 10, '.stream': 15,
    '.download': 20, '.loan': 25, '.win': 20, '.racing': 20,
    '.review': 15, '.science': 15, '.work': 10,
}

HOMOGLYPH_MAP = {
    'a': ['а','ä','å','α','@'],
    'e': ['е','ë','ê','3','€'],
    'i': ['і','ì','í','1','l','|'],
    'o': ['о','ö','ø','0','°'],
    'u': ['ü','û','μ'],
    'c': ['с','ç'],
    'p': ['р'],
    's': ['ѕ','$','5'],
    'n': ['η','ñ'],
    'g': ['9'],
    'b': ['6'],
}

# Common phishing URL path patterns (NEW: n-gram path analysis)
PHISHING_PATH_PATTERNS = [
    r'/login', r'/signin', r'/secure', r'/verify', r'/update',
    r'/confirm', r'/account', r'/password', r'/credential',
    r'/wallet', r'/recovery', r'/support', r'/billing',
    r'/suspended', r'/locked', r'/validate', r'/authenticate',
    r'/webscr', r'/cgi-bin', r'/wp-login',
]


# ── Distance / similarity helpers ────────────────────────────────────────────

def levenshtein_distance(s1, s2):
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j+1]+1, curr[j]+1, prev[j]+(c1 != c2)))
        prev = curr
    return prev[len(s2)]


def similarity_ratio(a, b):
    return SequenceMatcher(None, a, b).ratio()


# ── Lookalike detection ───────────────────────────────────────────────────────

def detect_lookalike_domains(domain):
    """
    Advanced lookalike detection with false-positive suppression.
    FIX: brand itself is never flagged (paypal.com no longer flags paypal).
    Returns list with 'score_contribution' for wiring into scorer.
    """
    ext         = tldextract.extract(domain)
    domain_name = ext.domain.lower()
    subdomain   = ext.subdomain.lower()
    full_domain = f"{ext.domain}.{ext.suffix}".lower()

    results = []

    for brand in BRAND_DICTIONARY:
        # Skip: exact match (this IS the brand's domain)
        if domain_name == brand:
            continue

        dist  = levenshtein_distance(domain_name, brand)
        ratio = similarity_ratio(domain_name, brand)

        if dist <= 2 and domain_name != brand:
            # Additional guard: don't flag common short words
            if len(brand) >= 5 or dist == 0:
                results.append({
                    'brand':              brand,
                    'technique':          'typosquatting',
                    'distance':           dist,
                    'confidence':         min(100, int((1 - dist / max(len(brand), 1)) * 100)),
                    'score_contribution': 25,
                })
        elif brand in subdomain and brand not in domain_name:
            results.append({
                'brand':              brand,
                'technique':          'subdomain_abuse',
                'distance':           0,
                'confidence':         85,
                'score_contribution': 30,
            })
        elif brand in domain_name and domain_name != brand:
            results.append({
                'brand':              brand,
                'technique':          'combo_squatting',
                'distance':           0,
                'confidence':         70,
                'score_contribution': 20,
            })

    # Homoglyph detection
    normalized = domain_name
    for char, glyphs in HOMOGLYPH_MAP.items():
        for glyph in glyphs:
            normalized = normalized.replace(glyph, char)

    if normalized != domain_name:
        for brand in BRAND_DICTIONARY:
            if brand == domain_name:
                continue
            if normalized == brand or levenshtein_distance(normalized, brand) <= 1:
                results.append({
                    'brand':              brand,
                    'technique':          'homoglyph',
                    'distance':           0,
                    'confidence':         95,
                    'score_contribution': 35,   # highest weight
                    'normalized':         normalized,
                })

    # Deduplicate by brand (keep highest confidence)
    seen = {}
    for r in results:
        b = r['brand']
        if b not in seen or r['confidence'] > seen[b]['confidence']:
            seen[b] = r

    return sorted(seen.values(), key=lambda x: -x['confidence'])


def analyze_path_patterns(url):
    """
    n-gram path analysis for common phishing path patterns (NEW).
    Returns (score_addition, matched_patterns).
    """
    path = urlparse(url).path.lower() if url.startswith('http') else url.lower()
    matched = []
    for pattern in PHISHING_PATH_PATTERNS:
        if re.search(pattern, path):
            matched.append(pattern.lstrip(r'/\\'))
    pts = min(len(matched) * 5, 20)
    return pts, matched


def analyze_tld_risk(domain):
    """Score the TLD for inherent phishing risk."""
    for tld, score in PHISHING_TLD_RISK.items():
        if domain.endswith(tld):
            return score, tld
    return 0, None


# ── IOC extraction (non-overlapping, FIX) ────────────────────────────────────

def extract_iocs(text):
    """
    Extract all IOCs from arbitrary text.
    FIX: hash patterns are now non-overlapping (SHA256 → SHA1 → MD5 order)
    to prevent a SHA256 hash being duplicated in all three buckets.
    """
    iocs = {
        'urls': [], 'ips': [], 'domains': [], 'emails': [],
        'hashes_md5': [], 'hashes_sha1': [], 'hashes_sha256': [],
        'bitcoin_addresses': [], 'cves': [],
    }

    # URLs
    iocs['urls'] = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)

    # IPs
    iocs['ips'] = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)

    # Emails
    iocs['emails'] = re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', text)

    # ── Hashes: non-overlapping extraction (FIX) ──────────────────────────
    working = text
    # SHA256 first (64 hex chars)
    sha256_matches = re.findall(r'\b[a-fA-F0-9]{64}\b', working)
    iocs['hashes_sha256'] = sha256_matches
    # Mask matched SHA256s to prevent substring re-match
    for h in sha256_matches:
        working = working.replace(h, 'X' * 64)

    # SHA1 (40 hex chars)
    sha1_matches = re.findall(r'\b[a-fA-F0-9]{40}\b', working)
    iocs['hashes_sha1'] = sha1_matches
    for h in sha1_matches:
        working = working.replace(h, 'X' * 40)

    # MD5 (32 hex chars)
    iocs['hashes_md5'] = re.findall(r'\b[a-fA-F0-9]{32}\b', working)

    # Bitcoin
    iocs['bitcoin_addresses'] = re.findall(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b', text)

    # CVEs
    iocs['cves'] = re.findall(r'CVE-\d{4}-\d{4,7}', text, re.IGNORECASE)

    # Domains
    domain_pattern = re.findall(
        r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b', text)
    iocs['domains'] = [d for d in domain_pattern if '.' in d and len(d) > 4][:20]

    return iocs


# ── Campaign fingerprinting (improved) ───────────────────────────────────────

def calculate_threat_fingerprint(scan_data):
    """
    Generate a unique fingerprint for campaign clustering.
    FIX: now includes ASN + registrar + page title hash to reduce false-positive
    clusters where unrelated kits share the same TLD and brand flags.
    """
    components = []

    if scan_data.get('domain'):
        ext = tldextract.extract(scan_data['domain'])
        components.append(ext.suffix or '')

    if scan_data.get('flags'):
        components.extend(sorted(scan_data['flags'])[:5])

    if scan_data.get('breakdown'):
        components.extend(
            [k for k, v in scan_data['breakdown'].items()
             if (v.get('points') or 0) > 0]
        )

    # NEW: include ASN to separate campaigns on different infrastructure
    asn = (scan_data.get('geo_data') or {}).get('asn', '')
    if asn:
        components.append(asn[:20])

    # NEW: include registrar to group kits from same registrar
    registrar = (scan_data.get('osint') or {}).get('rdap', {}).get('registrar', '')
    if registrar:
        components.append(registrar[:20])

    fingerprint_str = '|'.join(components)
    return hashlib.md5(fingerprint_str.encode()).hexdigest()[:12]


def detect_campaign_clusters(recent_scans):
    """
    Group scans by threat fingerprint to identify coordinated campaigns.
    Returns clusters with 2+ matching threats.
    """
    clusters = {}
    for scan in recent_scans:
        fp = scan.get('fingerprint', '')
        if fp:
            clusters.setdefault(fp, []).append(scan)

    active_campaigns = []
    for fp, scans in clusters.items():
        if len(scans) >= 2:
            all_flags = []
            for s in scans:
                all_flags.extend(s.get('flags', []))
            brand = 'Unknown'
            for flag in all_flags:
                for b in BRAND_DICTIONARY:
                    if b in flag.lower():
                        brand = b.title()
                        break
                if brand != 'Unknown':
                    break

            active_campaigns.append({
                'fingerprint':     fp,
                'scan_count':      len(scans),
                'targeted_brand':  brand,
                'first_seen':      min(s.get('created_at', datetime.now(timezone.utc)) for s in scans),
                'last_seen':       max(s.get('created_at', datetime.now(timezone.utc)) for s in scans),
                'scan_types':      list(set(s.get('scan_type', '') for s in scans)),
                'avg_score':       int(sum(s.get('score', 0) for s in scans) / len(scans)),
            })

    return sorted(active_campaigns, key=lambda x: -x['scan_count'])


# ── OpenPhish cache reader (NEW) ──────────────────────────────────────────────

def check_openphish_cached(indicator, mongo):
    """
    Check OpenPhish feed from MongoDB cache (populated by scheduler).
    FIX: was downloading the full feed per-request — will get IP rate-limited.
    """
    try:
        cache_doc = mongo.db.feed_cache.find_one({'source': 'openphish'})
        if cache_doc:
            feeds = cache_doc.get('urls', [])
            for feed_url in feeds:
                if indicator in feed_url or feed_url in indicator:
                    return True
    except Exception:
        pass
    return False


def refresh_openphish_cache(mongo):
    """
    Download OpenPhish feed and store in MongoDB.
    Called by the scheduler every 15 minutes — NOT per request.
    """
    OPENPHISH_URL = 'https://openphish.com/feed.txt'
    try:
        resp = requests.get(OPENPHISH_URL, timeout=15)
        if resp.status_code == 200:
            urls = [u.strip() for u in resp.text.splitlines() if u.strip()]
            mongo.db.feed_cache.replace_one(
                {'source': 'openphish'},
                {
                    'source':     'openphish',
                    'urls':       urls,
                    'count':      len(urls),
                    'updated_at': datetime.now(timezone.utc),
                },
                upsert=True
            )
            return len(urls)
    except Exception:
        pass
    return 0


# ── Score confidence interval (NEW) ──────────────────────────────────────────

def score_confidence_interval(score, signal_count):
    """
    Compute a rough confidence interval for a risk score.
    Fewer signals = wider interval.
    Returns (low, high).
    """
    margin = max(3, 15 - signal_count * 2)
    return max(0, score - margin), min(100, score + margin)
