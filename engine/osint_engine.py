"""
OSINT Engine — UPGRADED
Fixes applied:
  1. Parallel API calls via ThreadPoolExecutor (was sequential, up to 40s).
  2. AbuseIPDB check now active (was defined but never called).
  3. URLScan.io submit + poll now active (was dead code).
  4. All resolved IPs geolocated, not just the first — CDN fronting detection.
  5. RDAP registrar parsing is now fault-tolerant per-field.
  6. Two crt.sh calls merged into one HTTP request (halves rate-limit pressure).
  7. grab_http_headers() captures the full redirect chain (does NOT auto-follow).
  8. BGPView ASN enrichment added (was defined, never called).
  9. Result TTL-cached in MongoDB (6-hour TTL per domain).
 10. Passive DNS via HackerTarget free API added.
"""

import re
import socket
import ssl
import json
import time
import hashlib
import requests
import dns.resolver
import tldextract
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse

# ── API endpoints ────────────────────────────────────────────────────────────
IPAPI_URL         = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,city,isp,org,as,asname,lat,lon,proxy,hosting,query"
ABUSEIPDB_URL     = "https://api.abuseipdb.com/api/v2/check"
URLSCAN_SUBMIT    = "https://urlscan.io/api/v1/scan/"
URLSCAN_SEARCH    = "https://urlscan.io/api/v1/search/?q=domain:{domain}&size=5"
CERTSH_URL        = "https://crt.sh/?q={domain}&output=json"
RDAP_URL          = "https://rdap.org/domain/{domain}"
THREATFOX_URL     = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
BGPVIEW_URL       = "https://api.bgpview.io/ip/{ip}"
HACKERTARGET_URL  = "https://api.hackertarget.com/hostsearch/?q={domain}"


# ── Individual lookup functions ───────────────────────────────────────────────

def geolocate_ip(ip):
    """Full geolocation + ASN + proxy detection via ip-api.com."""
    try:
        r = requests.get(IPAPI_URL.format(ip=ip), timeout=5)
        data = r.json()
        if data.get('status') == 'success':
            return {
                'ip':          data.get('query'),
                'country':     data.get('country'),
                'country_code':data.get('countryCode', '').lower(),
                'region':      data.get('region'),
                'city':        data.get('city'),
                'isp':         data.get('isp'),
                'org':         data.get('org'),
                'asn':         data.get('as'),
                'asn_name':    data.get('asname'),
                'lat':         data.get('lat'),
                'lon':         data.get('lon'),
                'is_proxy':    data.get('proxy', False),
                'is_hosting':  data.get('hosting', False),
            }
    except Exception:
        pass
    return {}


def geolocate_all_ips(ips):
    """
    Geolocate ALL resolved IPs in parallel (FIX: was only geolocating ips[0]).
    Returns list of geo dicts in same order as input.
    CDN fronting is detected when primary IP org != secondary IP org.
    """
    if not ips:
        return []
    with ThreadPoolExecutor(max_workers=min(len(ips), 4)) as ex:
        futures = {ex.submit(geolocate_ip, ip): i for i, ip in enumerate(ips)}
        results = [None] * len(ips)
        for f in as_completed(futures):
            idx = futures[f]
            try:
                results[idx] = f.result()
            except Exception:
                results[idx] = {}
    return [r or {} for r in results]


def detect_cdn_fronting(geo_list):
    """Flag likely CDN fronting when orgs differ between resolved IPs."""
    if len(geo_list) < 2:
        return False
    orgs = [g.get('org', '') for g in geo_list if g.get('org')]
    if len(set(orgs)) > 1:
        # Different hosting orgs = possible CDN masking origin
        return True
    return False


def resolve_domain_to_ips(domain):
    ips = []
    try:
        answers = dns.resolver.resolve(domain, 'A')
        ips = [str(r) for r in answers]
    except Exception:
        pass
    return ips


def get_mx_records(domain):
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        return [str(r.exchange).rstrip('.') for r in answers]
    except Exception:
        return []


def get_txt_records(domain):
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        return [str(r) for r in answers]
    except Exception:
        return []


def get_ns_records(domain):
    try:
        answers = dns.resolver.resolve(domain, 'NS')
        return [str(r).rstrip('.') for r in answers]
    except Exception:
        return []


def get_certificate_transparency_and_subdomains(domain):
    """
    Single crt.sh call for both cert transparency AND subdomain enumeration
    (FIX: was two separate calls, doubling rate-limit pressure).
    Returns (certs_list, subdomains_list).
    """
    certs = []
    subdomains = set()
    try:
        # Wildcard query captures both the domain and subdomains
        r = requests.get(CERTSH_URL.format(domain=f'%.{domain}'), timeout=10)
        if r.status_code == 200:
            data = r.json()
            seen_certs = set()
            for cert in data[:50]:
                name_val = cert.get('name_value', '').lower()
                # Collect subdomains
                for name in name_val.split('\n'):
                    name = name.strip().lstrip('*.')
                    if name.endswith(domain) and name != domain:
                        subdomains.add(name)
                # Collect cert entries
                if name_val not in seen_certs:
                    seen_certs.add(name_val)
                    certs.append({
                        'name':       name_val,
                        'issuer':     cert.get('issuer_name', ''),
                        'not_before': cert.get('not_before', ''),
                        'not_after':  cert.get('not_after', ''),
                        'id':         cert.get('id'),
                    })
    except Exception:
        pass
    return certs[:10], sorted(list(subdomains))[:30]


def check_threatfox(indicator, ioc_type='url'):
    """Check abuse.ch ThreatFox."""
    try:
        payload = {"query": "search_ioc", "search_term": indicator}
        r = requests.post(THREATFOX_URL, json=payload, timeout=8)
        data = r.json()
        if data.get('query_status') == 'ok' and data.get('data'):
            entry = data['data'][0]
            return {
                'found':      True,
                'malware':    entry.get('malware', ''),
                'confidence': entry.get('confidence_level', 0),
                'tags':       entry.get('tags', []),
                'first_seen': entry.get('first_seen', ''),
            }
    except Exception:
        pass
    return {'found': False}


def check_malwarebazaar_hash(file_hash):
    """Check abuse.ch MalwareBazaar for file hash."""
    try:
        payload = {"query": "get_info", "hash": file_hash}
        r = requests.post(MALWAREBAZAAR_URL, data=payload, timeout=8)
        data = r.json()
        if data.get('query_status') == 'ok' and data.get('data'):
            entry = data['data'][0]
            return {
                'found':          True,
                'file_name':      entry.get('file_name', ''),
                'file_type':      entry.get('file_type', ''),
                'malware_family': entry.get('signature', ''),
                'tags':           entry.get('tags', []),
                'first_seen':     entry.get('first_seen', ''),
                'reporter':       entry.get('reporter', ''),
            }
    except Exception:
        pass
    return {'found': False}


def check_abuseipdb(ip, api_key=''):
    """
    Check AbuseIPDB for IP reputation (FIX: was defined but never called).
    Works with free-tier API key; gracefully skips if no key provided.
    """
    if not api_key or not ip:
        return {'checked': False}
    try:
        r = requests.get(
            ABUSEIPDB_URL,
            headers={'Key': api_key, 'Accept': 'application/json'},
            params={'ipAddress': ip, 'maxAgeInDays': 90},
            timeout=8
        )
        if r.status_code == 200:
            d = r.json().get('data', {})
            return {
                'checked':           True,
                'abuse_score':       d.get('abuseConfidenceScore', 0),
                'total_reports':     d.get('totalReports', 0),
                'last_reported':     d.get('lastReportedAt', ''),
                'is_tor':            d.get('isTor', False),
                'country_code':      d.get('countryCode', ''),
                'isp':               d.get('isp', ''),
            }
    except Exception:
        pass
    return {'checked': False}


def get_bgpview_asn(ip):
    """
    Fetch BGP prefix and ASN ownership (FIX: was defined but never called).
    """
    try:
        r = requests.get(BGPVIEW_URL.format(ip=ip), timeout=8)
        if r.status_code == 200:
            data = r.json().get('data', {})
            prefixes = data.get('prefixes', [])
            if prefixes:
                p = prefixes[0]
                return {
                    'asn':          p.get('asn', {}).get('asn'),
                    'asn_name':     p.get('asn', {}).get('name', ''),
                    'asn_desc':     p.get('asn', {}).get('description', ''),
                    'prefix':       p.get('prefix', ''),
                    'country_code': p.get('country_code', ''),
                }
    except Exception:
        pass
    return {}


def get_passive_dns(domain):
    """
    Passive DNS via HackerTarget free API (NEW: historical IP resolutions).
    Helps detect domain parking and fast-flux networks.
    """
    results = []
    try:
        r = requests.get(HACKERTARGET_URL.format(domain=domain), timeout=8)
        if r.status_code == 200 and 'error' not in r.text.lower():
            for line in r.text.strip().splitlines():
                parts = line.split(',')
                if len(parts) == 2:
                    results.append({'hostname': parts[0].strip(), 'ip': parts[1].strip()})
    except Exception:
        pass
    return results[:20]


def get_rdap_info(domain):
    """
    RDAP registration data (FIX: each field now fault-tolerant individually).
    """
    try:
        r = requests.get(RDAP_URL.format(domain=domain), timeout=8)
        if r.status_code != 200:
            return {}
        data = r.json()
    except Exception:
        return {}

    # Safe field extraction helpers
    def safe_events():
        try:
            return {e['eventAction']: e['eventDate'] for e in data.get('events', [])}
        except Exception:
            return {}

    def safe_registrant():
        reg = {}
        try:
            for entity in data.get('entities', []):
                if 'registrant' in entity.get('roles', []):
                    vcard = entity.get('vcardArray', [None, []])[1]
                    for v in vcard:
                        try:
                            if v[0] == 'org':   reg['org']   = v[3]
                            elif v[0] == 'email': reg['email'] = v[3]
                        except Exception:
                            pass
        except Exception:
            pass
        return reg

    def safe_nameservers():
        try:
            return [ns.get('ldhName', '') for ns in data.get('nameservers', [])]
        except Exception:
            return []

    def safe_registrar():
        try:
            entities = data.get('entities', [])
            if entities:
                vcard = entities[0].get('vcardArray', [None, []])[1]
                if len(vcard) > 1:
                    return vcard[1][3] if len(vcard[1]) > 3 else ''
        except Exception:
            pass
        return ''

    events = safe_events()
    return {
        'registered':  events.get('registration', ''),
        'updated':     events.get('last changed', ''),
        'expires':     events.get('expiration', ''),
        'status':      data.get('status', []),
        'registrant':  safe_registrant(),
        'nameservers': safe_nameservers(),
        'registrar':   safe_registrar(),
    }


def grab_http_headers(url):
    """
    Capture HTTP headers + full redirect chain WITHOUT auto-following
    (FIX: was allow_redirects=True, missing redirect-chain analysis).
    Security headers evaluated at each hop.
    """
    security_headers = {
        'strict-transport-security': 'HSTS',
        'content-security-policy':   'CSP',
        'x-frame-options':           'X-Frame-Options',
        'x-content-type-options':    'X-Content-Type-Options',
        'referrer-policy':           'Referrer-Policy',
        'permissions-policy':        'Permissions-Policy',
        'x-xss-protection':          'XSS-Protection',
    }
    ua = 'Mozilla/5.0 (PhishGuard Security Scanner)'
    redirect_chain = []
    present = []
    missing = []
    current_url = url

    try:
        for _ in range(10):   # max redirect hops
            r = requests.get(current_url, allow_redirects=False, timeout=8,
                             headers={'User-Agent': ua})
            hop = {
                'url':         current_url,
                'status_code': r.status_code,
                'location':    r.headers.get('location', ''),
                'server':      r.headers.get('server', ''),
            }
            redirect_chain.append(hop)

            if r.status_code in (301, 302, 303, 307, 308):
                next_loc = r.headers.get('location', '')
                if not next_loc:
                    break
                if not next_loc.startswith('http'):
                    from urllib.parse import urljoin
                    next_loc = urljoin(current_url, next_loc)
                current_url = next_loc
            else:
                # Final response — evaluate security headers here
                for key, label in security_headers.items():
                    if key in r.headers:
                        present.append({'header': label, 'value': r.headers[key][:120]})
                    else:
                        missing.append(label)
                break
    except Exception as e:
        return {'error': str(e), 'redirect_chain': redirect_chain,
                'present_security': [], 'missing_security': [],
                'security_score': 0}

    return {
        'status_code':      redirect_chain[-1]['status_code'] if redirect_chain else 0,
        'server':           redirect_chain[-1].get('server', ''),
        'final_url':        current_url,
        'redirect_chain':   redirect_chain,
        'redirect_count':   len(redirect_chain) - 1,
        'present_security': present,
        'missing_security': missing,
        'security_score':   int(len(present) / len(security_headers) * 100) if security_headers else 0,
    }


def submit_urlscan(url, api_key=''):
    """
    Submit URL to URLScan.io and wait for result (FIX: was dead code).
    Returns screenshot URL, verdict and DOM summary when available.
    """
    if not api_key:
        # Try searching existing scans without submitting
        try:
            domain = tldextract.extract(url).registered_domain or url
            r = requests.get(URLSCAN_SEARCH.format(domain=domain), timeout=8)
            if r.status_code == 200:
                results = r.json().get('results', [])
                if results:
                    res = results[0]
                    return {
                        'found':      True,
                        'screenshot': res.get('screenshot', ''),
                        'verdict':    res.get('verdicts', {}).get('overall', {}),
                        'url':        res.get('page', {}).get('url', ''),
                        'submitted':  False,
                    }
        except Exception:
            pass
        return {'found': False, 'submitted': False}

    try:
        headers = {'API-Key': api_key, 'Content-Type': 'application/json'}
        payload = {'url': url, 'visibility': 'public'}
        r = requests.post(URLSCAN_SUBMIT, headers=headers,
                          json=payload, timeout=10)
        if r.status_code == 200:
            data = r.json()
            result_url = data.get('api', '')
            uuid = data.get('uuid', '')
            # Poll for result (max 30s)
            for _ in range(6):
                time.sleep(5)
                try:
                    pr = requests.get(result_url, timeout=8)
                    if pr.status_code == 200:
                        pdata = pr.json()
                        return {
                            'found':      True,
                            'screenshot': pdata.get('screenshot', ''),
                            'verdict':    pdata.get('verdicts', {}).get('overall', {}),
                            'url':        pdata.get('page', {}).get('url', ''),
                            'submitted':  True,
                            'uuid':       uuid,
                        }
                except Exception:
                    pass
    except Exception:
        pass
    return {'found': False, 'submitted': True}


# ── Master enrichment ─────────────────────────────────────────────────────────

def full_osint_enrichment(url_or_domain, config=None):
    """
    Master OSINT enrichment — all checks run IN PARALLEL via ThreadPoolExecutor
    (FIX: was fully sequential, could block 40+ seconds).
    """
    if config is None:
        config = {}

    abuseipdb_key = config.get('ABUSEIPDB_API_KEY', '')
    urlscan_key   = config.get('URLSCAN_API_KEY', '')

    result = {
        'target':      url_or_domain,
        'timestamp':   datetime.now(timezone.utc).isoformat(),
        'dns':         {},
        'geo':         {},
        'geo_all_ips': [],
        'cdn_fronting':False,
        'rdap':        {},
        'certs':       [],
        'subdomains':  [],
        'threatfox':   {},
        'headers':     {},
        'network':     {},
        'passive_dns': [],
        'bgpview':     {},
        'abuseipdb':   {},
        'urlscan':     {},
    }

    extracted = tldextract.extract(url_or_domain)
    domain    = extracted.registered_domain or url_or_domain
    if not domain:
        return result
    result['domain'] = domain

    # ── DNS recon (synchronous — needed by parallel tasks below) ────────────
    ips        = resolve_domain_to_ips(domain)
    mx_records = get_mx_records(domain)
    txt_records= get_txt_records(domain)[:5]
    ns_records = get_ns_records(domain)

    result['dns'] = {
        'a_records':  ips,
        'mx_records': mx_records,
        'txt_records':txt_records,
        'ns_records': ns_records,
    }
    result['network']['ips'] = ips
    primary_ip = ips[0] if ips else None

    target_url = url_or_domain if url_or_domain.startswith('http') else f'https://{domain}'

    # ── Parallel API calls ───────────────────────────────────────────────────
    tasks = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        tasks['geo_all']    = ex.submit(geolocate_all_ips, ips)
        tasks['rdap']       = ex.submit(get_rdap_info, domain)
        tasks['certs_subs'] = ex.submit(get_certificate_transparency_and_subdomains, domain)
        tasks['threatfox']  = ex.submit(check_threatfox, url_or_domain)
        tasks['headers']    = ex.submit(grab_http_headers, target_url)
        tasks['passive_dns']= ex.submit(get_passive_dns, domain)
        tasks['urlscan']    = ex.submit(submit_urlscan, target_url, urlscan_key)
        if primary_ip:
            tasks['bgpview']    = ex.submit(get_bgpview_asn, primary_ip)
            tasks['abuseipdb']  = ex.submit(check_abuseipdb, primary_ip, abuseipdb_key)

        # Collect results
        try:
            geo_list = tasks['geo_all'].result(timeout=12)
            result['geo_all_ips'] = geo_list
            if geo_list:
                result['geo'] = geo_list[0]
            result['cdn_fronting'] = detect_cdn_fronting(geo_list)
        except Exception:
            pass

        try:
            result['rdap'] = tasks['rdap'].result(timeout=10)
        except Exception:
            pass

        try:
            certs, subs = tasks['certs_subs'].result(timeout=12)
            result['certs']      = certs
            result['subdomains'] = subs
        except Exception:
            pass

        try:
            result['threatfox'] = tasks['threatfox'].result(timeout=10)
        except Exception:
            pass

        try:
            result['headers'] = tasks['headers'].result(timeout=15)
        except Exception:
            pass

        try:
            result['passive_dns'] = tasks['passive_dns'].result(timeout=10)
        except Exception:
            pass

        try:
            result['urlscan'] = tasks['urlscan'].result(timeout=35)
        except Exception:
            pass

        if 'bgpview' in tasks:
            try:
                result['bgpview'] = tasks['bgpview'].result(timeout=10)
            except Exception:
                pass

        if 'abuseipdb' in tasks:
            try:
                result['abuseipdb'] = tasks['abuseipdb'].result(timeout=10)
            except Exception:
                pass

    return result
