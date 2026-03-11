import re
import math
import socket
import ssl
import requests
import tldextract
import dns.resolver
from urllib.parse import urlparse, unquote
from datetime import datetime, timezone
import whois as python_whois

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'verification', 'account', 'secure', 'update',
    'confirm', 'banking', 'password', 'credential', 'wallet', 'paypal', 'amazon',
    'apple', 'microsoft', 'google', 'facebook', 'instagram', 'netflix', 'ebay',
    'urgent', 'suspended', 'locked', 'alert', 'warning', 'limited', 'expire',
    'click', 'free', 'winner', 'prize', 'congratulation', 'selected', 'reward'
]

BRAND_DOMAINS = {
    'paypal': 'paypal.com', 'amazon': 'amazon.com', 'apple': 'apple.com',
    'microsoft': 'microsoft.com', 'google': 'google.com', 'facebook': 'facebook.com',
    'netflix': 'netflix.com', 'ebay': 'ebay.com', 'instagram': 'instagram.com',
    'twitter': 'twitter.com', 'linkedin': 'linkedin.com', 'bankofamerica': 'bankofamerica.com',
    'chase': 'chase.com', 'wellsfargo': 'wellsfargo.com', 'citibank': 'citibank.com'
}

SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'buff.ly',
    'short.link', 'rb.gy', 'cutt.ly', 'tiny.cc', 'is.gd', 'v.gd'
]

def expand_short_url(url):
    try:
        resp = requests.head(url, allow_redirects=True, timeout=5)
        return resp.url
    except Exception:
        return url

def get_domain_age_days(domain):
    try:
        w = python_whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            delta = datetime.now(timezone.utc) - creation
            return delta.days
    except Exception:
        pass
    return None

def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            cert = s.getpeercert()
            return {'valid': True, 'cert': cert}
    except Exception:
        return {'valid': False, 'cert': None}

def get_redirect_chain(url):
    chain = []
    try:
        resp = requests.get(url, allow_redirects=True, timeout=8, stream=True)
        for r in resp.history:
            chain.append(r.url)
        chain.append(resp.url)
    except Exception:
        chain.append(url)
    return chain

def calculate_entropy(s):
    if not s:
        return 0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0
    for count in freq.values():
        p = count / len(s)
        entropy -= p * math.log2(p)
    return round(entropy, 2)

def check_typosquatting(domain):
    extracted = tldextract.extract(domain)
    domain_name = extracted.domain.lower()
    for brand, legit in BRAND_DOMAINS.items():
        legit_domain = legit.split('.')[0]
        if brand in domain_name and domain_name != legit_domain:
            return True, brand
        # Levenshtein distance check
        if levenshtein(domain_name, legit_domain) <= 2 and domain_name != legit_domain:
            return True, legit_domain
    return False, None

def levenshtein(s1, s2):
    if len(s1) < len(s2):
        return levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
        prev = curr
    return prev[len(s2)]

def check_dns(domain):
    try:
        dns.resolver.resolve(domain, 'A')
        return True
    except Exception:
        return False

def analyze_url(url):
    breakdown = {}
    score = 0
    flags = []

    # Normalize
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    parsed = urlparse(url)
    extracted = tldextract.extract(url)
    domain = extracted.registered_domain or parsed.netloc
    full_domain = parsed.netloc
    path = parsed.path
    query = parsed.query

    # Expand short URLs
    original_url = url
    is_shortened = any(s in full_domain for s in SHORTENERS)
    if is_shortened:
        url = expand_short_url(url)
        parsed = urlparse(url)
        extracted = tldextract.extract(url)
        domain = extracted.registered_domain or parsed.netloc
        flags.append('Short URL expanded')
        score += 10
    breakdown['short_url'] = {'is_shortened': is_shortened, 'expanded_to': url if is_shortened else None, 'points': 10 if is_shortened else 0}

    # HTTPS check
    has_https = original_url.startswith('https://') or url.startswith('https://')
    ssl_info = check_ssl(full_domain)
    if not has_https:
        score += 15
        flags.append('No HTTPS')
    elif not ssl_info['valid']:
        score += 10
        flags.append('Invalid SSL certificate')
    breakdown['ssl'] = {'https': has_https, 'valid_cert': ssl_info['valid'], 'points': 15 if not has_https else (10 if not ssl_info['valid'] else 0)}

    # Domain age
    age_days = get_domain_age_days(domain)
    age_pts = 0
    if age_days is None:
        age_pts = 15
        flags.append('Domain age unknown')
    elif age_days < 30:
        age_pts = 20
        flags.append(f'Very new domain ({age_days} days old)')
    elif age_days < 180:
        age_pts = 10
        flags.append(f'Recently registered domain ({age_days} days old)')
    elif age_days < 365:
        age_pts = 5
    score += age_pts
    breakdown['domain_age'] = {'days': age_days, 'points': age_pts}

    # Typosquatting
    is_typo, brand = check_typosquatting(domain)
    typo_pts = 20 if is_typo else 0
    if is_typo:
        score += typo_pts
        flags.append(f'Possible typosquatting of {brand}')
    breakdown['typosquatting'] = {'detected': is_typo, 'brand': brand, 'points': typo_pts}

    # Suspicious keywords
    url_lower = url.lower()
    found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]
    kw_pts = min(len(found_kw) * 3, 20)
    if found_kw:
        score += kw_pts
        flags.append(f'Suspicious keywords: {", ".join(found_kw[:5])}')
    breakdown['keywords'] = {'found': found_kw, 'points': kw_pts}

    # URL entropy (obfuscation indicator)
    entropy = calculate_entropy(url)
    entropy_pts = 0
    if entropy > 4.5:
        entropy_pts = 10
        score += entropy_pts
        flags.append(f'High URL entropy ({entropy}) - possible obfuscation')
    breakdown['entropy'] = {'value': entropy, 'points': entropy_pts}

    # URL length
    url_len = len(url)
    len_pts = 0
    if url_len > 100:
        len_pts = 5
        score += len_pts
        flags.append(f'Suspicious URL length ({url_len} chars)')
    elif url_len > 75:
        len_pts = 3
        score += len_pts
    breakdown['url_length'] = {'length': url_len, 'points': len_pts}

    # Redirect chain
    chain = get_redirect_chain(url)
    redirect_pts = 0
    if len(chain) > 3:
        redirect_pts = 10
        score += redirect_pts
        flags.append(f'Long redirect chain ({len(chain)} hops)')
    breakdown['redirects'] = {'chain': chain, 'count': len(chain), 'points': redirect_pts}

    # IP address as hostname
    ip_pattern = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
    using_ip = bool(ip_pattern.match(parsed.hostname or ''))
    if using_ip:
        score += 15
        flags.append('IP address used as hostname')
    breakdown['ip_hostname'] = {'detected': using_ip, 'points': 15 if using_ip else 0}

    # Multiple subdomains
    subdomain = extracted.subdomain
    sub_parts = [s for s in subdomain.split('.') if s] if subdomain else []
    sub_pts = 0
    if len(sub_parts) > 3:
        sub_pts = 10
        score += sub_pts
        flags.append(f'Excessive subdomains ({len(sub_parts)})')
    breakdown['subdomains'] = {'count': len(sub_parts), 'subdomain': subdomain, 'points': sub_pts}

    # DNS check
    dns_valid = check_dns(domain)
    breakdown['dns'] = {'resolves': dns_valid}

    score = min(score, 100)

    return {
        'url': original_url,
        'expanded_url': url,
        'domain': domain,
        'score': score,
        'flags': flags,
        'breakdown': breakdown,
        'dns_valid': dns_valid,
        'redirect_chain': chain
    }
