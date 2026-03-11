import re
from engine.url_analyzer import analyze_url, expand_short_url

SMISHING_PATTERNS = [
    r'you(?:\'ve)? won', r'winner', r'prize', r'gift card', r'free iphone',
    r'click (?:here|now|link)', r'verify your', r'account.*suspend', r'urgent',
    r'otp', r'one.time.password', r'bank.*alert', r'atm.*block', r'debit.*block',
    r'package.*deliver', r'delivery.*fail', r'parcel.*hold', r'customs.*fee',
    r'tax.*refund', r'gov.*grant', r'limited.*offer', r'expire[sd]?.*today',
    r'call.*now', r'respond.*immediately', r'security.*breach', r'unauthorized',
    r'confirm.*account', r'update.*info', r'kyc', r'aml', r'fraud.*alert',
    r'loan.*approved', r'credit.*approved', r'\$\d+.*reward'
]

SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'buff.ly',
    'short.link', 'rb.gy', 'cutt.ly', 'tiny.cc', 'is.gd', 'v.gd'
]

def extract_urls_from_sms(text):
    url_pattern = re.compile(
        r'https?://[^\s<>"{}|\\^`\[\]]+'
        r'|(?:www\.)[^\s<>"{}|\\^`\[\]]+'
        r'|(?:bit\.ly|tinyurl\.com|goo\.gl|t\.co|ow\.ly|rb\.gy|cutt\.ly|tiny\.cc|is\.gd)[^\s]*',
        re.IGNORECASE
    )
    urls = url_pattern.findall(text)
    normalized = []
    for url in urls:
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        normalized.append(url)
    return normalized

def analyze_sms(sms_text):
    score = 0
    flags = []
    breakdown = {}
    url_results = []

    if not sms_text or not sms_text.strip():
        return {'score': 0, 'flags': ['Empty SMS text'], 'breakdown': {}, 'url_results': []}

    text_lower = sms_text.lower()

    # Smishing keyword patterns
    matched_patterns = []
    for pattern in SMISHING_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            matched_patterns.append(pattern)

    smish_pts = min(len(matched_patterns) * 5, 30)
    score += smish_pts
    if matched_patterns:
        flags.append(f'Smishing patterns detected ({len(matched_patterns)} matches)')
    breakdown['smishing_patterns'] = {'count': len(matched_patterns), 'patterns': matched_patterns[:5], 'points': smish_pts}

    # URL extraction and analysis
    urls = extract_urls_from_sms(sms_text)
    url_pts = 0

    short_urls = [u for u in urls if any(s in u for s in SHORTENERS)]
    if short_urls:
        score += 10
        flags.append(f'{len(short_urls)} shortened URL(s) detected')
    breakdown['short_urls'] = {'count': len(short_urls), 'points': 10 if short_urls else 0}

    for url in urls[:5]:
        result = analyze_url(url)
        url_results.append(result)
        if result['score'] > 40:
            url_pts += 8

    url_pts = min(url_pts, 25)
    score += url_pts
    if url_pts > 0:
        flags.append(f'{len([r for r in url_results if r["score"] > 40])} suspicious URL(s) found')
    breakdown['url_analysis'] = {'total_urls': len(urls), 'suspicious': len([r for r in url_results if r['score'] > 40]), 'points': url_pts}

    # Sender number spoofing indicators (check if text mentions banking/gov)
    official_impersonation = []
    for entity in ['bank', 'government', 'police', 'irs', 'kra', 'nhif', 'nssf', 'safaricom', 'mpesa', 'equity', 'kcb']:
        if entity in text_lower:
            official_impersonation.append(entity)

    imp_pts = min(len(official_impersonation) * 5, 15)
    score += imp_pts
    if official_impersonation:
        flags.append(f'Impersonation of: {", ".join(official_impersonation)}')
    breakdown['impersonation'] = {'entities': official_impersonation, 'points': imp_pts}

    # Monetary incentives / threats
    money_pattern = re.search(r'(?:KES|USD|EUR|GBP|₹|₦|Ksh\.?|shilling|dollar)\s*[\d,]+|[\d,]+\s*(?:KES|USD|shilling)', sms_text, re.IGNORECASE)
    money_pts = 0
    if money_pattern:
        money_pts = 5
        score += money_pts
        flags.append('Monetary amount mentioned (possible bait)')
    breakdown['monetary_lure'] = {'detected': bool(money_pattern), 'points': money_pts}

    # Phone number in SMS asking to call back
    phone_pattern = re.findall(r'(?:\+?\d[\d\s\-]{8,}\d)', sms_text)
    phone_pts = 0
    if phone_pattern:
        phone_pts = 5
        score += phone_pts
        flags.append(f'{len(phone_pattern)} phone number(s) in SMS (vishing risk)')
    breakdown['phone_numbers'] = {'count': len(phone_pattern), 'numbers': phone_pattern, 'points': phone_pts}

    score = min(score, 100)

    return {
        'text': sms_text,
        'score': score,
        'flags': flags,
        'breakdown': breakdown,
        'url_results': url_results,
        'urls_found': urls
    }
