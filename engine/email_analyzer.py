import email
import re
import dns.resolver
from email import policy
from email.parser import BytesParser, Parser
from bs4 import BeautifulSoup
from engine.url_analyzer import analyze_url

URGENCY_PATTERNS = [
    r'urgent', r'immediately', r'act now', r'expire[sd]?', r'within \d+ hours?',
    r'account.*suspend', r'verify.*immediately', r'click.*now', r'limited time',
    r'security alert', r'unauthorized access', r'confirm.*identity', r'update.*payment'
]

SPOOF_INDICATORS = [
    'noreply', 'no-reply', 'donotreply', 'do-not-reply', 'support', 'security',
    'alert', 'notification', 'billing', 'account', 'service', 'admin', 'help'
]

def check_spf(domain):
    try:
        answers = dns.resolver.resolve(domain, 'TXT')
        for rdata in answers:
            txt = str(rdata)
            if 'v=spf1' in txt:
                return {'exists': True, 'record': txt}
        return {'exists': False, 'record': None}
    except Exception:
        return {'exists': False, 'record': None}

def check_dkim(domain):
    selectors = ['default', 'google', 'mail', 'dkim', 'k1', 'selector1', 'selector2']
    for sel in selectors:
        try:
            dkim_domain = f'{sel}._domainkey.{domain}'
            answers = dns.resolver.resolve(dkim_domain, 'TXT')
            for rdata in answers:
                txt = str(rdata)
                if 'v=DKIM1' in txt:
                    return {'exists': True, 'selector': sel, 'record': txt}
        except Exception:
            continue
    return {'exists': False, 'selector': None, 'record': None}

def check_dmarc(domain):
    try:
        dmarc_domain = f'_dmarc.{domain}'
        answers = dns.resolver.resolve(dmarc_domain, 'TXT')
        for rdata in answers:
            txt = str(rdata)
            if 'v=DMARC1' in txt:
                policy_match = re.search(r'p=(\w+)', txt)
                pol = policy_match.group(1) if policy_match else 'none'
                return {'exists': True, 'policy': pol, 'record': txt}
    except Exception:
        pass
    return {'exists': False, 'policy': None, 'record': None}

def extract_links_from_html(html_content):
    soup = BeautifulSoup(html_content, 'html.parser')
    links = []
    for tag in soup.find_all('a', href=True):
        href = tag['href'].strip()
        if href.startswith(('http://', 'https://')):
            links.append({'url': href, 'text': tag.get_text(strip=True)})
    return links

def extract_email_parts(raw_email_text):
    try:
        msg = Parser(policy=policy.default).parsestr(raw_email_text)
    except Exception:
        return None, None, None, None, None, []

    from_header = msg.get('From', '')
    to_header = msg.get('To', '')
    subject = msg.get('Subject', '')
    reply_to = msg.get('Reply-To', '')
    received = msg.get_all('Received', [])

    body_text = ''
    body_html = ''

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    decoded = payload.decode(errors='replace')
                    if ctype == 'text/plain':
                        body_text += decoded
                    elif ctype == 'text/html':
                        body_html += decoded
            except Exception:
                pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                body_text = payload.decode(errors='replace')
        except Exception:
            body_text = str(msg.get_payload())

    return from_header, subject, reply_to, body_text, body_html, received

def extract_domain_from_address(address):
    match = re.search(r'@([\w.-]+)', address)
    return match.group(1) if match else None

def analyze_email(raw_email_text):
    score = 0
    flags = []
    breakdown = {}
    url_results = []

    from_header, subject, reply_to, body_text, body_html, received = extract_email_parts(raw_email_text)

    if not from_header:
        return {'score': 80, 'flags': ['Could not parse email'], 'breakdown': {}, 'url_results': []}

    # Extract sender domain
    from_domain = extract_domain_from_address(from_header)
    display_match = re.match(r'^"?([^"<]+)"?\s*<([^>]+)>', from_header)

    # Display name spoofing
    spoof_pts = 0
    if display_match:
        display_name = display_match.group(1).strip().lower()
        actual_email = display_match.group(2).strip().lower()
        actual_domain = extract_domain_from_address(actual_email) or ''
        for brand in ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'netflix', 'bank', 'chase']:
            if brand in display_name and brand not in actual_domain:
                spoof_pts = 25
                flags.append(f'Display name spoofing: claims to be {brand}')
                break
    breakdown['display_name_spoof'] = {'points': spoof_pts}
    score += spoof_pts

    # SPF check
    spf = check_spf(from_domain) if from_domain else {'exists': False}
    spf_pts = 0 if spf['exists'] else 10
    if not spf['exists']:
        flags.append('No SPF record found')
        score += spf_pts
    breakdown['spf'] = {**spf, 'points': spf_pts}

    # DKIM check
    dkim = check_dkim(from_domain) if from_domain else {'exists': False}
    dkim_pts = 0 if dkim['exists'] else 10
    if not dkim['exists']:
        flags.append('No DKIM record found')
        score += dkim_pts
    breakdown['dkim'] = {**dkim, 'points': dkim_pts}

    # DMARC check
    dmarc = check_dmarc(from_domain) if from_domain else {'exists': False}
    dmarc_pts = 0
    if not dmarc['exists']:
        dmarc_pts = 10
        score += dmarc_pts
        flags.append('No DMARC record')
    elif dmarc.get('policy') == 'none':
        dmarc_pts = 5
        score += dmarc_pts
        flags.append('DMARC policy set to none (weak)')
    breakdown['dmarc'] = {**dmarc, 'points': dmarc_pts}

    # Reply-To mismatch
    reply_pts = 0
    if reply_to and from_domain:
        reply_domain = extract_domain_from_address(reply_to)
        if reply_domain and reply_domain != from_domain:
            reply_pts = 15
            score += reply_pts
            flags.append(f'Reply-To domain mismatch ({reply_domain} vs {from_domain})')
    breakdown['reply_to_mismatch'] = {'reply_to': reply_to, 'points': reply_pts}

    # Urgency language in subject/body
    urgency_pts = 0
    combined_text = (subject or '') + ' ' + (body_text or '')
    urgency_found = []
    for pattern in URGENCY_PATTERNS:
        if re.search(pattern, combined_text, re.IGNORECASE):
            urgency_found.append(pattern)
    if urgency_found:
        urgency_pts = min(len(urgency_found) * 5, 20)
        score += urgency_pts
        flags.append(f'Urgency language detected ({len(urgency_found)} patterns)')
    breakdown['urgency_language'] = {'patterns_found': len(urgency_found), 'points': urgency_pts}

    # Extract and analyze links
    links = []
    if body_html:
        links = extract_links_from_html(body_html)
    else:
        url_pattern = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', body_text or '')
        links = [{'url': u, 'text': u} for u in url_pattern]

    link_pts = 0
    for link in links[:10]:  # Limit to 10 links
        result = analyze_url(link['url'])
        url_results.append({**result, 'link_text': link.get('text', '')})
        if result['score'] > 50:
            link_pts += 5

    link_pts = min(link_pts, 15)
    score += link_pts
    if link_pts > 0:
        flags.append(f'{len([r for r in url_results if r["score"] > 50])} suspicious links found in email')
    breakdown['embedded_links'] = {'total': len(links), 'suspicious': len([r for r in url_results if r['score'] > 50]), 'points': link_pts}

    score = min(score, 100)

    return {
        'from': from_header,
        'subject': subject,
        'from_domain': from_domain,
        'score': score,
        'flags': flags,
        'breakdown': breakdown,
        'url_results': url_results,
        'spf': spf,
        'dkim': dkim,
        'dmarc': dmarc
    }
