"""
Scorer — UPGRADED
Fixes applied:
  1. OpenPhish check now reads from MongoDB cache (not per-request download).
  2. PhishTank integration active — reads PHISHTANK_API_KEY from config.
  3. Homoglyph detection now wired into final score (+35 pts).
  4. Score thresholds read from MongoDB settings (configurable per-tenant)
     with hardcoded fallback defaults (30/60/85).
  5. Confidence interval included in output.
  6. AbuseIPDB score wired in from OSINT enrichment data.
"""

import requests
from extensions import mongo
from datetime import datetime, timezone
from engine.threat_intel import (
    check_openphish_cached,
    detect_lookalike_domains,
    score_confidence_interval,
)


PHISHTANK_URL = 'https://checkurl.phishtank.com/checkurl/'

# Hardcoded fallback thresholds
DEFAULT_THRESHOLDS = {'safe': 30, 'suspicious': 60, 'dangerous': 85}


def _get_thresholds():
    """
    Read score thresholds from MongoDB settings (configurable per-tenant).
    Falls back to defaults if not configured.
    """
    try:
        doc = mongo.db.settings.find_one({'key': 'score_thresholds'})
        if doc and doc.get('value'):
            return doc['value']
    except Exception:
        pass
    return DEFAULT_THRESHOLDS


def get_label(score, thresholds=None):
    if thresholds is None:
        thresholds = _get_thresholds()
    if score <= thresholds.get('safe', 30):
        return {'label': 'SAFE',              'color': 'success',     'icon': 'shield-check',        'class': 'safe'}
    elif score <= thresholds.get('suspicious', 60):
        return {'label': 'SUSPICIOUS',        'color': 'warning',     'icon': 'exclamation-triangle', 'class': 'suspicious'}
    elif score <= thresholds.get('dangerous', 85):
        return {'label': 'DANGEROUS',         'color': 'danger',      'icon': 'x-circle',             'class': 'dangerous'}
    else:
        return {'label': 'CONFIRMED PHISHING','color': 'dark-danger', 'icon': 'skull',                'class': 'phishing'}


def check_blacklist(indicator):
    """Check internal MongoDB blacklist."""
    try:
        entry = mongo.db.threats.find_one({
            '$or': [
                {'indicator': indicator},
                {'indicator': {'$regex': indicator.replace('.', r'\.'), '$options': 'i'}}
            ]
        })
        if entry:
            return True, entry.get('source', 'Internal Blacklist'), entry.get('severity', 'high')
    except Exception:
        pass
    return False, None, None


def check_phishtank(url, api_key=''):
    """
    Check against PhishTank (FIX: api_key now passed from config — was always empty).
    """
    if not api_key:
        return False
    try:
        data = {'url': url, 'format': 'json', 'app_key': api_key}
        resp = requests.post(PHISHTANK_URL, data=data, timeout=10,
                             headers={'User-Agent': 'PhishGuard/1.0'})
        if resp.status_code == 200:
            result = resp.json()
            return (result.get('results', {}).get('in_database', False) and
                    result.get('results', {}).get('valid', False))
    except Exception:
        pass
    return False


def score_result(raw_score, scan_type, indicator=None,
                 domain=None, osint_data=None, config=None):
    """
    Final scoring with all enrichment signals wired in.

    New signals vs original:
      - OpenPhish from cache (not live download)
      - PhishTank with actual API key
      - Homoglyph detection → +35 if found
      - AbuseIPDB IP score → up to +20 if high abuse confidence
      - Confidence interval in output
    """
    if config is None:
        config = {}

    final_score      = raw_score
    blacklisted      = False
    blacklist_source = None
    extra_flags      = []

    if indicator:
        # Internal blacklist
        bl, source, severity = check_blacklist(indicator)
        if bl:
            final_score      = 100
            blacklisted      = True
            blacklist_source = source

        # OpenPhish (from cache — FIX)
        if scan_type == 'url' and not blacklisted:
            if check_openphish_cached(indicator, mongo):
                final_score      = 100
                blacklisted      = True
                blacklist_source = 'OpenPhish'

        # PhishTank (now active — FIX)
        if scan_type == 'url' and not blacklisted:
            pt_key = config.get('PHISHTANK_API_KEY', '')
            if pt_key and check_phishtank(indicator, pt_key):
                final_score      = 100
                blacklisted      = True
                blacklist_source = 'PhishTank'

    # Homoglyph detection → score contribution (FIX: was never wired to scorer)
    if domain and not blacklisted:
        lookalikes = detect_lookalike_domains(domain)
        for match in lookalikes:
            if match.get('technique') == 'homoglyph':
                contribution = match.get('score_contribution', 35)
                final_score  = min(100, final_score + contribution)
                extra_flags.append(
                    f"Homoglyph attack targeting {match['brand'].title()} detected"
                )
                break   # one homoglyph addition is enough

    # AbuseIPDB signal (FIX: now wired in from OSINT)
    if osint_data and not blacklisted:
        abuse = (osint_data.get('abuseipdb') or {})
        if abuse.get('checked') and abuse.get('abuse_score', 0) > 50:
            addition     = min(20, abuse['abuse_score'] // 5)
            final_score  = min(100, final_score + addition)
            extra_flags.append(
                f"IP AbuseIPDB score: {abuse['abuse_score']}%"
            )

    final_score  = min(final_score, 100)
    thresholds   = _get_thresholds()
    label_info   = get_label(final_score, thresholds)
    signal_count = bin(raw_score).count('1')   # rough proxy for signal richness
    conf_low, conf_high = score_confidence_interval(final_score, signal_count)

    return {
        'score':               final_score,
        'raw_score':           raw_score,
        'confidence_low':      conf_low,
        'confidence_high':     conf_high,
        'blacklisted':         blacklisted,
        'blacklist_source':    blacklist_source,
        'extra_flags':         extra_flags,
        'thresholds_used':     thresholds,
        **label_info
    }


def add_to_blacklist(indicator, indicator_type, source, severity, added_by):
    """Add confirmed threat to internal blacklist."""
    existing = mongo.db.threats.find_one({'indicator': indicator})
    if not existing:
        mongo.db.threats.insert_one({
            'indicator':  indicator,
            'type':       indicator_type,
            'source':     source,
            'severity':   severity,
            'added_by':   str(added_by),
            'active':     True,
            'created_at': datetime.now(timezone.utc)
        })
        return True
    return False
