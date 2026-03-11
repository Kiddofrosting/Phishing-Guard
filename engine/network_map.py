"""
Network Map Engine — UPGRADED
Fixes applied:
  1. get_or_create_node() no longer inflates count on every call.
  2. Explicit IP nodes added between scan and country/ASN nodes.
  3. Hard 200-scan limit replaced with aggregation-based approach (cap 500, sort by score).
  4. In-process TTL cache (60s) prevents repeated heavy DB queries.
  5. Edge link_count tracks how many paths share the same edge.
  6. Extended graph stats: ip_nodes, brand_nodes, asn_nodes, analyst_nodes.
"""

import time
import threading
from datetime import datetime, timezone, timedelta
from bson import ObjectId

# ── In-process TTL cache ─────────────────────────────────────────────────────
_cache_lock  = threading.Lock()
_graph_cache = {}
_GRAPH_TTL   = 60  # seconds


def _cache_get(key):
    with _cache_lock:
        entry = _graph_cache.get(key)
        if entry and (time.time() - entry[0]) < _GRAPH_TTL:
            return entry[1]
    return None


def _cache_set(key, data):
    with _cache_lock:
        _graph_cache[key] = (time.time(), data)


def invalidate_graph_cache():
    with _cache_lock:
        _graph_cache.clear()


# ── Graph helpers ────────────────────────────────────────────────────────────

def _new_graph():
    return {'nodes': {}, 'edges': [], 'edge_set': set()}


def _node(g, key, node_type, label, extra=None):
    """Create node once. Never inflate count on revisit."""
    if key not in g['nodes']:
        g['nodes'][key] = {
            'id':    key,
            'type':  node_type,
            'label': (label or key)[:30],
            'count': 1,
            **(extra or {})
        }
    return key


def _edge(g, src, tgt, etype):
    """Add deduplicated edge; increment link_count on duplicates."""
    key = f"{src}|{tgt}|{etype}"
    if key not in g['edge_set']:
        g['edge_set'].add(key)
        g['edges'].append({'source': src, 'target': tgt,
                           'type': etype, 'link_count': 1})
    else:
        for e in g['edges']:
            if e['source'] == src and e['target'] == tgt and e['type'] == etype:
                e['link_count'] = e.get('link_count', 1) + 1
                break


# ── Main builder ─────────────────────────────────────────────────────────────

def build_network_graph(mongo, time_window_days=30):
    """
    Build nodes + edges for D3 force-directed graph.
    Node types : scan, ip, analyst, campaign, country, brand, asn
    Edge types  : detected_by, resolves_to, hosted_in, uses_asn, part_of, targets
    """
    cache_key = f"graph_{time_window_days}"
    cached = _cache_get(cache_key)
    if cached:
        return cached

    g       = _new_graph()
    cutoff  = datetime.now(timezone.utc) - timedelta(days=time_window_days)

    threat_scans = list(
        mongo.db.scans.find(
            {'created_at': {'$gte': cutoff}, 'score': {'$gt': 40}},
            {'input': 1, 'scan_type': 1, 'score': 1, 'label': 1,
             'breakdown': 1, 'flags': 1, 'fingerprint': 1, 'user_id': 1,
             'geo_data': 1, 'osint': 1, 'created_at': 1}
        ).sort('score', -1).limit(500)
    )

    # Batch-fetch analyst names
    uid_set = {str(s.get('user_id', '')) for s in threat_scans if s.get('user_id')}
    analyst_map = {}
    if uid_set:
        try:
            oid_list = [ObjectId(u) for u in uid_set if u and u != 'unknown']
            for u in mongo.db.users.find({'_id': {'$in': oid_list}}, {'name': 1}):
                analyst_map[str(u['_id'])] = u.get('name', 'Unknown')
        except Exception:
            pass

    try:
        from engine.threat_intel import BRAND_DICTIONARY
    except Exception:
        BRAND_DICTIONARY = set()

    for scan in threat_scans:
        sid   = str(scan['_id'])
        stype = scan.get('scan_type', 'url')
        score = scan.get('score', 0)
        label = scan.get('label', 'SUSPICIOUS')
        inp   = scan.get('input', '')[:60]
        geo   = scan.get('geo_data') or {}
        osint_dat = scan.get('osint') or {}

        # Scan node
        scan_key = f"scan_{sid}"
        _node(g, scan_key, 'scan', inp,
              {'score': score, 'label': label, 'scan_type': stype, 'scan_id': sid})

        # Analyst node
        uid          = str(scan.get('user_id', 'unknown'))
        analyst_key  = f"analyst_{uid}"
        _node(g, analyst_key, 'analyst', analyst_map.get(uid, 'Unknown'))
        _edge(g, scan_key, analyst_key, 'detected_by')

        # ── IP nodes (NEW) ────────────────────────────────────────────────
        resolved_ips = (osint_dat.get('network') or {}).get('ips') or []
        if not resolved_ips and geo.get('ip'):
            resolved_ips = [geo['ip']]

        primary_ip = resolved_ips[0] if resolved_ips else None

        for ip_addr in resolved_ips[:4]:
            ip_key = f"ip_{ip_addr}"
            _node(g, ip_key, 'ip', ip_addr, {
                'is_hosting': geo.get('is_hosting', False) if ip_addr == primary_ip else False,
                'is_proxy':   geo.get('is_proxy',   False) if ip_addr == primary_ip else False,
                'isp':        geo.get('isp', '')           if ip_addr == primary_ip else '',
            })
            _edge(g, scan_key, ip_key, 'resolves_to')

            if ip_addr == primary_ip:
                # IP → Country
                if geo.get('country'):
                    cc          = geo.get('country_code', 'xx').lower()
                    country_key = f"country_{cc}"
                    _node(g, country_key, 'country', geo['country'],
                          {'country_code': cc, 'lat': geo.get('lat'), 'lon': geo.get('lon')})
                    _edge(g, ip_key, country_key, 'hosted_in')

                # IP → ASN
                if geo.get('asn'):
                    asn_raw = geo['asn']
                    asn_key = f"asn_{asn_raw.replace(' ','_')[:24]}"
                    _node(g, asn_key, 'asn',
                          geo.get('asn_name', asn_raw)[:25],
                          {'asn_raw': asn_raw})
                    _edge(g, ip_key, asn_key, 'uses_asn')

        # Campaign clustering
        fp = scan.get('fingerprint', '')
        if fp:
            camp_key = f"campaign_{fp}"
            _node(g, camp_key, 'campaign', f'Campaign {fp[:6]}', {'fingerprint': fp})
            _edge(g, scan_key, camp_key, 'part_of')

        # Brand targeting
        for flag in scan.get('flags', []):
            fl = flag.lower()
            for brand in BRAND_DICTIONARY:
                if brand in fl:
                    brand_key = f"brand_{brand}"
                    _node(g, brand_key, 'brand', brand.title())
                    _edge(g, scan_key, brand_key, 'targets')
                    break

    nodes_list = list(g['nodes'].values())
    edges_list = g['edges']

    result = {
        'nodes': nodes_list,
        'edges': edges_list,
        'stats': {
            'total_nodes':    len(nodes_list),
            'total_edges':    len(edges_list),
            'scan_nodes':     sum(1 for n in nodes_list if n['type'] == 'scan'),
            'ip_nodes':       sum(1 for n in nodes_list if n['type'] == 'ip'),
            'country_nodes':  sum(1 for n in nodes_list if n['type'] == 'country'),
            'campaign_nodes': sum(1 for n in nodes_list if n['type'] == 'campaign'),
            'brand_nodes':    sum(1 for n in nodes_list if n['type'] == 'brand'),
            'analyst_nodes':  sum(1 for n in nodes_list if n['type'] == 'analyst'),
            'asn_nodes':      sum(1 for n in nodes_list if n['type'] == 'asn'),
        }
    }

    _cache_set(cache_key, result)
    return result


def get_geo_threat_map(mongo, time_window_days=30):
    """Returns per-country threat counts for the choropleth world map."""
    cache_key = f"geomap_{time_window_days}"
    cached = _cache_get(cache_key)
    if cached:
        return cached

    cutoff = datetime.now(timezone.utc) - timedelta(days=time_window_days)
    pipeline = [
        {'$match': {'created_at': {'$gte': cutoff},
                    'geo_data.country_code': {'$exists': True}}},
        {'$group': {
            '_id':          '$geo_data.country_code',
            'country':      {'$first': '$geo_data.country'},
            'count':        {'$sum': 1},
            'avg_score':    {'$avg': '$score'},
            'threat_count': {'$sum': {'$cond': [{'$gt': ['$score', 60]}, 1, 0]}}
        }},
        {'$sort': {'count': -1}}
    ]
    data = [
        {
            'country_code': r['_id'].upper() if r['_id'] else 'XX',
            'country':      r.get('country', 'Unknown'),
            'count':        r['count'],
            'avg_score':    round(r.get('avg_score', 0), 1),
            'threat_count': r.get('threat_count', 0),
        }
        for r in mongo.db.scans.aggregate(pipeline) if r['_id']
    ]
    _cache_set(cache_key, data)
    return data
