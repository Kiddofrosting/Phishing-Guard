"""
Intelligence routes — UPGRADED
Changes:
  - /osint endpoint now passes app config keys to full_osint_enrichment()
  - /network-graph/data now returns extended stats (ip_nodes, brand_nodes, etc.)
  - /network-graph/data response includes cache TTL hint header
  - score_result() now receives domain + osint_data + config for full signal use
  - Cache invalidation endpoint added for admin use
"""
import json
from flask import Blueprint, render_template, request, jsonify, current_app
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user, role_required, log_audit
from engine.osint_engine import full_osint_enrichment, check_threatfox, check_malwarebazaar_hash
from engine.threat_intel import (
    detect_lookalike_domains, extract_iocs,
    calculate_threat_fingerprint, detect_campaign_clusters, analyze_tld_risk,
    analyze_path_patterns,
)
from engine.network_map import build_network_graph, get_geo_threat_map, invalidate_graph_cache

intelligence_bp = Blueprint('intelligence', __name__)


def _app_config():
    """Return a config dict safe to pass to engine functions."""
    return {
        'PHISHTANK_API_KEY': current_app.config.get('PHISHTANK_API_KEY', ''),
        'ABUSEIPDB_API_KEY': current_app.config.get('ABUSEIPDB_API_KEY', ''),
        'URLSCAN_API_KEY':   current_app.config.get('URLSCAN_API_KEY', ''),
    }


@intelligence_bp.route('/')
@role_required('super_admin', 'security_analyst')
def index():
    user        = get_current_user()
    notif_count = mongo.db.notifications.count_documents(
        {'user_id': str(user['_id']), 'read': False})

    recent = list(mongo.db.scans.find(
        {'score': {'$gt': 50}},
        {'fingerprint': 1, 'flags': 1, 'scan_type': 1, 'score': 1, 'created_at': 1}
    ).sort('created_at', -1).limit(500))
    campaigns = detect_campaign_clusters(recent)

    brand_pipeline = [
        {'$match': {'score': {'$gt': 50}}},
        {'$unwind': '$flags'},
        {'$group': {'_id': '$flags', 'count': {'$sum': 1}}},
        {'$sort': {'count': -1}},
        {'$limit': 8}
    ]
    top_flags = list(mongo.db.scans.aggregate(brand_pipeline))
    geo_data  = get_geo_threat_map(mongo)

    return render_template('intelligence/index.html',
        user=user, notif_count=notif_count,
        campaigns=campaigns, top_flags=top_flags,
        geo_data=json.dumps(geo_data)
    )


@intelligence_bp.route('/osint', methods=['POST'])
@role_required('super_admin', 'security_analyst')
def osint_lookup():
    user   = get_current_user()
    target = request.form.get('target', '').strip()
    if not target:
        return jsonify({'error': 'Target is required'}), 400

    log_audit(user['_id'], 'OSINT_LOOKUP', target=target[:200])

    # Pass API keys from app config (UPGRADED)
    result = full_osint_enrichment(target, config=_app_config())

    domain    = result.get('domain', target)
    lookalikes = detect_lookalike_domains(domain)
    result['lookalikes'] = lookalikes

    tld_score, tld = analyze_tld_risk(domain)
    result['tld_risk'] = {'score': tld_score, 'tld': tld}

    # Path pattern analysis (NEW)
    path_pts, path_matches = analyze_path_patterns(target)
    result['path_analysis'] = {'score': path_pts, 'matched': path_matches}

    result['threatfox'] = check_threatfox(target)

    scan_id = request.form.get('scan_id')
    if scan_id:
        try:
            mongo.db.scans.update_one(
                {'_id': ObjectId(scan_id)},
                {'$set': {
                    'osint':       result,
                    'geo_data':    result.get('geo', {}),
                    'fingerprint': calculate_threat_fingerprint({
                        'domain':   domain,
                        'flags':    [],
                        'breakdown':{},
                        'geo_data': result.get('geo', {}),
                        'osint':    result,
                    })
                }}
            )
            # Invalidate graph cache so new geo/ASN data appears
            invalidate_graph_cache()
        except Exception:
            pass

    return jsonify(result)


@intelligence_bp.route('/ioc-extract', methods=['POST'])
@role_required('super_admin', 'security_analyst')
def ioc_extract():
    user = get_current_user()
    text = request.form.get('text', '').strip()
    if not text:
        return jsonify({'error': 'Text is required'}), 400

    iocs = extract_iocs(text)
    log_audit(user['_id'], 'IOC_EXTRACT')
    return jsonify(iocs)


@intelligence_bp.route('/network-graph')
@role_required('super_admin', 'security_analyst')
def network_graph():
    user        = get_current_user()
    notif_count = mongo.db.notifications.count_documents(
        {'user_id': str(user['_id']), 'read': False})
    return render_template('network/graph.html', user=user, notif_count=notif_count)


@intelligence_bp.route('/network-graph/data')
@role_required('super_admin', 'security_analyst')
def network_graph_data():
    days  = int(request.args.get('days', 30))
    graph = build_network_graph(mongo, days)
    resp  = jsonify(graph)
    resp.headers['Cache-Control'] = 'public, max-age=60'
    return resp


@intelligence_bp.route('/network-graph/invalidate-cache', methods=['POST'])
@role_required('super_admin')
def invalidate_network_cache():
    invalidate_graph_cache()
    return jsonify({'status': 'ok', 'message': 'Graph cache invalidated'})


@intelligence_bp.route('/geo-map/data')
@role_required('super_admin', 'security_analyst', 'auditor')
def geo_map_data():
    days = int(request.args.get('days', 30))
    data = get_geo_threat_map(mongo, days)
    return jsonify(data)


@intelligence_bp.route('/campaigns')
@role_required('super_admin', 'security_analyst')
def campaigns():
    user        = get_current_user()
    notif_count = mongo.db.notifications.count_documents(
        {'user_id': str(user['_id']), 'read': False})
    recent = list(mongo.db.scans.find(
        {'score': {'$gt': 50}},
        {'fingerprint': 1, 'flags': 1, 'scan_type': 1,
         'score': 1, 'created_at': 1, 'input': 1}
    ).sort('created_at', -1).limit(1000))
    campaign_list = detect_campaign_clusters(recent)
    return render_template('intelligence/campaigns.html',
        user=user, notif_count=notif_count, campaigns=campaign_list)


@intelligence_bp.route('/hash-lookup', methods=['POST'])
@role_required('super_admin', 'security_analyst')
def hash_lookup():
    user      = get_current_user()
    file_hash = request.form.get('hash', '').strip()
    if not file_hash:
        return jsonify({'error': 'Hash is required'}), 400
    result = check_malwarebazaar_hash(file_hash)
    log_audit(user['_id'], 'HASH_LOOKUP', target=file_hash[:70])
    return jsonify(result)
