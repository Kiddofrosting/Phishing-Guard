"""
Live feed routes — Server-Sent Events for real-time threat streaming,
live scan counter, and WebSocket-style polling endpoints.
"""
import json
import time
from flask import Blueprint, Response, jsonify, stream_with_context
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user, role_required

live_bp = Blueprint('live', __name__)


@live_bp.route('/stream')
@role_required('super_admin', 'security_analyst', 'auditor')
def stream():
    """Server-Sent Events — pushes new high-threat scans in real time"""
    user = get_current_user()

    def generate():
        last_id = None
        # Find the latest scan id to start from
        latest = mongo.db.scans.find_one({}, sort=[('_id', -1)])
        if latest:
            last_id = latest['_id']

        yield f"data: {json.dumps({'type': 'connected', 'message': 'PhishGuard Live Feed Active'})}\n\n"

        for _ in range(120):  # stream for up to 2 min per connection
            time.sleep(2)
            query = {'score': {'$gt': 50}}
            if last_id:
                query['_id'] = {'$gt': last_id}

            new_scans = list(mongo.db.scans.find(query).sort('_id', 1).limit(5))
            for scan in new_scans:
                last_id = scan['_id']
                u = mongo.db.users.find_one({'_id': ObjectId(scan.get('user_id',''))}, {'name': 1})
                payload = {
                    'type': 'threat',
                    'id': str(scan['_id']),
                    'scan_type': scan.get('scan_type', 'url'),
                    'score': scan.get('score', 0),
                    'label': scan.get('label', ''),
                    'input': str(scan.get('input', ''))[:80],
                    'analyst': u['name'] if u else 'Unknown',
                    'timestamp': scan['created_at'].isoformat() if scan.get('created_at') else '',
                    'flags': scan.get('flags', [])[:3],
                    'country': scan.get('geo_data', {}).get('country', ''),
                    'country_code': scan.get('geo_data', {}).get('country_code', ''),
                }
                yield f"data: {json.dumps(payload)}\n\n"

            # Heartbeat
            yield f"data: {json.dumps({'type': 'heartbeat', 'ts': time.time()})}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@live_bp.route('/stats')
@login_required
def live_stats():
    """Polling endpoint for live dashboard counters"""
    now = datetime.now(timezone.utc)
    today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    last_hour = now - timedelta(hours=1)
    last_5min = now - timedelta(minutes=5)

    stats = {
        'total_scans': mongo.db.scans.count_documents({}),
        'threats_today': mongo.db.scans.count_documents({
            'created_at': {'$gte': today_start},
            'score': {'$gt': 60}
        }),
        'scans_last_hour': mongo.db.scans.count_documents({'created_at': {'$gte': last_hour}}),
        'scans_last_5min': mongo.db.scans.count_documents({'created_at': {'$gte': last_5min}}),
        'blacklist_count': mongo.db.threats.count_documents({'active': True}),
        'active_users': mongo.db.users.count_documents({'active': True}),
        'confirmed_phishing': mongo.db.scans.count_documents({'label': 'CONFIRMED PHISHING'}),
        'timestamp': now.isoformat(),
    }

    # Latest threat
    latest = mongo.db.scans.find_one(
        {'score': {'$gt': 60}},
        sort=[('created_at', -1)]
    )
    if latest:
        stats['latest_threat'] = {
            'id': str(latest['_id']),
            'input': str(latest.get('input', ''))[:60],
            'score': latest.get('score', 0),
            'label': latest.get('label', ''),
            'scan_type': latest.get('scan_type', ''),
            'time': latest['created_at'].strftime('%H:%M:%S') if latest.get('created_at') else '',
        }

    return jsonify(stats)


@live_bp.route('/recent-threats')
@role_required('super_admin', 'security_analyst', 'auditor')
def recent_threats():
    """Last 20 high-threat scans for live feed widget"""
    scans = list(mongo.db.scans.find(
        {'score': {'$gt': 50}},
        {'input': 1, 'score': 1, 'label': 1, 'scan_type': 1,
         'created_at': 1, 'flags': 1, 'geo_data': 1, 'user_id': 1}
    ).sort('created_at', -1).limit(20))

    results = []
    for s in scans:
        u = mongo.db.users.find_one({'_id': ObjectId(s.get('user_id', ''))}, {'name': 1}) if s.get('user_id') else None
        results.append({
            'id': str(s['_id']),
            'input': str(s.get('input', ''))[:70],
            'score': s.get('score', 0),
            'label': s.get('label', ''),
            'scan_type': s.get('scan_type', ''),
            'analyst': u['name'] if u else 'System',
            'country': s.get('geo_data', {}).get('country', ''),
            'country_code': s.get('geo_data', {}).get('country_code', ''),
            'flags': s.get('flags', [])[:2],
            'time': s['created_at'].strftime('%H:%M:%S') if s.get('created_at') else '',
        })

    return jsonify(results)


@live_bp.route('/geo-map')
@login_required
def geo_map():
    days = int(request.args.get('days', 30))
    from engine.network_map import get_geo_threat_map
    data = get_geo_threat_map(mongo, days)
    return jsonify(data)
