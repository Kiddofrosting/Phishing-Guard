from flask import Blueprint, render_template, request, redirect, url_for, flash
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user, role_required, log_audit

threats_bp = Blueprint('threats', __name__)

@threats_bp.route('/')
@login_required
def feed():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)

    q = {'score': {'$gt': 60}}
    if user.get('role') == 'employee':
        q['user_id'] = str(user['_id'])

    page     = int(request.args.get('page', 1))
    per_page = 25
    total    = mongo.db.scans.count_documents(q)
    scans_raw = list(mongo.db.scans.find(q).sort('created_at',-1).skip((page-1)*per_page).limit(per_page))

    scans = []
    for s in scans_raw:
        u = mongo.db.users.find_one({'_id': ObjectId(s.get('user_id',''))}, {'name':1}) if s.get('user_id') else None
        s['user_name'] = u['name'] if u else 'Unknown'
        scans.append(s)

    # Top analysts today
    pipeline = [
        {'$match': {'created_at': {'$gte': today}}},
        {'$group': {'_id': '$user_id', 'count': {'$sum': 1}}},
        {'$sort': {'count': -1}}, {'$limit': 5}
    ]
    analysts = []
    for a in mongo.db.scans.aggregate(pipeline):
        u = mongo.db.users.find_one({'_id': ObjectId(a['_id'])}, {'name':1,'role':1}) if a['_id'] else None
        if u:
            analysts.append({'name': u.get('name','?'), 'role': u.get('role',''), 'count': a['count']})

    # 24h hourly chart data
    hourly_data = []
    for h in range(24):
        start = now - timedelta(hours=24-h)
        end   = now - timedelta(hours=23-h)
        hourly_data.append(mongo.db.scans.count_documents({'score':{'$gt':60}, 'created_at':{'$gte':start,'$lt':end}}))

    return render_template('threats/feed.html',
        user=user, notif_count=notif_count,
        scans=scans, total=total, page=page, per_page=per_page,
        top_analysts=analysts, hourly_data=hourly_data,
    )

@threats_bp.route('/blacklist')
@role_required('super_admin', 'security_analyst')
def blacklist():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    threats = list(mongo.db.threats.find({'active': True}).sort('created_at', -1))
    return render_template('threats/blacklist.html', user=user, notif_count=notif_count, threats=threats)

@threats_bp.route('/blacklist/add', methods=['POST'])
@role_required('super_admin', 'security_analyst')
def add_blacklist():
    user = get_current_user()
    indicator = request.form.get('indicator', '').strip()
    if not indicator:
        flash('Indicator is required', 'danger')
        return redirect(url_for('threats.blacklist'))
    existing = mongo.db.threats.find_one({'indicator': indicator})
    if existing:
        flash('Indicator already in blacklist', 'warning')
        return redirect(url_for('threats.blacklist'))
    mongo.db.threats.insert_one({
        'indicator': indicator,
        'type':      request.form.get('type', 'url'),
        'severity':  request.form.get('severity', 'medium'),
        'source':    request.form.get('source', 'Manual'),
        'added_by':  str(user['_id']),
        'active':    True,
        'created_at': datetime.now(timezone.utc),
    })
    log_audit(user['_id'], 'BLACKLIST_ADD', target=indicator[:200])
    flash(f'Added to blacklist: {indicator}', 'success')
    return redirect(url_for('threats.blacklist'))

@threats_bp.route('/blacklist/delete/<threat_id>', methods=['POST'])
@role_required('super_admin', 'security_analyst')
def delete_blacklist(threat_id):
    user = get_current_user()
    t = mongo.db.threats.find_one({'_id': ObjectId(threat_id)})
    if t:
        mongo.db.threats.delete_one({'_id': ObjectId(threat_id)})
        log_audit(user['_id'], 'BLACKLIST_REMOVE', target=t.get('indicator','')[:200])
        flash('Indicator removed', 'success')
    return redirect(url_for('threats.blacklist'))
