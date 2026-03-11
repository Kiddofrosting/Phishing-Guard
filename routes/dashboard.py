from flask import Blueprint, render_template
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user

dashboard_bp = Blueprint('dashboard', __name__)

@dashboard_bp.route('/')
@login_required
def overview():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    now = datetime.now(timezone.utc)
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    week_ago = now - timedelta(days=7)
    yesterday_start = now - timedelta(days=1)
    q = {} if user.get('role') in ('super_admin','security_analyst','auditor') else {'user_id': str(user['_id'])}

    total_scans    = mongo.db.scans.count_documents(q)
    threats_today  = mongo.db.scans.count_documents({**q, 'created_at': {'$gte': today}, 'score': {'$gt': 60}})
    confirmed      = mongo.db.scans.count_documents({**q, 'label': 'CONFIRMED PHISHING'})
    active_users   = mongo.db.users.count_documents({'active': True})
    blacklisted_cnt= mongo.db.threats.count_documents({'active': True})
    scans_per_hour = mongo.db.scans.count_documents({**q, 'created_at': {'$gte': now - timedelta(hours=1)}})

    threats_yesterday = mongo.db.scans.count_documents({**q, 'created_at': {'$gte': yesterday_start, '$lt': today}, 'score': {'$gt': 60}})
    delta_pct = round(((threats_today - threats_yesterday) / (threats_yesterday or 1)) * 100)

    # 30-day daily trend
    daily_data = []
    for i in range(29, -1, -1):
        s = now - timedelta(days=i+1)
        e = now - timedelta(days=i)
        dq = {**q, 'created_at': {'$gte': s, '$lt': e}}
        daily_data.append({
            'date':    s.strftime('%b %d'),
            'scans':   mongo.db.scans.count_documents(dq),
            'threats': mongo.db.scans.count_documents({**dq, 'score': {'$gt': 60}}),
        })

    # Type distribution
    type_data = {}
    for t in ['url', 'email', 'sms', 'file']:
        c = mongo.db.scans.count_documents({**q, 'scan_type': t})
        if c > 0:
            type_data[t] = c

    # Risk counts
    safe_count = mongo.db.scans.count_documents({**q, 'label': 'SAFE'})
    susp_count = mongo.db.scans.count_documents({**q, 'label': 'SUSPICIOUS'})
    dang_count = mongo.db.scans.count_documents({**q, 'label': 'DANGEROUS'})
    crit_count = mongo.db.scans.count_documents({**q, 'label': 'CONFIRMED PHISHING'})

    # Recent scans
    scans_raw = list(mongo.db.scans.find(q).sort('created_at', -1).limit(10))
    recent_scans = []
    for s in scans_raw:
        u = mongo.db.users.find_one({'_id': ObjectId(s.get('user_id', ''))}, {'name': 1}) if s.get('user_id') else None
        s['user_name'] = u['name'] if u else 'Unknown'
        recent_scans.append(s)

    delta_label = (f'+{delta_pct}' if delta_pct >= 0 else str(delta_pct)) + '%' if threats_yesterday else ''

    return render_template('dashboard/overview.html',
        user=user, notif_count=notif_count, now=now,
        total_scans=total_scans, threats_today=threats_today,
        confirmed=confirmed, active_users=active_users,
        blacklisted_cnt=blacklisted_cnt, scans_per_hour=scans_per_hour,
        stat_delta={'total': '', 'threats': delta_label, 'confirmed': ''},
        daily_data=daily_data, type_data=type_data,
        safe_count=safe_count, susp_count=susp_count,
        dang_count=dang_count, crit_count=crit_count,
        recent_scans=recent_scans,
    )
