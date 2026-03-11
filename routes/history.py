from flask import Blueprint, render_template, request
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user

history_bp = Blueprint('history', __name__)

@history_bp.route('/')
@login_required
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    now = datetime.now(timezone.utc)
    if user.get('role') in ('super_admin', 'security_analyst', 'auditor'):
        q = {}
    else:
        q = {'user_id': str(user['_id'])}
    search        = request.args.get('search', '').strip()
    type_filter   = request.args.get('type', '').strip()
    status_filter = request.args.get('status', '').strip()
    period_filter = request.args.get('period', '').strip()
    if search:       q['input']      = {'$regex': search, '$options': 'i'}
    if type_filter:  q['scan_type']  = type_filter
    if status_filter:q['label']      = status_filter
    if period_filter == 'today':
        q['created_at'] = {'$gte': now.replace(hour=0, minute=0, second=0)}
    elif period_filter == 'week':
        q['created_at'] = {'$gte': now - timedelta(days=7)}
    elif period_filter == 'month':
        q['created_at'] = {'$gte': now - timedelta(days=30)}
    page = int(request.args.get('page', 1))
    per_page = 30
    total = mongo.db.scans.count_documents(q)
    scans_raw = list(mongo.db.scans.find(q).sort('created_at',-1).skip((page-1)*per_page).limit(per_page))
    scans = []
    for s in scans_raw:
        u = mongo.db.users.find_one({'_id': ObjectId(s.get('user_id',''))}, {'name':1}) if s.get('user_id') else None
        s['user_name'] = u['name'] if u else 'Unknown'
        scans.append(s)
    return render_template('history/history.html',
        user=user, notif_count=notif_count,
        scans=scans, total=total, page=page, per_page=per_page,
        search=search, type_filter=type_filter,
        status_filter=status_filter, period_filter=period_filter)
