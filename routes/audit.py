from flask import Blueprint, render_template, request
from bson import ObjectId
from extensions import mongo
from utils.decorators import role_required, get_current_user

audit_bp = Blueprint('audit', __name__)

@audit_bp.route('/')
@role_required('super_admin','auditor')
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    action_filter = request.args.get('action','').strip()
    page = int(request.args.get('page',1))
    per_page = 40
    q = {}
    if action_filter: q['action'] = action_filter
    total = mongo.db.audit_logs.count_documents(q)
    logs_raw = list(mongo.db.audit_logs.find(q).sort('timestamp',-1).skip((page-1)*per_page).limit(per_page))
    logs = []
    for l in logs_raw:
        u = mongo.db.users.find_one({'_id': ObjectId(l.get('user_id',''))},{'name':1}) if l.get('user_id') else None
        l['user_name'] = u['name'] if u else 'System'
        logs.append(l)
    # Distinct action types
    actions = mongo.db.audit_logs.distinct('action')
    return render_template('audit/logs.html',
        user=user, notif_count=notif_count, logs=logs,
        total=total, page=page, per_page=per_page,
        action_filter=action_filter, actions=sorted(actions))
