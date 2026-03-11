from functools import wraps
from flask import redirect, url_for, flash, request
from flask_jwt_extended import verify_jwt_in_request, get_jwt_identity
from datetime import datetime, timezone
from bson import ObjectId

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        try:
            verify_jwt_in_request(locations=['cookies'])
        except Exception:
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            try:
                verify_jwt_in_request(locations=['cookies'])
            except Exception:
                return redirect(url_for('auth.login'))
            user = get_current_user()
            if not user or user.get('role') not in roles:
                flash('Access denied — insufficient permissions', 'danger')
                return redirect(url_for('dashboard.overview'))
            return f(*args, **kwargs)
        return decorated
    return decorator

def get_current_user():
    from extensions import mongo
    try:
        identity = get_jwt_identity()
        if not identity:
            return None
        return mongo.db.users.find_one({'_id': ObjectId(identity)})
    except Exception:
        return None

def log_audit(user_id, action, target=None, details=None):
    from extensions import mongo
    try:
        mongo.db.audit_logs.insert_one({
            'user_id':   str(user_id),
            'action':    action,
            'target':    target,
            'details':   details,
            'ip':        request.remote_addr,
            'user_agent': request.user_agent.string[:200] if request.user_agent else '',
            'timestamp': datetime.now(timezone.utc),
        })
    except Exception:
        pass

def create_notification(user_id, message, notif_type='info', scan_id=None):
    from extensions import mongo
    try:
        mongo.db.notifications.insert_one({
            'user_id':    str(user_id),
            'message':    message,
            'type':       notif_type,
            'scan_id':    scan_id,
            'read':       False,
            'created_at': datetime.now(timezone.utc),
        })
    except Exception:
        pass
