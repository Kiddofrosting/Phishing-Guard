from flask import Blueprint, jsonify, request
from datetime import datetime, timezone
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user

notifications_bp = Blueprint('notifications', __name__)

@notifications_bp.route('/')
@login_required
def index():
    user = get_current_user()
    notifs = list(mongo.db.notifications.find({'user_id': str(user['_id'])}).sort('created_at',-1).limit(30))
    result = []
    for n in notifs:
        result.append({
            'id': str(n['_id']),
            'message': n.get('message',''),
            'type': n.get('type','info'),
            'read': n.get('read', False),
            'created_at': n['created_at'].strftime('%b %d %H:%M') if n.get('created_at') else '',
        })
    return jsonify({'notifications': result})

@notifications_bp.route('/read/<notif_id>', methods=['POST'])
@login_required
def mark_read(notif_id):
    user = get_current_user()
    mongo.db.notifications.update_one(
        {'_id': ObjectId(notif_id), 'user_id': str(user['_id'])},
        {'$set': {'read': True}}
    )
    return jsonify({'ok': True})

@notifications_bp.route('/read-all', methods=['POST'])
@login_required
def mark_all_read():
    user = get_current_user()
    mongo.db.notifications.update_many({'user_id': str(user['_id'])}, {'$set': {'read': True}})
    return jsonify({'ok': True})
