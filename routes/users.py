from flask import Blueprint, render_template, request, redirect, url_for, flash
from datetime import datetime, timezone
from bson import ObjectId
from extensions import mongo, bcrypt
from utils.decorators import role_required, get_current_user

users_bp = Blueprint('users', __name__)

@users_bp.route('/')
@role_required('super_admin')
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    users_raw = list(mongo.db.users.find().sort('created_at',-1))
    users = []
    for u in users_raw:
        u['scan_count'] = mongo.db.scans.count_documents({'user_id': str(u['_id'])})
        users.append(u)
    role_counts = {}
    for u in users:
        role_counts[u.get('role','employee')] = role_counts.get(u.get('role','employee'),0)+1
    role_stats = [
        ('super_admin',      role_counts.get('super_admin',0),      'b-crit'),
        ('security_analyst', role_counts.get('security_analyst',0), 'b-danger'),
        ('auditor',          role_counts.get('auditor',0),          'b-cyan'),
        ('employee',         role_counts.get('employee',0),         'b-safe'),
    ]
    return render_template('users/manage.html',
        user=user, notif_count=notif_count, users=users,
        role_stats=role_stats, current_user_id=str(user['_id']))

@users_bp.route('/invite', methods=['POST'])
@role_required('super_admin')
def invite():
    name  = request.form.get('name','').strip()
    email = request.form.get('email','').strip()
    role  = request.form.get('role','employee')
    org   = request.form.get('org','').strip()
    if not name or not email:
        flash('Name and email required', 'danger')
        return redirect(url_for('users.index'))
    if mongo.db.users.find_one({'email': email}):
        flash('Email already registered', 'warning')
        return redirect(url_for('users.index'))
    hashed = bcrypt.generate_password_hash('Temp@1234').decode()
    mongo.db.users.insert_one({
        'name': name, 'email': email, 'password': hashed,
        'role': role, 'org': org, 'lang': 'en',
        'active': True, 'created_at': datetime.now(timezone.utc),
        'notifications_enabled': True, 'email_alerts': False,
    })
    flash(f'Account created for {name}. Temp password: Temp@1234', 'success')
    return redirect(url_for('users.index'))

@users_bp.route('/toggle/<user_id>', methods=['POST'])
@role_required('super_admin')
def toggle_active(user_id):
    u = mongo.db.users.find_one({'_id': ObjectId(user_id)})
    if u:
        mongo.db.users.update_one({'_id': ObjectId(user_id)}, {'$set': {'active': not u.get('active',True)}})
    return redirect(url_for('users.index'))

@users_bp.route('/role/<user_id>', methods=['POST'])
@role_required('super_admin')
def change_role(user_id):
    new_role = request.form.get('role','employee')
    mongo.db.users.update_one({'_id': ObjectId(user_id)}, {'$set': {'role': new_role}})
    flash('Role updated', 'success')
    return redirect(url_for('users.index'))
