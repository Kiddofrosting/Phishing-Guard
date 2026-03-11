from flask import Blueprint, render_template, request, redirect, url_for, flash
from extensions import mongo, bcrypt
from utils.decorators import login_required, get_current_user

settings_bp = Blueprint('settings', __name__)

@settings_bp.route('/')
@login_required
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    scan_count = mongo.db.scans.count_documents({'user_id': str(user['_id'])})
    return render_template('settings/settings.html', user=user, notif_count=notif_count, scan_count=scan_count)

@settings_bp.route('/profile', methods=['POST'])
@login_required
def update_profile():
    user = get_current_user()
    mongo.db.users.update_one({'_id': user['_id']}, {'$set': {
        'name':  request.form.get('name','').strip(),
        'email': request.form.get('email','').strip(),
        'org':   request.form.get('org','').strip(),
        'lang':  request.form.get('lang','en'),
    }})
    flash('Profile updated', 'success')
    return redirect(url_for('settings.index'))

@settings_bp.route('/password', methods=['POST'])
@login_required
def change_password():
    user = get_current_user()
    current = request.form.get('current_password','')
    new_pw  = request.form.get('new_password','')
    confirm = request.form.get('confirm_password','')
    if not bcrypt.check_password_hash(user['password'], current):
        flash('Current password incorrect', 'danger')
        return redirect(url_for('settings.index'))
    if new_pw != confirm:
        flash('New passwords do not match', 'danger')
        return redirect(url_for('settings.index'))
    if len(new_pw) < 8:
        flash('Password must be at least 8 characters', 'danger')
        return redirect(url_for('settings.index'))
    hashed = bcrypt.generate_password_hash(new_pw).decode()
    mongo.db.users.update_one({'_id': user['_id']}, {'$set': {'password': hashed}})
    flash('Password changed successfully', 'success')
    return redirect(url_for('settings.index'))

@settings_bp.route('/notifications', methods=['POST'])
@login_required
def update_notifications():
    user = get_current_user()
    mongo.db.users.update_one({'_id': user['_id']}, {'$set': {
        'notifications_enabled': 'notifications_enabled' in request.form,
        'email_alerts':          'email_alerts' in request.form,
    }})
    flash('Notification preferences saved', 'success')
    return redirect(url_for('settings.index'))
