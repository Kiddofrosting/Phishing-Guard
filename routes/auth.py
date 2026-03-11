from flask import Blueprint, render_template, request, redirect, url_for, flash, session, make_response
from flask_jwt_extended import create_access_token, unset_jwt_cookies, get_jwt_identity, verify_jwt_in_request
from datetime import datetime, timezone
from bson import ObjectId
from extensions import mongo, bcrypt
from utils.decorators import log_audit

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    # Redirect if already logged in
    try:
        verify_jwt_in_request()
        return redirect(url_for('dashboard.overview'))
    except Exception:
        pass

    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')

        user = mongo.db.users.find_one({'email': email})

        if user and bcrypt.check_password_hash(user['password'], password):
            if not user.get('active', True):
                flash('Your account has been deactivated. Contact administrator.', 'danger')
                return render_template('auth/login.html')

            token = create_access_token(identity=str(user['_id']))
            mongo.db.users.update_one(
                {'_id': user['_id']},
                {'$set': {'last_login': datetime.now(timezone.utc)}}
            )
            log_audit(user['_id'], 'LOGIN', details='Successful login')

            resp = make_response(redirect(url_for('dashboard.overview')))
            resp.set_cookie('access_token_cookie', token, httponly=True, samesite='Lax')
            return resp
        else:
            flash('Invalid email or password.', 'danger')
            log_audit(None, 'LOGIN_FAILED', details=f'Failed login for {email}')

    return render_template('auth/login.html')

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    try:
        verify_jwt_in_request()
        return redirect(url_for('dashboard.overview'))
    except Exception:
        pass

    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        org = request.form.get('org', '').strip()

        if not all([name, email, password, confirm]):
            flash('All fields are required.', 'danger')
            return render_template('auth/register.html')

        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return render_template('auth/register.html')

        if len(password) < 8:
            flash('Password must be at least 8 characters.', 'danger')
            return render_template('auth/register.html')

        existing = mongo.db.users.find_one({'email': email})
        if existing:
            flash('Email already registered.', 'danger')
            return render_template('auth/register.html')

        hashed = bcrypt.generate_password_hash(password).decode('utf-8')
        user_id = mongo.db.users.insert_one({
            'name': name,
            'email': email,
            'password': hashed,
            'role': 'employee',
            'org': org or 'General',
            'lang': 'en',
            'active': True,
            'created_at': datetime.now(timezone.utc),
            'notifications_enabled': True,
            'email_alerts': True
        }).inserted_id

        log_audit(user_id, 'REGISTER', details='New user registration')
        flash('Account created successfully! Please login.', 'success')
        return redirect(url_for('auth.login'))

    return render_template('auth/register.html')

@auth_bp.route('/logout')
def logout():
    try:
        verify_jwt_in_request()
        user_id = get_jwt_identity()
        log_audit(user_id, 'LOGOUT')
    except Exception:
        pass
    resp = make_response(redirect(url_for('auth.login')))
    unset_jwt_cookies(resp)
    flash('You have been logged out.', 'info')
    return resp

@auth_bp.route('/set-lang/<lang>')
def set_lang(lang):
    supported = ['en', 'fr', 'sw', 'es', 'ar']
    if lang in supported:
        session['lang'] = lang
        try:
            verify_jwt_in_request()
            user_id = get_jwt_identity()
            mongo.db.users.update_one({'_id': ObjectId(user_id)}, {'$set': {'lang': lang}})
        except Exception:
            pass
    return redirect(request.referrer or url_for('dashboard.overview'))
