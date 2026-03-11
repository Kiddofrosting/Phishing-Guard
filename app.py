import os
from flask import Flask, redirect, url_for, request, session
from apscheduler.schedulers.background import BackgroundScheduler
from config import Config

scheduler = BackgroundScheduler()

def get_locale():
    if 'lang' in session:
        return session['lang']
    return request.accept_languages.best_match(['en', 'fr', 'sw', 'es', 'ar']) or 'en'

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    os.makedirs(app.config['REPORTS_FOLDER'], exist_ok=True)

    from extensions import mongo, jwt, mail, bcrypt, babel
    mongo.init_app(app)
    jwt.init_app(app)
    mail.init_app(app)
    bcrypt.init_app(app)
    babel.init_app(app, locale_selector=get_locale)

    from routes.auth          import auth_bp
    from routes.dashboard     import dashboard_bp
    from routes.scan          import scan_bp
    from routes.history       import history_bp
    from routes.analytics     import analytics_bp
    from routes.threats       import threats_bp
    from routes.reports       import reports_bp
    from routes.users         import users_bp
    from routes.audit         import audit_bp
    from routes.notifications import notifications_bp
    from routes.settings      import settings_bp
    from routes.live          import live_bp
    from routes.intelligence  import intelligence_bp

    app.register_blueprint(auth_bp,          url_prefix='/auth')
    app.register_blueprint(dashboard_bp,     url_prefix='/dashboard')
    app.register_blueprint(scan_bp,          url_prefix='/scan')
    app.register_blueprint(history_bp,       url_prefix='/history')
    app.register_blueprint(analytics_bp,     url_prefix='/analytics')
    app.register_blueprint(threats_bp,       url_prefix='/threats')
    app.register_blueprint(reports_bp,       url_prefix='/reports')
    app.register_blueprint(users_bp,         url_prefix='/users')
    app.register_blueprint(audit_bp,         url_prefix='/audit')
    app.register_blueprint(notifications_bp, url_prefix='/notifications')
    app.register_blueprint(settings_bp,      url_prefix='/settings')
    app.register_blueprint(live_bp,          url_prefix='/live')
    app.register_blueprint(intelligence_bp,  url_prefix='/intelligence')

    @jwt.expired_token_loader
    def expired_cb(h, p): return redirect(url_for('auth.login'))
    @jwt.unauthorized_loader
    def missing_cb(e): return redirect(url_for('auth.login'))
    @jwt.invalid_token_loader
    def invalid_cb(e): return redirect(url_for('auth.login'))

    @app.route('/')
    def index(): return redirect(url_for('auth.login'))

    from utils.scheduler import setup_scheduler
    setup_scheduler(scheduler, app)
    if not scheduler.running:
        try: scheduler.start()
        except Exception: pass

    with app.app_context():
        _seed_admin(bcrypt, mongo)

    return app

def _seed_admin(bcrypt, mongo):
    from datetime import datetime, timezone
    try:
        if not mongo.db.users.find_one({'email': 'admin@phishguard.com'}):
            mongo.db.users.insert_one({
                'name': 'Super Admin', 'email': 'admin@phishguard.com',
                'password': bcrypt.generate_password_hash('Admin@1234').decode(),
                'role': 'super_admin', 'org': 'PhishGuard', 'lang': 'en',
                'active': True, 'created_at': datetime.now(timezone.utc),
                'notifications_enabled': True, 'email_alerts': True,
            })
            print('[PhishGuard] Default admin created: admin@phishguard.com / Admin@1234')
    except Exception as e:
        print(f'[PhishGuard] Seed warning: {e}')

if __name__ == '__main__':
    create_app().run(debug=True, host='0.0.0.0', port=5000)
