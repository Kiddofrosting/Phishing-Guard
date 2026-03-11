import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'dev-secret-key-change-in-prod')
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-change-in-prod')
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=8)
    JWT_TOKEN_LOCATION = ['cookies']
    JWT_COOKIE_SECURE = False  # Set True in production with HTTPS
    JWT_COOKIE_CSRF_PROTECT = False

    MONGO_URI = os.environ.get('MONGO_URI', 'mongodb://localhost:27017/phishingdetector')

    MAIL_SERVER   = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
    MAIL_PORT     = int(os.environ.get('MAIL_PORT', 587))
    MAIL_USE_TLS  = os.environ.get('MAIL_USE_TLS', 'True') == 'True'
    MAIL_USERNAME = os.environ.get('MAIL_USERNAME', '')
    MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD', '')
    MAIL_DEFAULT_SENDER = os.environ.get('MAIL_DEFAULT_SENDER', '')

    # Threat intelligence API keys
    PHISHTANK_API_KEY  = os.environ.get('PHISHTANK_API_KEY', '')
    ABUSEIPDB_API_KEY  = os.environ.get('ABUSEIPDB_API_KEY', '')
    URLSCAN_API_KEY    = os.environ.get('URLSCAN_API_KEY', '')

    APP_NAME = os.environ.get('APP_NAME', 'PhishGuard Pro')
    ORG_NAME = os.environ.get('ORG_NAME', 'Your Organization')

    BABEL_DEFAULT_LOCALE   = 'en'
    BABEL_SUPPORTED_LOCALES = ['en', 'fr', 'sw', 'es', 'ar']

    UPLOAD_FOLDER  = os.path.join(os.path.dirname(__file__), 'static', 'uploads')
    REPORTS_FOLDER = os.path.join(os.path.dirname(__file__), 'static', 'reports')
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB

    SCHEDULER_API_ENABLED = True
