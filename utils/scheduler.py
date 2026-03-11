"""
Scheduler — UPGRADED
New jobs:
  - openphish_cache_refresh: downloads OpenPhish feed every 15 min into MongoDB.
    Fixes the critical bug where check_openphish() fetched the full feed on
    every single URL scan (causing rate-limiting and server timeouts).
"""

from datetime import datetime, timezone, timedelta


def setup_scheduler(scheduler, app):

    # ── OpenPhish cache refresh (NEW — every 15 min) ─────────────────────────
    @scheduler.scheduled_job('interval', minutes=15, id='openphish_refresh')
    def openphish_cache_refresh():
        with app.app_context():
            from extensions import mongo
            from engine.threat_intel import refresh_openphish_cache
            try:
                count = refresh_openphish_cache(mongo)
                app.logger.info(f'[PhishGuard] OpenPhish cache refreshed: {count} URLs')
            except Exception as e:
                app.logger.error(f'[PhishGuard] OpenPhish refresh failed: {e}')

    # ── Weekly report ────────────────────────────────────────────────────────
    @scheduler.scheduled_job('cron', day_of_week='mon', hour=8, minute=0, id='weekly_report')
    def weekly_report_job():
        with app.app_context():
            from extensions import mongo
            from utils.pdf_generator import generate_report_pdf

            now   = datetime.now(timezone.utc)
            start = now - timedelta(days=7)
            period = f"Weekly - {start.strftime('%b %d')} to {now.strftime('%b %d, %Y')}"
            scans = list(mongo.db.scans.find({'created_at': {'$gte': start}}))

            eligible_roles = ['super_admin', 'security_analyst', 'auditor']
            users = list(mongo.db.users.find({'role': {'$in': eligible_roles}, 'active': True}))

            for user in users:
                try:
                    filepath, filename = generate_report_pdf(scans, period, user, 'weekly')
                    mongo.db.reports.insert_one({
                        'user_id':        str(user['_id']),
                        'type':           'weekly',
                        'period':         period,
                        'filename':       filename,
                        'filepath':       filepath,
                        'created_at':     now,
                        'auto_generated': True
                    })
                    mongo.db.notifications.insert_one({
                        'user_id':    str(user['_id']),
                        'message':    f'📊 Your weekly security report is ready: {period}',
                        'type':       'info',
                        'read':       False,
                        'created_at': now
                    })
                except Exception as e:
                    app.logger.error(f"Weekly report failed for {user.get('email')}: {e}")

    # ── Monthly report ───────────────────────────────────────────────────────
    @scheduler.scheduled_job('cron', day=1, hour=8, minute=0, id='monthly_report')
    def monthly_report_job():
        with app.app_context():
            from extensions import mongo
            from utils.pdf_generator import generate_report_pdf

            now   = datetime.now(timezone.utc)
            start = now - timedelta(days=30)
            period = f"Monthly - {start.strftime('%b %d')} to {now.strftime('%b %d, %Y')}"
            scans = list(mongo.db.scans.find({'created_at': {'$gte': start}}))

            eligible_roles = ['super_admin', 'security_analyst', 'auditor']
            users = list(mongo.db.users.find({'role': {'$in': eligible_roles}, 'active': True}))

            for user in users:
                try:
                    filepath, filename = generate_report_pdf(scans, period, user, 'monthly')
                    mongo.db.reports.insert_one({
                        'user_id':        str(user['_id']),
                        'type':           'monthly',
                        'period':         period,
                        'filename':       filename,
                        'filepath':       filepath,
                        'created_at':     now,
                        'auto_generated': True
                    })
                    mongo.db.notifications.insert_one({
                        'user_id':    str(user['_id']),
                        'message':    f'📊 Your monthly security report is ready: {period}',
                        'type':       'info',
                        'read':       False,
                        'created_at': now
                    })
                except Exception as e:
                    app.logger.error(f"Monthly report failed for {user.get('email')}: {e}")
