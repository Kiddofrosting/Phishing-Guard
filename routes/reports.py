from flask import Blueprint, render_template, redirect, url_for, flash, send_file, request
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import role_required, get_current_user

reports_bp = Blueprint('reports', __name__)

@reports_bp.route('/')
@role_required('super_admin','security_analyst','auditor')
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    reports = list(mongo.db.reports.find({'user_id': str(user['_id'])}).sort('created_at',-1).limit(20))
    stats = {
        'total_scans':   mongo.db.scans.count_documents({}),
        'total_threats': mongo.db.scans.count_documents({'score':{'$gt':60}}),
        'safe_count':    mongo.db.scans.count_documents({'label':'SAFE'}),
        'this_week':     mongo.db.scans.count_documents({'created_at':{'$gte': datetime.now(timezone.utc)-timedelta(days=7)}}),
    }
    return render_template('reports/reports.html', user=user, notif_count=notif_count, reports=reports, stats=stats)

@reports_bp.route('/generate', methods=['POST'])
@role_required('super_admin','security_analyst','auditor')
def generate():
    from utils.pdf_generator import generate_pdf_report
    user = get_current_user()
    report_type = request.form.get('report_type','weekly')
    date_from = request.form.get('date_from')
    date_to   = request.form.get('date_to')
    try:
        filepath, filename = generate_pdf_report(mongo, user, report_type, date_from, date_to)
        mongo.db.reports.insert_one({
            'user_id': str(user['_id']),
            'type': report_type, 'period': f"{date_from or 'auto'} – {date_to or 'auto'}",
            'filename': filename, 'filepath': filepath,
            'created_at': datetime.now(timezone.utc),
        })
        flash('Report generated successfully', 'success')
    except Exception as e:
        flash(f'Report generation failed: {e}', 'danger')
    return redirect(url_for('reports.index'))

@reports_bp.route('/download/<report_id>')
@role_required('super_admin','security_analyst','auditor')
def download(report_id):
    report = mongo.db.reports.find_one({'_id': ObjectId(report_id)})
    if not report:
        flash('Report not found', 'danger')
        return redirect(url_for('reports.index'))
    try:
        return send_file(report['filepath'], as_attachment=True, download_name=report['filename'])
    except Exception:
        flash('File not available', 'danger')
        return redirect(url_for('reports.index'))

@reports_bp.route('/scan/<scan_id>')
@role_required('super_admin','security_analyst','auditor')
def single_scan(scan_id):
    from utils.pdf_generator import generate_single_scan_pdf
    user = get_current_user()
    scan = mongo.db.scans.find_one({'_id': ObjectId(scan_id)})
    if not scan:
        flash('Scan not found', 'danger')
        return redirect(url_for('history.index'))
    try:
        filepath, filename = generate_single_scan_pdf(scan, user)
        return send_file(filepath, as_attachment=True, download_name=filename)
    except Exception as e:
        flash(f'PDF error: {e}', 'danger')
        return redirect(url_for('scan.result', scan_id=scan_id))
