import os
import tempfile
from flask import Blueprint, render_template, request, jsonify, current_app
from datetime import datetime, timezone
from bson import ObjectId
from extensions import mongo
from utils.decorators import login_required, get_current_user, log_audit, create_notification
from utils.email_alert import send_threat_alert
from engine.url_analyzer import analyze_url
from engine.email_analyzer import analyze_email
from engine.sms_analyzer import analyze_sms
from engine.file_analyzer import analyze_file
from engine.scorer import score_result
from engine.threat_intel import calculate_threat_fingerprint
import tldextract

scan_bp = Blueprint('scan', __name__)
ALLOWED_EXTENSIONS = {'pdf','docx','doc','xlsx','xls','docm','xlsm','zip','txt','eml'}

def allowed_file(f): return '.' in f and f.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS

def save_scan(user_id, scan_type, input_data, analysis, score_info):
    domain = ''
    if scan_type == 'url':
        try: domain = tldextract.extract(str(input_data)).registered_domain
        except: pass
    doc = {
        'user_id':        str(user_id),
        'scan_type':      scan_type,
        'input':          str(input_data)[:500],
        'score':          score_info['score'],
        'raw_score':      score_info.get('raw_score', score_info['score']),
        'label':          score_info['label'],
        'color':          score_info.get('color',''),
        'flags':          analysis.get('flags', []),
        'breakdown':      analysis.get('breakdown', {}),
        'blacklisted':    score_info.get('blacklisted', False),
        'blacklist_source': score_info.get('blacklist_source'),
        'url_results':    analysis.get('url_results', []),
        'domain':         domain,
        'fingerprint':    calculate_threat_fingerprint({'domain': domain, 'flags': analysis.get('flags',[]), 'breakdown': analysis.get('breakdown',{})}),
        'comments':       [],
        'created_at':     datetime.now(timezone.utc),
    }
    if scan_type == 'email':
        doc['spf']   = analysis.get('spf')
        doc['dkim']  = analysis.get('dkim')
        doc['dmarc'] = analysis.get('dmarc')
    result = mongo.db.scans.insert_one(doc)
    return result.inserted_id

@scan_bp.route('/')
@login_required
def scan_center():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    return render_template('scan/scan_center.html', user=user, notif_count=notif_count)

@scan_bp.route('/result/<scan_id>')
@login_required
def result(scan_id):
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    scan = mongo.db.scans.find_one({'_id': ObjectId(scan_id)})
    if not scan:
        from flask import redirect, url_for
        return redirect(url_for('history.index'))
    return render_template('scan/result.html', user=user, notif_count=notif_count, scan=scan)

@scan_bp.route('/url', methods=['POST'])
@login_required
def scan_url():
    user = get_current_user()
    url = request.form.get('url', '').strip()
    if not url: return jsonify({'error': 'URL is required'}), 400
    if not url.startswith(('http://','https://')): url = 'https://' + url
    try:
        analysis   = analyze_url(url)
        score_info = score_result(analysis.get('raw_score', 0), 'url', url)
        scan_id    = save_scan(user['_id'], 'url', url, analysis, score_info)
        log_audit(user['_id'], 'SCAN_URL', target=url[:200])
        if score_info['score'] > 60:
            create_notification(str(user['_id']), f"High threat scan: {url[:60]} (score: {score_info['score']})", 'threat', str(scan_id))
            try: send_threat_alert(user, url, score_info)
            except: pass
        return jsonify({**score_info, 'scan_id': str(scan_id), 'flags': analysis.get('flags',[]), 'breakdown': analysis.get('breakdown',{})})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@scan_bp.route('/email', methods=['POST'])
@login_required
def scan_email():
    user = get_current_user()
    content = request.form.get('email_content', '').strip()
    if not content: return jsonify({'error': 'Email content is required'}), 400
    try:
        analysis   = analyze_email(content)
        score_info = score_result(analysis.get('raw_score', 0), 'email')
        scan_id    = save_scan(user['_id'], 'email', content[:200], analysis, score_info)
        log_audit(user['_id'], 'SCAN_EMAIL')
        if score_info['score'] > 60:
            create_notification(str(user['_id']), f"Phishing email detected (score: {score_info['score']})", 'threat', str(scan_id))
        return jsonify({**score_info, 'scan_id': str(scan_id), 'flags': analysis.get('flags',[]),
                        'breakdown': analysis.get('breakdown',{}),
                        'spf': analysis.get('spf'), 'dkim': analysis.get('dkim'), 'dmarc': analysis.get('dmarc')})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@scan_bp.route('/sms', methods=['POST'])
@login_required
def scan_sms():
    user = get_current_user()
    text = request.form.get('sms_text', '').strip()
    if not text: return jsonify({'error': 'SMS text is required'}), 400
    try:
        analysis   = analyze_sms(text)
        score_info = score_result(analysis.get('raw_score', 0), 'sms')
        scan_id    = save_scan(user['_id'], 'sms', text[:200], analysis, score_info)
        log_audit(user['_id'], 'SCAN_SMS')
        if score_info['score'] > 60:
            create_notification(str(user['_id']), f"SMS smishing detected (score: {score_info['score']})", 'threat', str(scan_id))
        return jsonify({**score_info, 'scan_id': str(scan_id), 'flags': analysis.get('flags',[]), 'breakdown': analysis.get('breakdown',{})})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@scan_bp.route('/file', methods=['POST'])
@login_required
def scan_file():
    user = get_current_user()
    if 'file' not in request.files: return jsonify({'error': 'No file uploaded'}), 400
    f = request.files['file']
    if not f.filename: return jsonify({'error': 'No file selected'}), 400
    if not allowed_file(f.filename): return jsonify({'error': 'File type not allowed'}), 400
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=os.path.splitext(f.filename)[1])
    f.save(tmp.name); tmp.close()
    try:
        analysis   = analyze_file(tmp.name, f.filename)
        score_info = score_result(analysis.get('raw_score', 0), 'file', analysis.get('sha256'))
        scan_id    = save_scan(user['_id'], 'file', f.filename, analysis, score_info)
        log_audit(user['_id'], 'SCAN_FILE', target=f.filename)
        if score_info['score'] > 60:
            create_notification(str(user['_id']), f"Malicious file detected: {f.filename} (score: {score_info['score']})", 'threat', str(scan_id))
        return jsonify({**score_info, 'scan_id': str(scan_id), 'flags': analysis.get('flags',[]), 'breakdown': analysis.get('breakdown',{})})
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        try: os.unlink(tmp.name)
        except: pass

@scan_bp.route('/comment/<scan_id>', methods=['POST'])
@login_required
def add_comment(scan_id):
    user = get_current_user()
    text = request.form.get('comment', '').strip()
    if not text: return jsonify({'ok': False, 'error': 'Empty comment'})
    comment = {'name': user['name'], 'text': text, 'user_id': str(user['_id']), 'created_at': datetime.now(timezone.utc)}
    mongo.db.scans.update_one({'_id': ObjectId(scan_id)}, {'$push': {'comments': comment}})
    log_audit(user['_id'], 'SCAN_COMMENT', target=scan_id)
    return jsonify({'ok': True})
