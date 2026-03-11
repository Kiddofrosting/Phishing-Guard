from flask import current_app
from flask_mail import Message
from extensions import mail

def send_threat_alert(to_email, user_name, scan_type, indicator, score_info):
    try:
        subject = f"🚨 PhishGuard Alert: {score_info['label']} Detected"
        body = f"""
Hello {user_name},

PhishGuard Pro has detected a potential threat during your scan.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
THREAT SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Scan Type   : {scan_type}
Indicator   : {indicator}
Risk Score  : {score_info['score']}/100
Status      : {score_info['label']}
Blacklisted : {'Yes - ' + score_info.get('blacklist_source','') if score_info.get('blacklisted') else 'No'}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
RECOMMENDED ACTION
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
{'IMMEDIATE ACTION REQUIRED: Block this indicator and report to your security team.' if score_info['score'] > 85 else 'Review this scan result in your PhishGuard dashboard and take appropriate action.'}

Login to your PhishGuard dashboard to view the full scan breakdown and take action.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
This is an automated alert from PhishGuard Pro.
Do not reply to this email.
"""
        msg = Message(subject=subject, recipients=[to_email], body=body)
        mail.send(msg)
        return True
    except Exception as e:
        current_app.logger.error(f"Email alert failed: {e}")
        return False
