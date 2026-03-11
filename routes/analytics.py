from flask import Blueprint, render_template
from datetime import datetime, timezone, timedelta
from bson import ObjectId
from extensions import mongo
from utils.decorators import role_required, get_current_user

analytics_bp = Blueprint('analytics', __name__)

@analytics_bp.route('/')
@role_required('super_admin','security_analyst','auditor')
def index():
    user = get_current_user()
    notif_count = mongo.db.notifications.count_documents({'user_id': str(user['_id']), 'read': False})
    now = datetime.now(timezone.utc)

    total_scans   = mongo.db.scans.count_documents({})
    total_threats = mongo.db.scans.count_documents({'score': {'$gt':60}})
    threat_rate   = round((total_threats/(total_scans or 1))*100, 1)

    # Avg score
    pipe = [{'$group':{'_id':None,'avg':{'$avg':'$score'}}}]
    res = list(mongo.db.scans.aggregate(pipe))
    avg_score = round(res[0]['avg'], 1) if res else 0

    # Top origin country
    geo_pipe = [
        {'$match':{'geo_data.country':{'$exists':True}}},
        {'$group':{'_id':'$geo_data.country','count':{'$sum':1}}},
        {'$sort':{'count':-1}},{'$limit':1}
    ]
    top_c = list(mongo.db.scans.aggregate(geo_pipe))
    top_country = top_c[0]['_id'] if top_c else '—'

    # 30-day daily
    daily_data = []
    for i in range(29,-1,-1):
        s = now - timedelta(days=i+1)
        e = now - timedelta(days=i)
        daily_data.append({
            'date':    s.strftime('%b %d'),
            'scans':   mongo.db.scans.count_documents({'created_at':{'$gte':s,'$lt':e}}),
            'threats': mongo.db.scans.count_documents({'created_at':{'$gte':s,'$lt':e},'score':{'$gt':60}}),
            'susp':    mongo.db.scans.count_documents({'created_at':{'$gte':s,'$lt':e},'label':'SUSPICIOUS'}),
        })

    # Hourly
    hourly_data = []
    for h in range(24):
        hs = now - timedelta(hours=24-h); he = now - timedelta(hours=23-h)
        hourly_data.append(mongo.db.scans.count_documents({'created_at':{'$gte':hs,'$lt':he}}))

    # Heatmap (day x hour)
    heatmap_data = []
    for day in range(7):
        for hour in range(0,24,2):
            week_start = now - timedelta(days=7)
            c = mongo.db.scans.count_documents({
                'created_at':{'$gte':week_start},
                '$expr':{'$and':[
                    {'$eq':[{'$dayOfWeek':'$created_at'}, day+1]},
                    {'$eq':[{'$hour':'$created_at'}, hour]},
                ]}
            })
            if c > 0:
                heatmap_data.append({'day':day,'hour':hour,'count':c})

    # Risk dist
    risk_data = {
        'safe': mongo.db.scans.count_documents({'label':'SAFE'}),
        'susp': mongo.db.scans.count_documents({'label':'SUSPICIOUS'}),
        'dang': mongo.db.scans.count_documents({'label':'DANGEROUS'}),
        'crit': mongo.db.scans.count_documents({'label':'CONFIRMED PHISHING'}),
    }

    # Type dist
    type_data = {}
    for t in ['url','email','sms','file']:
        c = mongo.db.scans.count_documents({'scan_type':t})
        if c > 0: type_data[t] = c

    # Score histogram
    bins = [(f'{i}-{i+9}', i, i+9) for i in range(0,100,10)]
    hist_data = [{'range': b[0], 'count': mongo.db.scans.count_documents({'score':{'$gte':b[1],'$lte':b[2]}})} for b in bins]

    # Top flags
    flag_pipe = [
        {'$unwind':'$flags'},
        {'$group':{'_id':'$flags','count':{'$sum':1}}},
        {'$sort':{'count':-1}},{'$limit':8}
    ]
    top_flags = list(mongo.db.scans.aggregate(flag_pipe))

    return render_template('analytics/analytics.html',
        user=user, notif_count=notif_count,
        total_scans=total_scans, threat_rate=threat_rate,
        avg_score=avg_score, top_country=top_country,
        daily_data=daily_data, hourly_data=hourly_data,
        heatmap_data=heatmap_data, risk_data=risk_data,
        type_data=type_data, hist_data=hist_data, top_flags=top_flags,
    )
