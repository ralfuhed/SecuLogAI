"""
web/app.py: Flask web application for SecuLog AI.

Routes:
  GET  /              → upload page (index.html)
  POST /analyze       → process uploaded file, redirect to dashboard
  GET  /dashboard     → results dashboard
  GET  /detail        → deep-dive page (ip / hour / threat_type drill-down)
  GET  /api/results   → JSON endpoint consumed by Chart.js charts
  POST /use-sample    → analyse the built-in sample logs (no upload needed)
"""

import os
import re
import json
import logging
import secrets
import uuid
import sys
import collections
import threading
import time
from datetime import datetime
from flask import Flask, Response, g, render_template, request, redirect, url_for, session, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

# Add parent directory to path so we can import the 'analyzer' package
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzer.log_parser        import auto_parse, parse_auth_log, parse_web_log, parse_windows_log
from analyzer.feature_extractor import extract_auth_features, extract_web_features
from analyzer.rule_engine       import run_all_rules
from analyzer.ml_detector       import detect_anomalies, get_ip_scores
from analyzer.enrichment        import enrich_threats
from analyzer.report            import build_report, to_csv, to_json

# Uploaded logs are attacker-controlled text by definition, this tool exists to
# read hostile input. Everything below treats the upload path accordingly.
ALLOWED_EXTENSIONS = {'.log', '.txt', '.csv', '.xml'}

# Public demo mode (SECULOG_DEMO=1), for a hosted instance anyone can open.
# The dashboard has no accounts, so the limits are what stop one visitor from
# tying up a small server or leaving their logs on it: small uploads, a few
# analyses a minute per address, and results that expire after an hour.
DEMO_MODE = os.environ.get('SECULOG_DEMO', '').lower() in ('1', 'true', 'yes')
MAX_UPLOAD_BYTES   = (2 if DEMO_MODE else 50) * 1024 * 1024
RESULT_TTL_SECONDS = 3600 if DEMO_MODE else None
RATE_LIMIT         = 10          # analyses per address per window (demo mode only)
RATE_WINDOW_SEC    = 60
# Proxies in front of the app that append to X-Forwarded-For. 0 trusts none:
# set it only to the number of proxies actually there (1 on Render), or any
# visitor could send their own header and dodge the rate limit.
PROXY_HOPS = int(os.environ.get('SECULOG_PROXY_HOPS', '0') or 0)

logging.basicConfig(
    level=os.environ.get('SECULOG_LOG_LEVEL', 'INFO'),
    format='%(asctime)s %(levelname)-8s %(name)s: %(message)s',
)
# An audit trail matters more here than in an ordinary web app: this records
# who submitted what for analysis, and every upload that was turned away.
log = logging.getLogger('seculog')

app = Flask(__name__)
if PROXY_HOPS:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=PROXY_HOPS)

# A fresh random key each start is the right default: it invalidates old session
# cookies on restart, which is harmless here since a session only holds a
# result id. Set SECULOG_SECRET_KEY to keep sessions across restarts. The key is
# made at import, so with several gunicorn workers each needs the same one:
# the Dockerfile preloads the app before forking, or set the variable.
app.secret_key = os.environ.get('SECULOG_SECRET_KEY') or secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = MAX_UPLOAD_BYTES
app.jinja_env.globals.update(
    DEMO_MODE=DEMO_MODE,
    MAX_UPLOAD_MB=MAX_UPLOAD_BYTES // (1024 * 1024),
)


class _RateLimiter:
    """
    Sliding-window count of analyses per client address, in memory.
    Per process: with several workers each keeps its own count, so the
    effective limit is the limit times the worker count.
    """

    def __init__(self, limit: int, window: float, max_clients: int = 10_000):
        self.limit, self.window, self.max_clients = limit, window, max_clients
        self._hits: dict[str, collections.deque] = {}
        self._lock = threading.Lock()

    def allow(self, client: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            if len(self._hits) >= self.max_clients:
                # Forget clients idle for a whole window, so a stream of new
                # addresses cannot grow this without bound.
                self._hits = {c: q for c, q in self._hits.items()
                              if q and now - q[-1] < self.window}
            hits = self._hits.setdefault(client, collections.deque())
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


_analysis_limiter = _RateLimiter(RATE_LIMIT, RATE_WINDOW_SEC)


def _over_rate_limit() -> bool:
    """True when demo mode is on and this client has used its analyses for now."""
    if not DEMO_MODE:
        return False
    client = request.remote_addr or 'unknown'
    if _analysis_limiter.allow(client):
        return False
    log.warning('Rate limit: %s exceeded %d analyses per %ds', client, RATE_LIMIT, RATE_WINDOW_SEC)
    return True


def _rate_limited_page():
    return render_template(
        'index.html',
        error=f'This public demo allows {RATE_LIMIT} analyses a minute. Wait a minute and try again.',
    ), 429

# Every page renders text out of hostile logs. Escaping is the first line of
# defence; this policy is the second, so a value that slips past escaping still
# cannot run. Inline <script> blocks carry a per-request nonce, and inline event
# handlers are not used at all (pages dispatch data-action clicks instead).
# Styles follow the same rule: Tailwind is prebuilt into a static file, the one
# <style> block carries the nonce, and no template uses a style= attribute.
CSP_TEMPLATE = '; '.join([
    "default-src 'self'",
    "script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net/npm/chart.js@4.4.0/",
    "style-src 'self' 'nonce-{nonce}' https://fonts.googleapis.com",
    "font-src https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


@app.before_request
def _issue_csp_nonce():
    g.csp_nonce = secrets.token_urlsafe(16)


@app.context_processor
def _expose_csp_nonce():
    return {'csp_nonce': g.get('csp_nonce', '')}


@app.after_request
def _set_security_headers(response):
    if 'csp_nonce' in g:
        response.headers['Content-Security-Policy'] = CSP_TEMPLATE.format(nonce=g.csp_nonce)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    return response

# Severity counts shown on the quick-demo cards, most severe first. They are
# what each demo actually produces, threat-intel escalation included, and
# tests/test_pipeline.py fails if a detection change makes them wrong.
DEMO_BADGES = {
    'auth':    [('CRITICAL', 2), ('HIGH', 3)],
    'web':     [('CRITICAL', 3), ('HIGH', 3)],
    'windows': [('CRITICAL', 4), ('MEDIUM', 1)],
    'csv':     [('CRITICAL', 9)],
}
app.jinja_env.globals['DEMO_BADGES'] = DEMO_BADGES

UPLOAD_FOLDER  = os.path.join(os.path.dirname(__file__), '..', 'data', 'uploads')
RESULTS_FOLDER = os.path.join(os.path.dirname(__file__), '..', 'data', 'results')
os.makedirs(UPLOAD_FOLDER,  exist_ok=True)
os.makedirs(RESULTS_FOLDER, exist_ok=True)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _serialise_event(e: dict) -> dict:
    """Convert a raw event dict to a JSON-safe dict."""
    out = {
        'ip':        e.get('ip', ''),
        'event':     e.get('event', ''),
        'user':      e.get('user', ''),
        'timestamp': e['timestamp'].strftime('%Y-%m-%d %H:%M:%S'),
        'label':     e.get('label', ''),
        'raw':       e.get('raw', ''),
    }
    if e.get('type') == 'web':
        out.update({
            'path':   e.get('path', ''),
            'status': e.get('status', ''),
            'method': e.get('method', ''),
            'agent':  e.get('agent', ''),
        })
    return out


# Result ids are generated as uuid4().hex[:12]. /detail takes the id from the
# query string and it becomes part of a file path, so anything else is refused
# before it reaches the filesystem: '../../x' would otherwise read any .json the
# process can reach, and on Windows an absolute path replaces the folder.
_RESULT_ID = re.compile(r'[0-9a-f]{12}')


def _load_results(result_id: str) -> dict | None:
    """Load a saved analysis result from disk. Returns None if not found."""
    if not result_id or not _RESULT_ID.fullmatch(result_id):
        return None
    path = os.path.join(RESULTS_FOLDER, f'{result_id}.json')
    if not os.path.isfile(path) or _expired(path):
        return None
    with open(path, 'r') as f:
        return json.load(f)


def _expired(path: str, now: float | None = None) -> bool:
    """True when results expire (demo mode) and this file is past its lifetime."""
    if RESULT_TTL_SECONDS is None:
        return False
    now = time.time() if now is None else now
    try:
        return now - os.path.getmtime(path) > RESULT_TTL_SECONDS
    except OSError:
        return True


def _purge_expired_results() -> int:
    """Delete expired result files. Runs before each new analysis is saved."""
    if RESULT_TTL_SECONDS is None:
        return 0
    removed = 0
    for name in os.listdir(RESULTS_FOLDER):
        path = os.path.join(RESULTS_FOLDER, name)
        if name.endswith('.json') and _expired(path):
            try:
                os.remove(path)
                removed += 1
            except OSError:
                pass   # another worker removed it first
    if removed:
        log.info('Removed %d expired result(s)', removed)
    return removed


# ── Analysis pipeline ─────────────────────────────────────────────────────────

def run_analysis(filepath: str, log_type_hint: str = 'auto', display_name: str = None) -> dict:
    """
    Full pipeline: parse → extract features → rules → ML → return results dict.
    Saves full per-IP / per-hour event data to disk for the detail drill-down page.
    """
    # ── Parse ─────────────────────────────────────────────────────────────────
    if filepath.lower().endswith('.csv'):
        events, log_type = auto_parse(filepath)
    elif log_type_hint == 'auth':
        events, log_type = parse_auth_log(filepath), 'auth'
    elif log_type_hint == 'web':
        events, log_type = parse_web_log(filepath), 'web'
    elif log_type_hint == 'windows':
        events, log_type = parse_windows_log(filepath), 'windows'
    else:
        events, log_type = auto_parse(filepath)

    if not events:
        return {'error': 'No parseable events found in this file.'}

    # ── Feature extraction ────────────────────────────────────────────────────
    features_df = (extract_auth_features(events) if log_type in ('auth', 'windows')
                   else extract_web_features(events))

    # ── Detection ─────────────────────────────────────────────────────────────
    rule_threats = run_all_rules(events, log_type)
    ml_threats   = detect_anomalies(features_df, log_type)

    rule_ips    = {t['ip'] for t in rule_threats}
    all_threats = enrich_threats(
        rule_threats + [t for t in ml_threats if t['ip'] not in rule_ips]
    )

    scores_df = get_ip_scores(features_df, log_type)

    # ── Timeline (group event count by hour) ──────────────────────────────────
    hour_counts: dict[str, int] = {}
    for e in events:
        label = e['timestamp'].strftime('%b %d %H:00')
        hour_counts[label] = hour_counts.get(label, 0) + 1
    timeline_labels = sorted(hour_counts.keys())
    timeline_values = [hour_counts[h] for h in timeline_labels]

    # ── Threat type distribution ───────────────────────────────────────────────
    type_counts: dict[str, int] = {}
    for t in all_threats:
        type_counts[t['threat_type']] = type_counts.get(t['threat_type'], 0) + 1

    # ── Top 10 IPs by anomaly score ────────────────────────────────────────────
    ip_chart_data = []
    if not scores_df.empty and 'ip' in scores_df.columns:
        top = scores_df.nlargest(10, 'anomaly_score')[['ip', 'anomaly_score']]
        ip_chart_data = top.to_dict(orient='records')

    # ── Serialise threats ──────────────────────────────────────────────────────
    def serialise_threat(t: dict) -> dict:
        out = dict(t)
        if isinstance(out.get('timestamp'), datetime):
            out['timestamp'] = out['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        return out

    sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    all_threats.sort(key=lambda t: sev_order.get(t['severity'], 4))
    serialised_threats = [serialise_threat(t) for t in all_threats]

    # ── Ground truth (CSV only) ────────────────────────────────────────────────
    has_gt        = any(e.get('label') for e in events)
    gt_attack_ips = {e['ip'] for e in events if e.get('label', 'normal') != 'normal'} if has_gt else set()
    detected_ips  = {t['ip'] for t in all_threats}
    true_positives = len(detected_ips & gt_attack_ips)
    detection_rate = round(true_positives / len(gt_attack_ips) * 100, 1) if gt_attack_ips else None

    # ── Raw events sample (first 100 for dashboard) ───────────────────────────
    raw_events = []
    for e in events[:100]:
        raw_events.append({
            'ip':        e.get('ip', ''),
            'event':     e.get('event', ''),
            'timestamp': e['timestamp'].strftime('%Y-%m-%d %H:%M:%S'),
            'label':     e.get('label', ''),
            'raw':       e.get('raw', ''),
        })

    # ── Per-IP / per-hour groupings (for detail page) ─────────────────────────
    events_by_ip: dict[str, list] = {}
    for e in events:
        ip = e.get('ip', '')
        if ip not in events_by_ip:
            events_by_ip[ip] = []
        events_by_ip[ip].append(_serialise_event(e))

    events_by_hour: dict[str, list] = {}
    for e in events:
        label = e['timestamp'].strftime('%b %d %H:00')
        if label not in events_by_hour:
            events_by_hour[label] = []
        events_by_hour[label].append(_serialise_event(e))

    threats_by_ip: dict[str, list] = {}
    for t in serialised_threats:
        ip = t['ip']
        if ip not in threats_by_ip:
            threats_by_ip[ip] = []
        threats_by_ip[ip].append(t)

    # Per-IP anomaly scores dict
    ip_scores: dict[str, float] = {}
    if not scores_df.empty and 'ip' in scores_df.columns:
        for _, row in scores_df.iterrows():
            ip_scores[str(row['ip'])] = round(float(row.get('anomaly_score', 0)), 3)

    # Per-IP features (for the detail page stats panel)
    ip_features: dict[str, dict] = {}
    if not features_df.empty and 'ip' in features_df.columns:
        for _, row in features_df.iterrows():
            ip_features[str(row['ip'])] = {
                k: round(float(v), 3) if isinstance(v, float) else int(v)
                for k, v in row.items() if k not in ('ip', 'first_seen')
            }

    # ── Build & save full result ───────────────────────────────────────────────
    _purge_expired_results()
    result_id   = uuid.uuid4().hex[:12]
    result_file = os.path.join(RESULTS_FOLDER, f'{result_id}.json')

    full_result = {
        'result_id':       result_id,
        'log_type':        log_type,
        # Uploads are saved under a unique prefix; show the name the user gave.
        'filename':        display_name or os.path.basename(filepath),
        'total_events':    len(events),
        'unique_ips':      len({e['ip'] for e in events}),
        'total_threats':   len(all_threats),
        'critical_count':  sum(1 for t in all_threats if t['severity'] == 'CRITICAL'),
        'high_count':      sum(1 for t in all_threats if t['severity'] == 'HIGH'),
        'medium_count':    sum(1 for t in all_threats if t['severity'] == 'MEDIUM'),
        'threats':         serialised_threats,
        'timeline_labels': timeline_labels,
        'timeline_values': timeline_values,
        'type_labels':     list(type_counts.keys()),
        'type_values':     list(type_counts.values()),
        'ip_chart':        ip_chart_data,
        'raw_events':      raw_events,
        'raw_events_total': len(events),
        'has_ground_truth': has_gt,
        'gt_attack_ips':   len(gt_attack_ips),
        'true_positives':  true_positives,
        'detection_rate':  detection_rate,
        # Detail-page data
        'events_by_ip':    events_by_ip,
        'events_by_hour':  events_by_hour,
        'threats_by_ip':   threats_by_ip,
        'ip_scores':       ip_scores,
        'ip_features':     ip_features,
    }

    with open(result_file, 'w') as f:
        json.dump(full_result, f)

    log.info(
        'Analysis %s complete: %d events, %d threats (%d critical), log_type=%s',
        result_id, len(events), len(all_threats),
        full_result['critical_count'], log_type,
    )
    return full_result


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')


@app.route('/analyze', methods=['POST'])
def analyze():
    file = request.files.get('logfile')
    if file is None or not file.filename:
        return redirect(url_for('index'))
    if _over_rate_limit():
        return _rate_limited_page()

    # secure_filename strips directory components, so an upload named
    # "../../web/app.py" lands as "web_app.py" inside UPLOAD_FOLDER instead of
    # overwriting source. It can return '' for a name that is entirely unsafe.
    filename = secure_filename(file.filename)
    if not filename:
        log.warning('Upload rejected: filename %r sanitised to empty', file.filename)
        return render_template(
            'index.html',
            error='That filename cannot be used. Rename the file and try again.'
        )

    if os.path.splitext(filename)[1].lower() not in ALLOWED_EXTENSIONS:
        log.warning('Upload rejected: disallowed extension on %r', filename)
        allowed = ', '.join(sorted(ALLOWED_EXTENSIONS))
        return render_template(
            'index.html',
            error=f'Unsupported file type. Upload a log file ({allowed}).'
        )

    if filename != file.filename:
        log.warning('Upload filename sanitised: %r -> %r', file.filename, filename)

    # Each upload gets a name of its own. The container runs two workers, and
    # two analysts uploading "auth.log" at once would otherwise overwrite each
    # other's file mid-analysis. The file is removed once analysed: the results
    # JSON holds everything the pages need, and a raw log is sensitive data
    # that should not accumulate on disk.
    save_path = os.path.join(UPLOAD_FOLDER, f'{uuid.uuid4().hex}_{filename}')
    file.save(save_path)
    log.info('Analysing upload %r from %s', filename, request.remote_addr)

    try:
        results = run_analysis(save_path, request.form.get('log_type', 'auto'),
                               display_name=filename)
    finally:
        try:
            os.remove(save_path)
        except OSError:
            log.exception('Could not remove analysed upload %s', save_path)
    if 'error' in results:
        log.warning('Analysis of %r produced no events: %s', filename, results['error'])
        return render_template('index.html', error=results['error'])

    session['result_id'] = results['result_id']
    return redirect(url_for('dashboard'))


@app.errorhandler(413)
def upload_too_large(_e):
    limit_mb = MAX_UPLOAD_BYTES // (1024 * 1024)
    log.warning('Upload rejected: exceeded %d MB limit', limit_mb)
    return render_template(
        'index.html',
        error=f'That file is larger than the {limit_mb} MB limit.'
    ), 413


def _demo_log(path: str, generator_name: str) -> str:
    """
    Return the generated demo log at path, rebuilding it when it is missing or
    older than generate_sample_logs.py. The file is git-ignored, so without the
    age check a copy made before a generator change outlives it and the demo
    stops matching its card (DEMO_BADGES).
    """
    import generate_sample_logs
    generator = getattr(generate_sample_logs, generator_name)
    if (not os.path.isfile(path)
            or os.path.getmtime(path) < os.path.getmtime(generate_sample_logs.__file__)):
        # Write aside and swap in, so a request analysing the old copy at the
        # same moment never reads a half-written file.
        tmp = f'{path}.{uuid.uuid4().hex}.tmp'
        try:
            generator(tmp)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
    return path


@app.route('/use-sample', methods=['POST'])
def use_sample():
    if _over_rate_limit():
        return _rate_limited_page()
    sample_type = request.form.get('sample', 'auth')
    base_dir    = os.path.join(os.path.dirname(__file__), '..', 'data')

    if sample_type == 'csv':
        path = os.path.join(base_dir, 'ssh_anomaly_dataset.csv')
        if not os.path.isfile(path):
            return render_template('index.html', error='ssh_anomaly_dataset.csv not found in data/.')
    elif sample_type == 'auth':
        path = _demo_log(os.path.join(base_dir, 'sample_auth.log'), 'gen_auth_log')
    elif sample_type == 'windows':
        # Committed to the repo, so a pull keeps it current; a test checks it
        # still matches the generator.
        path = os.path.join(base_dir, 'sample_security.xml')
        if not os.path.isfile(path):
            import generate_sample_logs
            generate_sample_logs.gen_windows_log(path)
    else:
        path = _demo_log(os.path.join(base_dir, 'sample_access.log'), 'gen_web_log')

    results = run_analysis(path, sample_type)
    if 'error' in results:
        return render_template('index.html', error=results['error'])

    session['result_id'] = results['result_id']
    return redirect(url_for('dashboard'))


@app.route('/dashboard')
def dashboard():
    result_id = session.get('result_id')
    results   = _load_results(result_id)
    if not results:
        return redirect(url_for('index'))
    if 'error' in results:
        return render_template('index.html', error=results['error'])
    return render_template('dashboard.html', results=results)


@app.route('/detail')
def detail():
    """Deep-dive page. Supports ?type=ip|hour|threat_type &value=..."""
    result_id    = request.args.get('result_id') or session.get('result_id')
    full_results = _load_results(result_id)
    if not full_results:
        return redirect(url_for('index'))

    detail_type  = request.args.get('type', 'ip')
    detail_value = request.args.get('value', '')
    log_type     = full_results.get('log_type', 'auth')

    detail_data: dict = {
        'type':      detail_type,
        'value':     detail_value,
        'result_id': result_id,
        'log_type':  log_type,
    }

    # ── IP drill-down ──────────────────────────────────────────────────────────
    if detail_type == 'ip':
        ip       = detail_value
        ip_evts  = full_results.get('events_by_ip',  {}).get(ip, [])
        ip_thrts = full_results.get('threats_by_ip', {}).get(ip, [])
        score    = full_results.get('ip_scores',     {}).get(ip, 0.0)
        features = full_results.get('ip_features',   {}).get(ip, {})

        # Mini activity timeline for this IP
        h_counts: dict[str, int] = {}
        for e in ip_evts:
            try:
                dt    = datetime.strptime(e['timestamp'], '%Y-%m-%d %H:%M:%S')
                label = dt.strftime('%b %d %H:00')
            except Exception:
                label = e['timestamp'][:13]
            h_counts[label] = h_counts.get(label, 0) + 1
        tl_labels = sorted(h_counts.keys())
        tl_values = [h_counts[h] for h in tl_labels]

        # Event type breakdown
        ev_counts: dict[str, int] = {}
        for e in ip_evts:
            ev_counts[e['event']] = ev_counts.get(e['event'], 0) + 1

        # First / last seen
        timestamps = sorted(e['timestamp'] for e in ip_evts)
        first_seen = timestamps[0]  if timestamps else ', '
        last_seen  = timestamps[-1] if timestamps else ', '

        detail_data.update({
            'title':          f'IP Deep Dive: {ip}',
            'events':         ip_evts,
            'threats':        ip_thrts,
            'anomaly_score':  score,
            'features':       features,
            'timeline_labels': tl_labels,
            'timeline_values': tl_values,
            'event_type_labels': list(ev_counts.keys()),
            'event_type_values': list(ev_counts.values()),
            'first_seen':     first_seen,
            'last_seen':      last_seen,
        })

    # ── Hour drill-down ────────────────────────────────────────────────────────
    elif detail_type == 'hour':
        hour      = detail_value
        hour_evts = full_results.get('events_by_hour', {}).get(hour, [])

        # Which threats fall within this hour?
        hour_thrts = []
        for t in full_results.get('threats', []):
            ts = t.get('timestamp', '')
            try:
                dt = datetime.strptime(ts, '%Y-%m-%d %H:%M:%S')
                if dt.strftime('%b %d %H:00') == hour:
                    hour_thrts.append(t)
            except Exception:
                pass

        unique_ips = sorted({e['ip'] for e in hour_evts})

        # Per-IP event count in this hour
        ip_counts: dict[str, int] = {}
        for e in hour_evts:
            ip_counts[e['ip']] = ip_counts.get(e['ip'], 0) + 1
        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10]

        detail_data.update({
            'title':      f'Hour Analysis: {hour}',
            'events':     hour_evts,
            'threats':    hour_thrts,
            'unique_ips': unique_ips,
            'top_ips':    top_ips,          # [(ip, count), ...]
            'ip_bar_labels': [r[0] for r in top_ips],
            'ip_bar_values': [r[1] for r in top_ips],
        })

    # ── All IPs roster ────────────────────────────────────────────────────────
    elif detail_type == 'all_ips':
        ev_by_ip    = full_results.get('events_by_ip',  {})
        thr_by_ip   = full_results.get('threats_by_ip', {})
        ip_scores   = full_results.get('ip_scores',     {})
        ip_features = full_results.get('ip_features',   {})

        ip_rows = []
        for ip, evts in ev_by_ip.items():
            thrts       = thr_by_ip.get(ip, [])
            score       = ip_scores.get(ip, 0.0)
            worst_sev   = 'NONE'
            sev_order   = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
            for s in sev_order:
                if any(t['severity'] == s for t in thrts):
                    worst_sev = s
                    break
            ip_rows.append({
                'ip':          ip,
                'events':      len(evts),
                'threats':     len(thrts),
                'worst_sev':   worst_sev,
                'score':       score,
                'first_seen':  min(e['timestamp'] for e in evts)[:10] if evts else ', ',
                'last_seen':   max(e['timestamp'] for e in evts)[:10] if evts else ', ',
            })
        # Sort: highest anomaly score first, then most threats
        ip_rows.sort(key=lambda r: (-r['score'], -r['threats']))

        # Bar chart: top 15 IPs by anomaly score
        top15 = ip_rows[:15]

        detail_data.update({
            'title':          'All IP Addresses',
            'ip_rows':        ip_rows,
            'top15_labels':   [r['ip']    for r in top15],
            'top15_scores':   [r['score'] for r in top15],
            'top15_sevs':     [r['worst_sev'] for r in top15],
        })

    # ── Threat-type drill-down ─────────────────────────────────────────────────
    elif detail_type == 'threat_type':
        threat_type     = detail_value
        matching_thrts  = [t for t in full_results.get('threats', [])
                           if t['threat_type'] == threat_type]
        threat_ips      = list({t['ip'] for t in matching_thrts})

        # Collect ALL events for every affected IP
        ev_by_ip = full_results.get('events_by_ip', {})
        all_evts = []
        for ip in threat_ips:
            all_evts.extend(ev_by_ip.get(ip, []))
        all_evts.sort(key=lambda e: e['timestamp'])

        # Severity breakdown of matching threats
        sev_counts: dict[str, int] = {}
        for t in matching_thrts:
            sev_counts[t['severity']] = sev_counts.get(t['severity'], 0) + 1

        detail_data.update({
            'title':        f'Threat Analysis: {threat_type}',
            'threats':      matching_thrts,
            'events':       all_evts,
            'threat_ips':   threat_ips,
            'sev_labels':   list(sev_counts.keys()),
            'sev_values':   list(sev_counts.values()),
        })

    return render_template('detail.html', detail=detail_data, results=full_results)


@app.route('/api/results')
def api_results():
    result_id = session.get('result_id')
    results   = _load_results(result_id)
    if not results:
        return jsonify({'error': 'No results in session'}), 404
    return jsonify(results)


@app.route('/export')
def export():
    """
    Download the findings as a report: ?format=json (default) or csv, for the
    analysis in the session or the one named by ?result_id=.
    """
    result_id = request.args.get('result_id') or session.get('result_id')
    results   = _load_results(result_id)   # refuses anything but a generated id
    if not results:
        return jsonify({'error': 'No analysis to export'}), 404

    fmt = request.args.get('format', 'json')
    if fmt not in ('json', 'csv'):
        return jsonify({'error': 'format must be json or csv'}), 400

    report = build_report(
        results['threats'], filename=results['filename'], log_type=results['log_type'],
        total_events=results['total_events'], unique_ips=results['unique_ips'],
    )
    body, mimetype = ((to_json(report), 'application/json') if fmt == 'json'
                      else (to_csv(report), 'text/csv'))
    log.info('Exported analysis %s as %s', results['result_id'], fmt)
    # Named from the validated id only, never from the uploaded filename.
    return Response(body, mimetype=f'{mimetype}; charset=utf-8', headers={
        'Content-Disposition': f'attachment; filename="seculog-{results["result_id"]}.{fmt}"',
    })
