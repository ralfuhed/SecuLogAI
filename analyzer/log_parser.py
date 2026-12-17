"""
log_parser.py: Reads raw log files line-by-line and converts each line
into a structured Python dict so the rest of the program can work with it.

Supports:
  - SSH auth logs  (/var/log/auth.log), track login attempts
  - Web access logs (Apache/Nginx), track HTTP requests
  - SSH anomaly CSV (ssh_anomaly_dataset.csv), structured dataset with ground-truth labels
"""

import re
import csv
import ipaddress
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta

# ── Auth log patterns ────────────────────────────────────────────────────────
# (?P<name>...) = named capture group, saves the matched text under that name.
# Example line: Jan 10 03:14:22 srv sshd[12]: Failed password for root from 1.2.3.4 port 22 ssh2

#
# Every line is attacker-influenced, so these must run in linear time. The
# leading \b stops search() from retrying at every position inside a word:
# without it one long word made the search quadratic, roughly two hours for a
# single 1 MB line. A match can only start at a word boundary anyway, since a
# start mid-word always has an earlier start at that word's first character.
_AUTH_PREFIX = r'\b(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+\S+\s+sshd\[(?P<pid>\d+)\]:\s+'
_AUTH_ACCEPTED = re.compile(
    _AUTH_PREFIX +
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+'
)

# A failed or invalid username is whatever the client sent, spaces included:
# real attackers try names like " 0101", and \S+ skipped those lines, so they
# went uncounted. These patterns stop before the name. The tails below are
# then matched once, at the end of that head, so each line costs one linear
# pass. The greedy .* takes the LAST " from <ip>", the one sshd appends, so a
# name such as "x from 10.0.0.1" cannot pass off another address as the source.
_AUTH_FAILED  = re.compile(_AUTH_PREFIX + r'Failed password for (?P<invalid>invalid user )?')
_AUTH_INVALID = re.compile(_AUTH_PREFIX + r'Invalid user ')
_FAILED_TAIL  = re.compile(r'(?P<user>.*) from (?P<ip>[0-9a-fA-F:.]+) port \d+')
_INVALID_TAIL = re.compile(r'(?P<user>.*) from (?P<ip>[0-9a-fA-F:.]+)')

# For an unknown account sshd logs "Invalid user X from IP" and then, from the
# same process, "Failed password for invalid user X from IP" for the same
# attempt. The second is folded into the first, or every such attempt counted
# twice: 46 failures read as 53 in one burst of a real log. sshd gives up on a
# login after LoginGraceTime (2 minutes by default); past this, the pid has
# been reused and the lines are not one attempt.
_SAME_ATTEMPT = timedelta(minutes=10)

# ── Local privilege events (sudo, su) in the same auth log ───────────────────
# These carry a user, not a network source, so their events use ip 'local'.
# Examples:
#   Jan 10 03:14:22 srv sudo:   deploy : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow
#   Jan 10 03:15:01 srv sudo:   bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash
#   Jan 10 03:16:40 srv su[2211]: FAILED SU (to root) bob on pts/0
#   Jan 10 03:16:40 srv su[2211]: pam_unix(su:auth): authentication failure; logname=bob uid=1001 euid=0 tty=pts/0 ruser=bob rhost=  user=root
#
# sudo's per-attempt PAM failure lines are not parsed: sudo also writes the
# "N incorrect password attempts" summary, and counting both would double up.
_SYSLOG_PREFIX = r'\b(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\S+)\s+\S+\s+'
_SUDO_DENIED = re.compile(
    _SYSLOG_PREFIX +
    r'sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:\s+(?P<reason>user NOT in sudoers|command not allowed)\b'
)
_SUDO_BAD_PASSWORD = re.compile(
    _SYSLOG_PREFIX +
    r'sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:\s+(?P<count>\d+)\s+incorrect password attempts?\b'
)
_SU_FAILED = re.compile(
    _SYSLOG_PREFIX + r'su(?:\[\d+\])?:\s+FAILED SU \(to (?P<target>[^)\s]+)\)\s+(?P<user>\S+)'
)
_SU_PAM_FAILED = re.compile(
    _SYSLOG_PREFIX +
    r'su(?:\[\d+\])?:\s+pam_unix\(su(?:-l)?:auth\):\s+authentication failure;'
    r'[^;]*?\bruser=(?P<user>\S+)[^;]*?\buser=(?P<target>\S+)'
)
# sudo writes the details as "KEY=value ; KEY=value". COMMAND comes last and
# may itself contain ';' (sh -c "a; b"), so it runs to the end of the line.
# Greedy [^;]* then strip(), rather than a lazy match: linear on long values.
_SUDO_FIELD = re.compile(r'\b(TTY|PWD|USER)=([^;]*)')
_SUDO_COMMAND = re.compile(r'\bCOMMAND=(.*)$')


def _sudo_details(line: str) -> dict:
    fields = {key.lower(): value.strip() for key, value in _SUDO_FIELD.findall(line)}
    command = _SUDO_COMMAND.search(line)
    return {
        'target_user': fields.get('user', ''),
        'tty':         fields.get('tty', ''),
        'command':     command.group(1).strip() if command else '',
    }

# Event types that describe local privilege use rather than network logins.
# The per-IP behavioural features skip them; they are not login attempts.
LOCAL_PRIVILEGE_EVENTS = {'sudo_denied', 'sudo_bad_password', 'su_failure'}


# ── Web log pattern ──────────────────────────────────────────────────────────
# Example: 1.2.3.4 - - [10/Jan/2025:03:14:22 +0000] "GET /path HTTP/1.1" 200 512 "-" "Mozilla"
#
# The path is matched lazily up to the " HTTP/" that closes the request line,
# NOT as \S+. Attack payloads routinely contain raw spaces and quotes, # "?id=1 UNION SELECT ..." or '"><img src=x onerror=alert(1)>', and a \S+
# path silently drops exactly those lines, turning the most interesting
# traffic in the log into a false negative.
#
# The path also starts and ends on a non-space character. With \s+(.*?)\s+ a
# run of spaces could be split three ways between the two \s+ and the path,
# and every split was tried: cubic time, about 45 seconds for one 4 KB line of
# spaces. The lazy match already put surrounding spaces outside the path, so
# results are unchanged; an empty path leaves the group unset, read as ''.
#
# The protocol after HTTP/ is capped at 64 characters. Uncapped, every " HTTP/"
# in a line rescanned to the end of the line for a closing quote, which is
# quadratic: about a minute for one 1 MB line repeating " HTTP/". Real versions
# are "1.0", "1.1" or "2.0".
_WEB_ACCESS = re.compile(
    r'(?P<ip>[0-9a-fA-F:.]+)\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\w+)(?:\s+(?P<path>\S(?:.*?\S)??)|\s)\s+(?P<protocol>HTTP/[^"]{0,64})"\s+'
    r'(?P<status>\d+)\s+(?P<size>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)

MONTH_MAP = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4,  'May': 5,  'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}


def _parse_auth_ts(month, day, time_str):
    """Convert auth log time parts → Python datetime. Assumes current year."""
    now = datetime.now()
    try:
        return datetime(now.year, MONTH_MAP.get(month, 1), int(day),
                        *[int(x) for x in time_str.split(':')])
    except Exception:
        return now


def _parse_web_ts(raw):
    """Convert web log timestamp string → Python datetime."""
    try:
        return datetime.strptime(raw.split()[0], '%d/%b/%Y:%H:%M:%S')
    except Exception:
        return datetime.now()


def parse_auth_log(filepath: str) -> list[dict]:
    """
    Parse an SSH auth log → list of event dicts.
    Each dict has: type, event, ip, user, timestamp, raw. sudo and su events
    from the same log use ip 'local' and add target_user (and command, tty).
    """
    events = []
    su_failures_seen = set()
    invalid_pending = {}   # (pid, user, ip) -> time of its "Invalid user" line
    with open(filepath, 'r', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            m = _AUTH_FAILED.search(line)
            tail = m and _FAILED_TAIL.match(line, m.end())
            if tail:
                ts =_parse_auth_ts(m.group('month'), m.group('day'), m.group('time'))
                if m.group('invalid'):
                    seen = invalid_pending.pop((m.group('pid'), tail.group('user'), tail.group('ip')), None)
                    if seen is not None and timedelta(0) <= ts - seen <= _SAME_ATTEMPT:
                        continue   # already counted as its invalid_user event
                events.append({'type': 'auth', 'event': 'failed_login',
                                'ip': tail.group('ip'), 'user': tail.group('user'),
                                'timestamp': ts, 'raw': line})
                continue

            m = _AUTH_ACCEPTED.search(line)
            if m:
                events.append({'type': 'auth', 'event': 'successful_login',
                                'ip': m.group('ip'), 'user': m.group('user'),
                                'timestamp': _parse_auth_ts(m.group('month'), m.group('day'), m.group('time')),
                                'raw': line})
                continue

            m = _AUTH_INVALID.search(line)
            tail = m and _INVALID_TAIL.match(line, m.end())
            if tail:
                ts =_parse_auth_ts(m.group('month'), m.group('day'), m.group('time'))
                invalid_pending[(m.group('pid'), tail.group('user'), tail.group('ip'))] = ts
                events.append({'type': 'auth', 'event': 'invalid_user',
                                'ip': tail.group('ip'), 'user': tail.group('user'),
                                'timestamp': ts, 'raw': line})
                continue

            event = _parse_local_privilege(line)
            if event:
                # su can log one failure twice (FAILED SU and its PAM line).
                if event['event'] == 'su_failure':
                    key = (event['user'], event['target_user'], event['timestamp'])
                    if key in su_failures_seen:
                        continue
                    su_failures_seen.add(key)
                events.append(event)
    return events


def _parse_local_privilege(line: str) -> dict | None:
    """A sudo or su event from an auth log line, or None."""
    def base(m, event, **extra):
        return {'type': 'auth', 'event': event, 'ip': 'local', 'user': m.group('user'),
                'timestamp': _parse_auth_ts(m.group('month'), m.group('day'), m.group('time')),
                'raw': line, **extra}

    m = _SUDO_DENIED.search(line)
    if m:
        return base(m, 'sudo_denied', reason=m.group('reason'), **_sudo_details(line))
    m = _SUDO_BAD_PASSWORD.search(line)
    if m:
        return base(m, 'sudo_bad_password', attempts=int(m.group('count')), **_sudo_details(line))
    m = _SU_FAILED.search(line) or _SU_PAM_FAILED.search(line)
    if m:
        return base(m, 'su_failure', target_user=m.group('target'), attempts=1)
    return None


def parse_web_log(filepath: str) -> list[dict]:
    """
    Parse Apache/Nginx access log → list of event dicts.
    Each dict has: type, event, ip, method, path, status, size, agent, timestamp, raw.
    """
    events = []
    with open(filepath, 'r', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = _WEB_ACCESS.match(line)
            if m:
                events.append({
                    'type': 'web', 'event': 'http_request',
                    'ip': m.group('ip'), 'method': m.group('method'),
                    'path': m.group('path') or '', 'protocol': m.group('protocol'),
                    'status': int(m.group('status')),
                    'size': int(m.group('size')) if m.group('size') != '-' else 0,
                    'agent': m.group('agent') or '',
                    'timestamp': _parse_web_ts(m.group('timestamp')),
                    'raw': line
                })
    return events


# ── CSV log parser ────────────────────────────────────────────────────────────
# Handles the structured SSH anomaly dataset (ssh_anomaly_dataset.csv).
# Columns: timestamp, source_ip, username, event_type, status, label, detail
#
# The 'label' column is ground truth, 'normal' or an attack category.
# We carry it through as 'label' in each event dict so the dashboard
# can display it and compute a detection-accuracy metric.

_CSV_EVENT_MAP = {
    'Failed password':       'failed_login',
    'Accepted password':     'successful_login',
    'Command executed':      'command_executed',
    'Disconnected':          'disconnected',
    'Connection error':      'connection_error',
    'Configuration Anomaly': 'config_anomaly',
}


def parse_csv_log(filepath: str) -> list[dict]:
    """
    Parse the SSH anomaly CSV dataset into event dicts.

    Each dict has: type, event, ip, user, timestamp, label, status, raw.
    'label' carries the ground-truth attack category from the dataset.
    """
    events = []
    with open(filepath, 'r', errors='ignore', newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            try:
                # Truncate sub-second precision before parsing
                ts = datetime.strptime(row['timestamp'][:19], '%Y-%m-%d %H:%M:%S')
            except Exception:
                ts = datetime.now()

            event_type = row.get('event_type', '')
            event      = _CSV_EVENT_MAP.get(event_type, event_type.lower().replace(' ', '_'))

            # Reconstruct a human-readable raw line for the log viewer
            raw = (f"{row.get('timestamp','')[:19]}  {row.get('source_ip','')}  "
                   f"{row.get('username','')}  {event_type}  [{row.get('status','')}]")

            events.append({
                'type':      'auth',
                'event':     event,
                'ip':        row.get('source_ip', ''),
                'user':      row.get('username', ''),
                'timestamp': ts,
                'label':     row.get('label', 'normal'),  # ground-truth label
                'status':    row.get('status', ''),
                'raw':       raw,
            })
    return events


# ── Windows Security Event Log parser ─────────────────────────────────────────
# Reads the XML that `wevtutil qe Security /f:xml` produces, a stream of
# <Event> elements with no enclosing root, which is why the content is wrapped
# before parsing.
#
# Most entry-level SOC work happens in Windows and Active Directory
# environments, so these five Event IDs cover far more real ground than SSH:
#
#   4624  An account was successfully logged on
#   4625  An account failed to log on
#   4672  Special privileges assigned to new logon  (admin-equivalent rights)
#   4720  A user account was created
#   4740  A user account was locked out

_WIN_NS = {'e': 'http://schemas.microsoft.com/win/2004/08/events/event'}

WINDOWS_EVENT_IDS = {
    4624: 'successful_login',
    4625: 'failed_login',
    4672: 'special_privileges',
    4720: 'account_created',
    4740: 'account_lockout',
}

# Logon type 3 is network, 10 is RemoteInteractive (RDP). Both are remote and
# therefore the interesting ones for brute-force analysis.
WINDOWS_LOGON_TYPES = {
    2: 'Interactive', 3: 'Network', 4: 'Batch', 5: 'Service',
    7: 'Unlock', 8: 'NetworkCleartext', 9: 'NewCredentials',
    10: 'RemoteInteractive', 11: 'CachedInteractive',
}


def _parse_windows_ts(raw: str) -> datetime:
    """'2025-01-10T03:00:00.000000000Z' -> datetime, ignoring sub-second digits."""
    try:
        return datetime.strptime(raw[:19], '%Y-%m-%dT%H:%M:%S')
    except (ValueError, TypeError):
        return datetime.now()


# Event Viewer's "Save as XML" writes an XML declaration and its own <Events>
# root, where wevtutil writes a bare stream of <Event> elements. Stripping the
# declaration and wrapping regardless handles both: a nested <Events> root is
# still valid XML, and the search below is by descendant.
_XML_DECLARATION = re.compile(r'^\s*<\?xml[^>]*\?>', re.IGNORECASE)


def _read_text(filepath: str, limit: int = -1) -> str:
    """Read a log file, honouring a UTF-16 or UTF-8 byte-order mark."""
    with open(filepath, 'rb') as f:
        data = f.read(limit)
    if data.startswith((b'\xff\xfe', b'\xfe\xff')):
        return data.decode('utf-16', errors='ignore')
    return data.decode('utf-8-sig', errors='ignore')


def _normalise_windows_ip(raw: str) -> str:
    """
    Return a validated source address, 'local', or 'unknown'.

    IpAddress is free text in the event XML, and this value later lands in the
    dashboard. Anything that does not parse as an address is not passed on.
    """
    ip = raw.strip()
    if ip in ('-', '::1', '127.0.0.1', ''):
        return 'local'
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return 'unknown'


def parse_windows_log(filepath: str) -> list[dict]:
    """
    Parse exported Windows Security Event Log XML into event dicts.

    Event dicts use the same shape as the SSH parser, 4625 becomes
    'failed_login', 4624 becomes 'successful_login', so the existing brute
    force and username-spread rules apply to Windows logs without change.
    """
    content = _XML_DECLARATION.sub('', _read_text(filepath), count=1)
    if not content.strip():
        return []

    try:
        root = ET.fromstring(f'<Events>{content}</Events>')
    except ET.ParseError:
        return []

    events = []
    for node in root.findall('.//e:Event', _WIN_NS):
        system = node.find('e:System', _WIN_NS)
        if system is None:
            continue

        id_node = system.find('e:EventID', _WIN_NS)
        if id_node is None or not (id_node.text or '').strip().isdigit():
            continue

        event_id = int(id_node.text.strip())
        if event_id not in WINDOWS_EVENT_IDS:
            continue

        time_node = system.find('e:TimeCreated', _WIN_NS)
        timestamp = _parse_windows_ts(
            time_node.get('SystemTime', '') if time_node is not None else ''
        )
        computer_node = system.find('e:Computer', _WIN_NS)
        computer = computer_node.text if computer_node is not None else ''

        data = {
            d.get('Name'): (d.text or '')
            for d in node.findall('.//e:EventData/e:Data', _WIN_NS)
        }

        # '-' and '::1' both mean "not a meaningful remote source" in 4625.
        ip = _normalise_windows_ip(data.get('IpAddress', ''))

        raw_logon = data.get('LogonType', '').strip()
        logon_type = int(raw_logon) if raw_logon.isdigit() else None

        events.append({
            'type':        'windows',
            'event':       WINDOWS_EVENT_IDS[event_id],
            'event_id':    event_id,
            'ip':          ip,
            'user':        data.get('TargetUserName', '').strip(),
            'subject_user': data.get('SubjectUserName', '').strip(),
            'logon_type':  logon_type,
            'logon_type_name': WINDOWS_LOGON_TYPES.get(logon_type, ''),
            'computer':    computer,
            'timestamp':   timestamp,
            'raw': (f'EventID {event_id} ({WINDOWS_EVENT_IDS[event_id]}) '
                    f'user={data.get("TargetUserName", "")} src={ip} '
                    f'host={computer} time={timestamp:%Y-%m-%d %H:%M:%S}'),
        })
    return events


def auto_parse(filepath: str) -> tuple[list[dict], str]:
    """
    Detect log type and parse accordingly.
    Returns (events, log_type) where log_type is 'auth', 'web' or 'windows'.
    """
    # CSV dataset detected by extension or header line
    if filepath.lower().endswith('.csv'):
        return parse_csv_log(filepath), 'auth'

    sample = '\n'.join(_read_text(filepath, limit=16384).splitlines()[:5])

    # Check for CSV header row inside the file just in case
    if 'source_ip' in sample and 'event_type' in sample:
        return parse_csv_log(filepath), 'auth'

    # Windows Event Log XML carries its schema URL in the opening element
    if 'schemas.microsoft.com/win/2004/08/events/event' in sample or '<Event' in sample:
        return parse_windows_log(filepath), 'windows'

    if any(marker in sample for marker in ('sshd[', 'Failed password', 'sudo:', 'sudo[', ' su[', ' su:')):
        return parse_auth_log(filepath), 'auth'
    elif '"GET ' in sample or 'HTTP/' in sample:
        return parse_web_log(filepath), 'web'
    else:
        a, w = parse_auth_log(filepath), parse_web_log(filepath)
        return (a, 'auth') if len(a) >= len(w) else (w, 'web')
