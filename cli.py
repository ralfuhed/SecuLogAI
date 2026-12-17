"""
cli.py: Command-line interface for SecuLog AI.

Usage:
  python cli.py analyze <logfile> [--type auth|web]
  python cli.py generate

Examples:
  python cli.py generate
  python cli.py analyze data/sample_auth.log
  python cli.py analyze data/sample_access.log --type web
"""

import argparse
import contextlib
import re
import sys
import os
from datetime import datetime

# Our own modules
from analyzer.log_parser       import auto_parse, parse_auth_log, parse_web_log, parse_windows_log
from analyzer.feature_extractor import extract_auth_features, extract_web_features
from analyzer.rule_engine      import run_all_rules
from analyzer.ml_detector      import detect_anomalies
from analyzer.enrichment       import enrich_threats
from analyzer.report           import build_report, to_csv, to_json

# ── Terminal colour codes (ANSI escape sequences) ─────────────────────────────
# These make the terminal output colour-coded without any extra library.
# \033[  = escape sequence start;  m = end;  \033[0m = reset to default
# Off entirely when output is piped or redirected, so a saved report holds no
# escape codes; a few call sites use BOLD and RESET directly, not colorize().
_TTY    = sys.stdout.isatty()
RED     = '\033[91m' if _TTY else ''
YELLOW  = '\033[93m' if _TTY else ''
CYAN    = '\033[96m' if _TTY else ''
GREEN   = '\033[92m' if _TTY else ''
BOLD    = '\033[1m'  if _TTY else ''
RESET   = '\033[0m'  if _TTY else ''
DIM     = '\033[2m'  if _TTY else ''

SEV_COLOR = {
    'CRITICAL': RED,
    'HIGH':     YELLOW,
    'MEDIUM':   CYAN,
    'LOW':      GREEN,
}


def colorize(text: str, color: str) -> str:
    """Wrap text in an ANSI colour code (only on real terminals, not in pipes)."""
    if sys.stdout.isatty():   # only colour if output is a real terminal
        return f'{color}{text}{RESET}'
    return text


# C0 controls, DEL and C1 controls. Everything printed below that came out of a
# log is attacker-written, and a raw ESC lets a crafted line move the cursor
# and erase the findings printed above it, retitle the terminal, or on some
# terminals write to the clipboard. Such characters are shown as \xNN instead.
_CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f-\x9f]')


def safe(text) -> str:
    """Render log-derived text inert for the terminal."""
    return _CONTROL_CHARS.sub(lambda m: f'\\x{ord(m.group()):02x}', str(text))


def print_header():
    print(colorize(BOLD + """
+------------------------------------------+
|         SecuLog AI  --  Log Analyzer     |
|   AI-powered Security Threat Detection   |
+------------------------------------------+
""" + RESET, BOLD))


def print_summary(events, threats, log_type, filepath):
    """Print a quick overview section."""
    unique_ips = len({e['ip'] for e in events})
    sev_counts = {}
    for t in threats:
        sev_counts[t['severity']] = sev_counts.get(t['severity'], 0) + 1

    print(colorize('-' * 50, DIM))
    print(f'  File      : {safe(os.path.basename(filepath))}')
    print(f'  Log type  : {log_type.upper()}')
    print(f'  Events    : {len(events):,}')
    print(f'  Unique IPs: {unique_ips}')
    print(f'  Threats   : {len(threats)}', end='  ')

    # Inline severity breakdown  e.g.  [CRITICAL: 2  HIGH: 3]
    if threats:
        parts = [colorize(f'{sev}: {cnt}', SEV_COLOR.get(sev, ''))
                 for sev, cnt in sorted(sev_counts.items(),
                                        key=lambda x: {'CRITICAL':0,'HIGH':1,'MEDIUM':2,'LOW':3}.get(x[0],4))]
        print('[' + '  '.join(parts) + ']')
    else:
        print(colorize('[No threats found]', GREEN))
    print(colorize('-' * 50, DIM))


def print_threats(threats):
    """Print each threat with colour-coded severity."""
    if not threats:
        print(colorize('\n  ✓ No threats detected.\n', GREEN))
        return

    print(f'\n{BOLD}  Threats Detected:{RESET}\n')
    for i, t in enumerate(threats, 1):
        sev   = t['severity']
        color = SEV_COLOR.get(sev, '')
        ts    = t['timestamp'].strftime('%b %d %H:%M:%S') if isinstance(t['timestamp'], datetime) else str(t['timestamp'])

        print(f"  {colorize(f'[{sev}]', color)} {BOLD}{t['threat_type']}{RESET}")
        print(f"    IP        : {safe(t['ip'])}")
        if t.get('technique'):
            attck = f"{t['technique']} {t['technique_name']} ({t['tactic']})"
            if t.get('mapping_confidence') == 'partial':
                attck += colorize('  [partial fit]', DIM)
            print(f"    ATT&CK    : {attck}")
        if t.get('ioc_match'):
            print(f"    {colorize('THREAT INTEL', RED)}: source listed as "
                  f"{safe(t['ioc_match']['category'])}"
                  + (f" (in range {safe(t['ioc_match']['range'])})"
                     if t['ioc_match'].get('range') else ''))
        print(f"    Evidence  : {safe(t['evidence'])}")
        print(f"    First seen: {ts}")
        if i < len(threats):
            print()   # blank line between threats


def cmd_analyze(args):
    """
    Main 'analyze' command.
    1. Parse the log file
    2. Extract numerical features per IP
    3. Run rule-based detection
    4. Run ML anomaly detection
    5. Merge and display results, or print a JSON / CSV report

    With --format json or csv, stdout carries only the report, so
    `cli.py analyze x --format json > report.json` gives valid JSON; the
    progress lines move to stderr.
    """
    filepath = args.logfile
    machine  = args.format != 'text'
    progress = contextlib.redirect_stdout(sys.stderr) if machine else contextlib.nullcontext()

    with progress:
        if not os.path.isfile(filepath):
            print(colorize(f'[ERROR] File not found: {filepath}', RED))
            sys.exit(1)
        events, log_type, all_threats = _run_pipeline(filepath, args.type)

    if machine:
        report = build_report(
            all_threats, filename=os.path.basename(filepath), log_type=log_type,
            total_events=len(events), unique_ips=len({e['ip'] for e in events}),
        )
        # The CSV already ends lines in CRLF; Windows text-mode stdout would
        # turn each into CR CR LF, which spreadsheets show as blank rows.
        if hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(newline='')
        sys.stdout.write(to_json(report) + '\n' if args.format == 'json' else to_csv(report))
        return

    if not events:
        print(colorize('\n  [!] No parseable events found. Check the file format.\n', YELLOW))
        return

    print()
    print_summary(events, all_threats, log_type, filepath)
    print_threats(all_threats)

    print(colorize('\n  Tip: run  python run_web.py  for the interactive dashboard.\n', DIM))


def _run_pipeline(filepath, type_hint):
    """Parse, extract features, run rules and ML. Prints progress to stdout."""
    print_header()
    print(f'\n  Analyzing: {filepath}\n')

    # ── Step 1: Parse ─────────────────────────────────────────────────────────
    print('  [1/4] Parsing log file...')
    if type_hint == 'auth':
        events, log_type = parse_auth_log(filepath), 'auth'
    elif type_hint == 'web':
        events, log_type = parse_web_log(filepath), 'web'
    elif type_hint == 'windows':
        events, log_type = parse_windows_log(filepath), 'windows'
    else:
        events, log_type = auto_parse(filepath)   # auto-detect
    print(f'        -> {len(events):,} events parsed ({log_type} log)')
    if not events:
        return events, log_type, []

    # ── Step 2: Feature extraction ────────────────────────────────────────────
    print('  [2/4] Extracting features per IP...')
    if log_type in ('auth', 'windows'):
        features_df = extract_auth_features(events)
    else:
        features_df = extract_web_features(events)
    print(f'        -> {len(features_df)} unique IPs profiled')

    # ── Step 3: Rule-based detection ─────────────────────────────────────────
    print('  [3/4] Running signature-based rules...')
    rule_threats = run_all_rules(events, log_type)
    print(f'        -> {len(rule_threats)} rule-based threat(s) found')

    # ── Step 4: ML anomaly detection ─────────────────────────────────────────
    print('  [4/4] Running ML anomaly detection (Isolation Forest)...')
    ml_threats = detect_anomalies(features_df, log_type)
    print(f'        -> {len(ml_threats)} ML anomaly/anomalies detected')

    # ── Merge results (de-duplicate IPs already caught by rules) ─────────────
    rule_ips   = {t['ip'] for t in rule_threats}
    new_ml     = [t for t in ml_threats if t['ip'] not in rule_ips]
    return events, log_type, enrich_threats(rule_threats + new_ml)


def cmd_generate(_args):
    """Run the sample log generator."""
    print_header()
    print('  Generating sample log files...\n')
    import generate_sample_logs   # imports and runs the generator
    generate_sample_logs.gen_auth_log('data/sample_auth.log')
    generate_sample_logs.gen_web_log('data/sample_access.log')


# ── Argument parser setup ─────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog='seculog',
        description='SecuLog AI, AI-powered security log analyzer'
    )
    sub = parser.add_subparsers(dest='command')

    # 'analyze' sub-command
    analyze_p = sub.add_parser('analyze', help='Analyze a log file for threats')
    analyze_p.add_argument('logfile', help='Path to the log file')
    analyze_p.add_argument('--type', choices=['auth', 'web', 'windows', 'auto'], default='auto',
                            help='Log type (default: auto-detect)')
    analyze_p.add_argument('--format', choices=['text', 'json', 'csv'], default='text',
                           help='text for people (default); json or csv to stdout for tools')

    # 'generate' sub-command
    sub.add_parser('generate', help='Generate sample log files for demo')

    args = parser.parse_args()

    if args.command == 'analyze':
        cmd_analyze(args)
    elif args.command == 'generate':
        cmd_generate(args)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
