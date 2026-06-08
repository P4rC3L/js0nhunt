#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          JS SECRET SCAVENGER  —  CTF Edition         ║
║   Crawl + Scan JS endpoints for leaked secrets       ║
╚══════════════════════════════════════════════════════╝

MODES:
  Crawl mode  — point at a URL, let Katana find all JS files, then scan them
  File mode   — point at a .txt file of JS URLs and scan them directly

Usage:
    # Crawl a target (requires katana in PATH)
    python js_secret_scavenger.py -u https://example.com

    # Crawl with extra depth and headless JS rendering
    python js_secret_scavenger.py -u https://example.com -d 4 --headless

    # Classic file mode
    python js_secret_scavenger.py -f endpoints.txt

    # Common flags that work in both modes
    python js_secret_scavenger.py -u https://example.com -o results.txt -k

Dependencies:
    pip install colorama
    go install github.com/projectdiscovery/katana/cmd/katana@latest   (for crawl mode)
"""

import re
import sys
import ssl
import shutil
import subprocess
import tempfile
import argparse
import textwrap
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

# ─── Colorama ────────────────────────────────────────────────────────────────
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    _C = True
except ImportError:
    _C = False
    class _D:
        def __getattr__(self, _): return ""
    Fore = Style = _D()

RED     = Fore.RED     if _C else "\033[91m"
GREEN   = Fore.GREEN   if _C else "\033[92m"
YELLOW  = Fore.YELLOW  if _C else "\033[93m"
CYAN    = Fore.CYAN    if _C else "\033[96m"
MAGENTA = Fore.MAGENTA if _C else "\033[95m"
WHITE   = Fore.WHITE   if _C else "\033[97m"
DIM     = Style.DIM    if _C else "\033[2m"
BOLD    = Style.BRIGHT if _C else "\033[1m"
RESET   = Style.RESET_ALL if _C else "\033[0m"

# ─── Secret Patterns ─────────────────────────────────────────────────────────
PATTERNS = [
    # Cloud
    ("AWS Access Key ID",        re.compile(r'AKIA[0-9A-Z]{16}')),
    ("AWS Secret Access Key",    re.compile(r'(?i)aws.{0,20}[\'"][0-9a-zA-Z\/+]{40}[\'"]')),
    ("GCP API Key",              re.compile(r'AIza[0-9A-Za-z\-_]{35}')),
    ("Firebase Secret",          re.compile(r'AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}')),
    ("Firebase URL",             re.compile(r'https://[a-z0-9-]+\.firebaseio\.com')),
    ("Firebase Config apiKey",   re.compile(r'firebaseConfig\s*=\s*\{[^}]*apiKey\s*:\s*[\'"][^\'"]+[\'"]')),
    ("Azure Client Secret",      re.compile(r'(?i)azure.{0,20}client.secret.{0,20}[\'"][a-zA-Z0-9._%+\-]{32,}[\'"]')),
    ("DigitalOcean Token",       re.compile(r'dop_v1_[a-z0-9]{64}')),
    # Source control
    ("GitHub Token",             re.compile(r'ghp_[0-9a-zA-Z]{36}')),
    ("GitHub OAuth Token",       re.compile(r'gho_[0-9a-zA-Z]{36}')),
    ("GitLab Token",             re.compile(r'glpat-[0-9a-zA-Z\-_]{20}')),
    # Comms
    ("Slack Token",              re.compile(r'xox[baprs]-([0-9a-zA-Z]{10,48})?')),
    ("Slack Webhook",            re.compile(r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}')),
    ("Telegram Bot Token",       re.compile(r'\d{9}:[a-zA-Z0-9_-]{35}')),
    ("Discord Bot Token",        re.compile(r'(?i)discord.{0,10}[\'"][MN][a-zA-Z0-9]{23}\.[a-zA-Z0-9_-]{6}\.[a-zA-Z0-9_-]{27}[\'"]')),
    ("Twilio API Key",           re.compile(r'SK[0-9a-fA-F]{32}')),
    ("SendGrid API Key",         re.compile(r'SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}')),
    ("Mailgun API Key",          re.compile(r'key-[0-9a-zA-Z]{32}')),
    ("MS Teams Webhook",         re.compile(r'https://[a-z]+\.webhook\.office\.com/webhookb2/[a-zA-Z0-9@\-]+/.*')),
    # Payments
    ("Stripe Secret Key",        re.compile(r'sk_live_[0-9a-zA-Z]{24}')),
    ("Stripe Publishable Key",   re.compile(r'pk_live_[0-9a-zA-Z]{24}')),
    ("Stripe Test Key",          re.compile(r'sk_test_[0-9a-zA-Z]{24}')),
    ("PayPal Client ID",         re.compile(r'(?i)paypal.{0,20}client.{0,10}[\'"][A-Za-z0-9\-_]{20,80}[\'"]')),
    # AI
    ("OpenAI API Key",           re.compile(r'sk-[A-Za-z0-9]{48}')),
    ("Anthropic API Key",        re.compile(r'sk-ant-[A-Za-z0-9\-_]{90,}')),
    ("HuggingFace Token",        re.compile(r'hf_[A-Za-z0-9]{36}')),
    # Auth
    ("JWT Token",                re.compile(r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*')),
    ("OAuth Client Secret",      re.compile(r'(?i)client_secret[\'"\s:=]+[a-zA-Z0-9\-_.~]{10,100}')),
    ("OAuth Client ID",          re.compile(r'(?i)client_id[\'"\s:=]+[a-zA-Z0-9\-_.~]{10,100}')),
    ("Bearer Token",             re.compile(r'Bearer\s+[a-zA-Z0-9\-._~+/]+=*')),
    ("Authorization Header",     re.compile(r'(?i)Authorization[\'"\s:=]+[\'"][A-Za-z0-9\-._~+/=]{20,}[\'"]')),
    # Generic creds
    ("Password Assignment",      re.compile(r'(?i)(password|passwd|pwd)[\'"\s:=]+[\'"][^\s\'"]{4,100}[\'"]')),
    ("API Key in Variable",      re.compile(r'(?i)(api[_-]?key)[\'"\s:=]+[\'"][a-zA-Z0-9\-_.]{8,100}[\'"]')),
    ("Secret in Variable",       re.compile(r'(?i)(secret)[\'"\s:=]+[\'"][a-zA-Z0-9\-_.]{8,100}[\'"]')),
    ("Access Token Variable",    re.compile(r'(?i)(access_token|accesstoken)[\'"\s:=]+[\'"][a-zA-Z0-9\-_.]{8,200}[\'"]')),
    ("Private Key Header",       re.compile(r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----')),
    # Databases
    ("MongoDB URI",              re.compile(r'mongodb(\+srv)?://[^\s\'"<>]+')),
    ("PostgreSQL URI",           re.compile(r'postgres(?:ql)?://[^\s\'"<>]+')),
    ("MySQL URI",                re.compile(r'mysql://[^\s\'"<>]+')),
    ("Redis URI",                re.compile(r'redis://[^\s\'"<>]+')),
    ("JDBC URL",                 re.compile(r'jdbc:\w+://[^\s\'"<>]+')),
    ("AWS RDS Host",             re.compile(r'[a-z0-9\-]+\.rds\.amazonaws\.com')),
    # Infrastructure
    ("Internal IP Address",      re.compile(r'(?<!\d)(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?!\d)')),
    ("Localhost Reference",      re.compile(r'http://localhost:[0-9]{2,5}')),
    ("S3 Bucket URL",            re.compile(r'https?://[a-z0-9\-]+\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com')),
    ("Cloudinary URL",           re.compile(r'cloudinary://[0-9]+:[A-Za-z0-9\-_]+@[a-z0-9]+')),
    # E-commerce
    ("Shopify Access Token",     re.compile(r'shpat_[0-9a-fA-F]{32}')),
    ("Shopify Shared Secret",    re.compile(r'shpss_[0-9a-fA-F]{32}')),
    # Misc
    ("Heroku API Key",           re.compile(r'[hH]eroku.{0,10}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')),
    ("Linear API Key",           re.compile(r'lin_api_[a-zA-Z0-9]{40}')),
    ("Algolia API Key",          re.compile(r'(?i)algolia.{0,20}[\'"][a-zA-Z0-9]{32}[\'"]')),
    ("Dropbox Token",            re.compile(r'sl\.[A-Za-z0-9_\-]{20,100}')),
    ("npm Token",                re.compile(r'npm_[A-Za-z0-9]{36}')),
]

# ─── Banner ───────────────────────────────────────────────────────────────────
BANNER = f"""
{CYAN}{BOLD}
  ╔══════════════════════════════════════════════════════════╗
  ║   ██╗███████╗    ███████╗ ██████╗ █████╗ ██╗   ██╗     ║
  ║   ██║██╔════╝    ██╔════╝██╔════╝██╔══██╗██║   ██║     ║
  ║   ██║███████╗    ███████╗██║     ███████║██║   ██║     ║
  ║██  ██║╚════██║   ╚════██║██║     ██╔══██║╚██╗ ██╔╝     ║
  ║╚█████╔╝███████║  ███████║╚██████╗██║  ██║ ╚████╔╝      ║
  ║ ╚════╝ ╚══════╝  ╚══════╝ ╚═════╝╚═╝  ╚═╝  ╚═══╝      ║
  ║                                                          ║
  ║   {YELLOW}Secret Scavenger v2.0  —  CTF / Bug Bounty Edition{CYAN}   ║
  ║   {DIM}Crawl → Collect JS → Scan for Secrets{CYAN}                ║
  ╚══════════════════════════════════════════════════════════╝
{RESET}"""

# ─── Katana crawler ──────────────────────────────────────────────────────────

def check_katana() -> str | None:
    """Return the path to katana binary, or None if not found."""
    path = shutil.which("katana")
    if path:
        return path
    # common manual install locations
    for candidate in [
        "/usr/local/bin/katana",
        "/usr/bin/katana",
        f"{__import__('os').path.expanduser('~')}/go/bin/katana",
        f"{__import__('os').path.expanduser('~')}/.local/bin/katana",
    ]:
        if __import__('os').path.isfile(candidate):
            return candidate
    return None


def crawl_with_katana(
    target_url: str,
    depth: int = 3,
    headless: bool = False,
    js_crawl: bool = True,
    timeout: int = 10,
    known_files: bool = True,
    extra_headers: list[str] | None = None,
) -> list[str]:
    """
    Run katana against target_url and return a deduplicated list of .js URLs.
    Streams katana's output live to the console so the user can watch progress.
    """
    katana_bin = check_katana()
    if not katana_bin:
        print(f"\n  {RED}[✗] katana not found in PATH.{RESET}")
        print(f"  {YELLOW}    Install it with:{RESET}")
        print(f"  {DIM}    go install github.com/projectdiscovery/katana/cmd/katana@latest{RESET}")
        print(f"  {DIM}    Then make sure ~/go/bin is in your PATH.{RESET}\n")
        sys.exit(1)

    cmd = [
        katana_bin,
        "-u", target_url,
        "-d", str(depth),
        "-timeout", str(timeout),
        "-silent",          # only print discovered URLs to stdout
        "-nc",              # no color in katana output (we handle colors)
        "-f", "url",        # output only the url field
    ]
    if js_crawl:
        cmd.append("-jc")          # parse JS files for embedded endpoints
    if headless:
        cmd.extend(["-headless"])  # enable headless Chrome rendering
    if known_files:
        cmd.extend(["-kf", "all"]) # also crawl robots.txt / sitemap.xml
    if extra_headers:
        for h in extra_headers:
            cmd.extend(["-H", h])

    print(f"  {CYAN}[~] Katana crawling {BOLD}{target_url}{RESET}")
    print(f"  {DIM}    depth={depth}  js-crawl={js_crawl}  headless={headless}  known-files={known_files}{RESET}")
    print(f"  {DIM}    cmd: {' '.join(cmd)}{RESET}\n")

    js_urls: set[str] = set()
    total_seen = 0

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,   # suppress katana noise; we show our own status
            text=True,
            bufsize=1,
        )

        for line in proc.stdout:
            url = line.strip()
            if not url:
                continue
            total_seen += 1
            # Show every URL being discovered live
            display = url if len(url) <= 70 else url[:67] + "…"
            sys.stdout.write(f"\r  {DIM}[crawl] {total_seen:>4} found │ {display:<72}{RESET}  ")
            sys.stdout.flush()

            if url.endswith(".js") or ".js?" in url or ".js#" in url:
                js_urls.add(url)

        proc.wait()
        sys.stdout.write("\r" + " " * 100 + "\r")  # clear the live line

        if proc.returncode != 0:
            err = proc.stderr.read().strip()
            print(f"  {YELLOW}[!] katana exited with code {proc.returncode}{RESET}")
            if err:
                print(f"  {YELLOW}    {err[:200]}{RESET}")

    except FileNotFoundError:
        print(f"  {RED}[✗] Could not execute katana. Is it installed and in PATH?{RESET}")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n  {YELLOW}[!] Crawl interrupted — continuing with {len(js_urls)} JS file(s) collected so far.{RESET}")
        try:
            proc.terminate()
        except Exception:
            pass

    js_list = sorted(js_urls)
    print(f"  {GREEN}[✓] Crawl done — {BOLD}{total_seen}{RESET}{GREEN} URLs seen, "
          f"{BOLD}{len(js_list)}{RESET}{GREEN} JS file(s) extracted.{RESET}\n")
    return js_list


# ─── Fetch + Scan helpers ─────────────────────────────────────────────────────

def fetch_url(url: str, timeout: int = 8, insecure: bool = False):
    """Return (content_str, None) on success or (None, error_str) on failure."""
    try:
        headers = {"User-Agent": "Mozilla/5.0 (JS-Secret-Scavenger/2.0)"}
        req = Request(url.strip(), headers=headers)
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read().decode("utf-8", errors="replace"), None
    except HTTPError as e:
        return None, f"HTTP {e.code}"
    except URLError as e:
        return None, str(e.reason)
    except Exception as e:
        return None, str(e)


def scan_content(content: str) -> dict[str, list[str]]:
    findings: dict[str, list[str]] = {}
    for label, pattern in PATTERNS:
        matches = pattern.findall(content)
        if matches:
            unique = list(dict.fromkeys(
                m if isinstance(m, str) else m[0] for m in matches
            ))
            findings[label] = [m[:120] + ("…" if len(m) > 120 else "") for m in unique]
    return findings


def truncate(s: str, n: int = 80) -> str:
    return s if len(s) <= n else s[:n] + "…"


def print_result(url: str, findings: dict, error: str | None = None) -> None:
    if error:
        print(f"  {YELLOW}[!]{RESET} {DIM}{url}{RESET}")
        print(f"       {YELLOW}↳ Error: {error}{RESET}")
        return
    if findings:
        print(f"\n  {GREEN}{BOLD}[ + ]{RESET} {CYAN}{BOLD}{url}{RESET}")
        for label, matches in findings.items():
            print(f"       {MAGENTA}→ {label}:{RESET}")
            for m in matches:
                print(f"            {WHITE}{truncate(m)}{RESET}")
    else:
        print(f"  {DIM}[ - ] {url}{RESET}")


# ─── Scan loop ────────────────────────────────────────────────────────────────

def run_scan(urls: list[str], timeout: int, insecure: bool) -> dict:
    total    = len(urls)
    hits     = 0
    errors   = 0
    all_data = {}

    plural = "endpoint" if total == 1 else "endpoints"
    print(f"{BOLD}{WHITE}  ┌─ Scanning {CYAN}{total}{WHITE} {plural} for secrets…{RESET}")
    print(f"  {DIM}│  Patterns: {len(PATTERNS)}   Timeout: {timeout}s   "
          f"SSL verify: {'OFF ⚠' if insecure else 'ON'}{RESET}")
    print(f"  {WHITE}└{'─' * 54}{RESET}\n")

    for idx, url in enumerate(urls, 1):
        counter = f"{DIM}[{idx}/{total}]{RESET}"
        sys.stdout.write(f"\r  {counter} Fetching {url[:62]}{'…' if len(url) > 62 else ''}   ")
        sys.stdout.flush()

        content, err = fetch_url(url, timeout=timeout, insecure=insecure)
        sys.stdout.write("\r" + " " * 100 + "\r")

        if err:
            print_result(url, {}, error=err)
            errors += 1
            all_data[url] = {"error": err}
        else:
            findings = scan_content(content)
            print_result(url, findings)
            all_data[url] = findings
            if findings:
                hits += 1

    # Summary
    clean = total - hits - errors
    print(f"\n  {WHITE}{'─' * 56}{RESET}")
    print(f"  {BOLD}  Scan Complete{RESET}")
    print(f"  {'─' * 56}")
    print(f"   {WHITE}Total scanned : {CYAN}{BOLD}{total}{RESET}")
    print(f"   {GREEN}Secrets found : {BOLD}{hits}{RESET}")
    print(f"   {DIM}Clean         : {clean}{RESET}")
    if errors:
        print(f"   {YELLOW}Errors        : {errors}{RESET}")
    print(f"  {WHITE}{'─' * 56}{RESET}\n")

    if hits:
        print(f"  {GREEN}{BOLD}[✓] {hits} endpoint(s) leaked secrets — happy hunting!{RESET}\n")
    else:
        print(f"  {DIM}[·] No secrets found in this batch.{RESET}\n")

    return all_data


def save_output(path: str, all_data: dict) -> None:
    with open(path, "w") as out:
        out.write(f"JS Secret Scavenger — Results\n{'=' * 60}\n\n")
        for url, data in all_data.items():
            if isinstance(data, dict) and "error" in data:
                out.write(f"[ERROR] {url}\n  ↳ {data['error']}\n\n")
            elif data:
                out.write(f"[FOUND] {url}\n")
                for label, matches in data.items():
                    out.write(f"  → {label}:\n")
                    for m in matches:
                        out.write(f"      {m}\n")
                out.write("\n")
            else:
                out.write(f"[CLEAN] {url}\n")
    print(f"  {CYAN}[✎] Results saved to: {path}{RESET}\n")


# ─── Argument parser ──────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="JS Secret Scavenger — crawl a site or scan a list of JS endpoints",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            EXAMPLES:
              # Crawl mode (Katana auto-discovers JS files)
              python js_secret_scavenger.py -u https://target.com
              python js_secret_scavenger.py -u https://target.com -d 5 --headless
              python js_secret_scavenger.py -u https://target.com -H "Cookie: session=abc123"

              # File mode (pre-collected JS URL list)
              python js_secret_scavenger.py -f endpoints.txt
              python js_secret_scavenger.py -f endpoints.txt -o results.txt -k

              # Both modes support -o, -k, --timeout, --no-banner
        """)
    )

    # Input — mutually exclusive: URL or file
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("-u", "--url",  metavar="URL",
                     help="Target URL to crawl with Katana (crawl mode)")
    src.add_argument("-f", "--file", metavar="FILE",
                     help="File containing JS endpoint URLs, one per line (file mode)")

    # Crawl-mode options
    crawl = parser.add_argument_group("Crawl mode options (only used with -u)")
    crawl.add_argument("-d", "--depth",    type=int, default=3,
                       help="Katana crawl depth (default: 3)")
    crawl.add_argument("--headless",       action="store_true",
                       help="Use headless Chrome rendering via Katana (slower, finds more)")
    crawl.add_argument("--no-js-crawl",    action="store_true",
                       help="Disable Katana's built-in JS endpoint extraction (-jc)")
    crawl.add_argument("--no-known-files", action="store_true",
                       help="Don't crawl robots.txt / sitemap.xml")
    crawl.add_argument("-H", "--header",   action="append", dest="headers", metavar="HEADER",
                       help="Extra header to send during crawl, e.g. 'Cookie: session=abc' (repeatable)")

    # Shared options
    parser.add_argument("-o", "--output",   default=None,
                        help="Save findings to this file")
    parser.add_argument("--timeout",        type=int, default=8,
                        help="HTTP fetch timeout in seconds (default: 8)")
    parser.add_argument("-k", "--insecure", action="store_true",
                        help="Skip SSL certificate verification (like curl -k)")
    parser.add_argument("--no-banner",      action="store_true",
                        help="Suppress ASCII banner")

    return parser.parse_args()


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    if not args.no_banner:
        print(BANNER)

    # ── Crawl mode ────────────────────────────────────────────────────────────
    if args.url:
        # Announce katana status
        katana_path = check_katana()
        if katana_path:
            print(f"  {DIM}[*] katana found at: {katana_path}{RESET}\n")
        # crawl_with_katana will exit(1) if not found

        urls = crawl_with_katana(
            target_url   = args.url,
            depth        = args.depth,
            headless     = args.headless,
            js_crawl     = not args.no_js_crawl,
            timeout      = args.timeout,
            known_files  = not args.no_known_files,
            extra_headers= args.headers,
        )
        if not urls:
            print(f"  {YELLOW}[!] Katana found no JS files at {args.url}{RESET}")
            print(f"  {DIM}    Try --headless or a greater -d depth.{RESET}\n")
            sys.exit(0)

    # ── File mode ─────────────────────────────────────────────────────────────
    else:
        try:
            with open(args.file, "r") as f:
                urls = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except FileNotFoundError:
            print(f"  {RED}[✗] File not found: {args.file}{RESET}")
            sys.exit(1)

        if not urls:
            print(f"  {YELLOW}[!] No URLs found in {args.file}{RESET}")
            sys.exit(0)

    # ── Scan ──────────────────────────────────────────────────────────────────
    all_data = run_scan(urls, timeout=args.timeout, insecure=args.insecure)

    if args.output:
        save_output(args.output, all_data)


if __name__ == "__main__":
    main()
