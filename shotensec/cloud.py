"""Shoten hosted client: device login, whoami, logout and the explicit scan upload.

Two credential sources, never mixed on disk:
- Interactive users run `shotensec login` (OAuth 2.0 device grant, RFC 8628). The
  scoped access/refresh pair is stored in `~/.config/shotensec/credentials.json`
  (directory 0700, file 0600, no symlinks, atomic replace).
- Headless CI/CD sets `SHOTEN_API_KEY` in the pipeline's secret store. That key
  is read from the environment only; this module never writes it to disk.
  When both exist the environment key wins, so a pipeline is never silently
  running as a developer's personal login.

The collector itself stays offline; only these explicit commands talk to the API,
and `scan` uploads only after `--confirm-upload`.
"""
import hashlib
import http.client
import json
import gzip
import os
import stat
import sys
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import __version__

DEFAULT_API = 'https://api.shotensec.com'
DEFAULT_DASHBOARD = 'https://www.shotensec.com'
CREDENTIALS = 'credentials.json'
REFRESH_MARGIN = 60
DEFAULT_TIMEOUT = 30
DEFAULT_CONNECT_TIMEOUT = 15
UPLOAD_TIMEOUT = 180
UPLOAD_CONNECT_TIMEOUT = 15
MAX_RATE_LIMIT_RETRIES = 5
RATE_LIMIT_MAX_SLEEP = 60


def package_version():
    # The imported code is authoritative, including source checkouts where an
    # older installed distribution may still leave stale egg-info metadata.
    return __version__


USER_AGENT = f'shotensec-cli/{package_version()}'
CLOUDFLARE_MARKERS = ('error code: 1010', 'error code 1010', 'error 1010', 'error: 1010')


class CloudError(Exception):
    def __init__(self, code, message=None, status=None):
        super().__init__(message or code)
        self.code, self.status = code, status


# ---------------------------------------------------------------- configuration

def api_base(env=None):
    env = os.environ if env is None else env
    base = env.get('SHOTEN_API_URL', DEFAULT_API).rstrip('/')
    parsed = urllib.parse.urlparse(base)
    local = parsed.hostname in ('127.0.0.1', 'localhost', '::1')
    if parsed.scheme != 'https' and not (parsed.scheme == 'http' and local):
        raise CloudError('insecure_api_url', 'SHOTEN_API_URL must use https (http only for localhost)')
    return base


def dashboard_base(env=None):
    env = os.environ if env is None else env
    explicit = (env.get('SHOTEN_DASHBOARD_URL') or '').strip().rstrip('/')
    if explicit:
        parsed = urllib.parse.urlparse(explicit)
        local = parsed.hostname in ('127.0.0.1', 'localhost', '::1')
        if parsed.scheme != 'https' and not (parsed.scheme == 'http' and local):
            raise CloudError('insecure_dashboard_url',
                             'SHOTEN_DASHBOARD_URL must use https (http only for localhost)')
        return explicit
    base = api_base(env)
    parsed = urllib.parse.urlparse(base)
    host = parsed.hostname or ''
    if host == 'api.shotensec.com':
        return DEFAULT_DASHBOARD
    if host.startswith('api.'):
        netloc = f'www.{host[4:]}'
        if parsed.port:
            netloc = f'{netloc}:{parsed.port}'
        return f'{parsed.scheme}://{netloc}'
    return DEFAULT_DASHBOARD


def scan_report_url(scan_id, env=None):
    if not scan_id:
        return None
    encoded = urllib.parse.quote(str(scan_id), safe='')
    return f'{dashboard_base(env)}/app#scans/{encoded}'


def config_dir(env=None):
    env = os.environ if env is None else env
    if env.get('SHOTENSEC_CONFIG_DIR'):
        return Path(env['SHOTENSEC_CONFIG_DIR'])
    base = env.get('XDG_CONFIG_HOME') or str(Path.home() / '.config')
    return Path(base) / 'shotensec'


# ---------------------------------------------------------------- credential store

def _secure_dir(path):
    if path.is_symlink():
        raise CloudError('unsafe_config_dir', f'{path} is a symlink; refusing to store credentials')
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.stat()
    if hasattr(os, 'getuid') and st.st_uid != os.getuid():
        raise CloudError('unsafe_config_dir', f'{path} is owned by another user')
    os.chmod(path, 0o700)
    return path


def save_credentials(data, env=None):
    directory = _secure_dir(config_dir(env))
    target = directory / CREDENTIALS
    temp = directory / f'.{CREDENTIALS}.{os.getpid()}.tmp'
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(temp, flags, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, sort_keys=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, target)
    except BaseException:
        if temp.exists():
            temp.unlink()
        raise
    return target


def load_credentials(env=None):
    target = config_dir(env) / CREDENTIALS
    try:
        fd = os.open(target, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    except FileNotFoundError:
        return None
    except OSError:
        raise CloudError('unsafe_credentials', f'{target} cannot be opened safely (symlink?)') from None
    with os.fdopen(fd) as f:
        st = os.fstat(f.fileno())
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise CloudError('unsafe_credentials',
                             f'{target} is readable by other users; run: chmod 600 {target}')
        try:
            data = json.load(f)
        except ValueError:
            raise CloudError('corrupt_credentials', f'{target} is not valid JSON; run shotensec logout') from None
    if not isinstance(data, dict) or not str(data.get('access_token', '')).startswith('shoten_at_'):
        raise CloudError('corrupt_credentials', f'{target} is not a Shoten login; run shotensec logout')
    return data


def delete_credentials(env=None):
    target = config_dir(env) / CREDENTIALS
    try:
        target.unlink()
        return True
    except FileNotFoundError:
        return False


# ---------------------------------------------------------------- transport

class _SplitTimeoutConnection(http.client.HTTPConnection):
    """Apply a short connect budget, then the longer request/read budget."""

    connect_timeout = None

    def connect(self):
        read_timeout = self.timeout
        if self.connect_timeout is not None:
            self.timeout = self.connect_timeout
        try:
            super().connect()
        finally:
            self.timeout = read_timeout
            if self.sock is not None:
                try:
                    self.sock.settimeout(read_timeout)
                except OSError:
                    pass


class _SplitTimeoutHTTPSConnection(_SplitTimeoutConnection, http.client.HTTPSConnection):
    pass


class _SplitTimeoutHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, connect_timeout):
        super().__init__()
        self.connect_timeout = connect_timeout

    def http_open(self, req):
        conn = type('_Conn', (_SplitTimeoutConnection,), {'connect_timeout': self.connect_timeout})
        return self.do_open(conn, req)


class _SplitTimeoutHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, connect_timeout):
        super().__init__()
        self.connect_timeout = connect_timeout

    def https_open(self, req):
        conn = type('_Conn', (_SplitTimeoutHTTPSConnection,), {'connect_timeout': self.connect_timeout})
        return self.do_open(conn, req, context=self._context)


def _open(request, timeout, connect_timeout):
    if connect_timeout is None or connect_timeout >= timeout:
        return urllib.request.urlopen(request, timeout=timeout)
    opener = urllib.request.build_opener(_SplitTimeoutHTTPHandler(connect_timeout),
                                         _SplitTimeoutHTTPSHandler(connect_timeout))
    return opener.open(request, timeout=timeout)


def urllib_transport(method, url, body=None, headers=None, timeout=DEFAULT_TIMEOUT, connect_timeout=None):
    data = json.dumps(body).encode() if body is not None else None
    merged = {'User-Agent': USER_AGENT, 'Accept': 'application/json'}
    if data is not None:
        merged['Content-Type'] = 'application/json'
    merged.update(headers or {})
    # The Cloudflare edge rejects a missing/foreign UA with Error 1010; always send ours.
    merged['User-Agent'] = USER_AGENT
    if (method == 'POST' and urllib.parse.urlsplit(url).path == '/v1/scans'
            and data is not None and len(data) > 1_000_000):
        data = gzip.compress(data, compresslevel=1, mtime=0)
        merged['Content-Encoding'] = 'gzip'
    request = urllib.request.Request(url, data=data, method=method, headers=merged)
    try:
        with _open(request, timeout, connect_timeout) as response:
            return response.status, json.loads(response.read() or b'{}')
    except urllib.error.HTTPError as exc:
        retry_after = exc.headers.get('Retry-After') if exc.headers else None
        raw = exc.read() or b''
        try:
            payload = json.loads(raw or b'{}')
        except ValueError:
            payload = {'error': 'http_error', 'body': raw.decode('utf-8', 'replace')[:2048]}
        if retry_after is not None and isinstance(payload, dict):
            payload.setdefault('_retry_after_header', retry_after)
        return exc.code, payload
    except (urllib.error.URLError, OSError, ValueError):
        raise CloudError('network_error', 'could not reach the Shoten API') from None


def cloudflare_blocked(status, payload):
    if status != 403:
        return False
    fields = payload.values() if isinstance(payload, dict) else []
    body = ' '.join(str(v) for v in fields if isinstance(v, str)).lower()
    return any(marker in body for marker in CLOUDFLARE_MARKERS) or 'just a moment' in body


def _http_error(status, payload, default='request_failed'):
    payload = payload if isinstance(payload, dict) else {}
    if cloudflare_blocked(status, payload):
        return CloudError('cloudflare_blocked',
                          'the API returned HTTP 403 (Cloudflare Error 1010): the Shoten CLI blocks '
                          'requests without a recognised User-Agent; update shotensec and retry',
                          status=status)
    return CloudError(payload.get('error', default), payload.get('message'), status=status)


def canonical_bundle_sha256(bundle):
    """Stable digest of the canonical bundle bytes."""
    canonical = json.dumps(bundle, sort_keys=True, ensure_ascii=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def scan_idempotency_key(bundle, mode):
    """Idempotency-Key for one upload attempt: sha256(bundle_sha + mode + uuid4()).

    Generated once per `upload_scan` call, so an in-call retry after a socket
    timeout collapses onto the same scan, while a deliberate rescan of the same
    repo (or a free -> full upgrade) is a new row rather than a replay of an old
    failed/deleted/stale one (P1-4, Wave 3 audit).
    """
    seed = f'{canonical_bundle_sha256(bundle)}:{mode}:{uuid.uuid4().hex}'
    return hashlib.sha256(seed.encode('utf-8')).hexdigest()


def default_client_name():
    # 0.2.7: generic label; the machine hostname is no longer sent. Use
    # `shotensec login --client-name <label>` to name a device explicitly.
    return 'shotensec-cli'


class Client:
    def __init__(self, env=None, transport=None, sleep=time.sleep, clock=time.time, out=None,
                 max_rate_limit_retries=MAX_RATE_LIMIT_RETRIES):
        self.env = os.environ if env is None else env
        self.base = api_base(self.env)
        self.transport = transport or urllib_transport
        self.sleep, self.clock = sleep, clock
        self.out = out or sys.stderr
        self.max_rate_limit_retries = max_rate_limit_retries

    def _invoke(self, method, path, body, headers, timeout, connect_timeout):
        args = (method, self.base + path, body, headers)
        try:
            result = self.transport(*args, timeout=timeout, connect_timeout=connect_timeout)
        except TypeError:
            # Simple injected transports keep the historical four-argument form.
            result = self.transport(*args)
        # Accept an optional third element (response headers) from richer transports.
        if isinstance(result, tuple) and len(result) == 3:
            status, payload, response_headers = result
            if isinstance(payload, dict) and response_headers:
                retry_after = response_headers.get('Retry-After', response_headers.get('retry-after'))
                if retry_after is not None:
                    payload.setdefault('_retry_after_header', retry_after)
            return status, payload
        return result

    def _retry_after(self, payload, default):
        payload = payload if isinstance(payload, dict) else {}
        value = payload.get('_retry_after_header', payload.get('retry_after'))
        if value is None:
            return default
        try:
            seconds = float(value)
        except (TypeError, ValueError):
            try:
                target = parsedate_to_datetime(str(value))
                if target.tzinfo is None:
                    target = target.replace(tzinfo=timezone.utc)
                seconds = (target - datetime.fromtimestamp(self.clock(), timezone.utc)).total_seconds()
            except (TypeError, ValueError, OverflowError):
                return default
        return max(0.0, min(float(seconds), RATE_LIMIT_MAX_SLEEP))

    def call(self, method, path, body=None, token=None, headers=None, timeout=DEFAULT_TIMEOUT,
             connect_timeout=DEFAULT_CONNECT_TIMEOUT, retry_429=True):
        merged = {'Authorization': 'Bearer ' + token} if token else {}
        merged.update(headers or {})
        attempts = max(0, int(self.max_rate_limit_retries))
        for attempt in range(attempts + 1):
            status, payload = self._invoke(method, path, body, merged, timeout, connect_timeout)
            if status != 429 or not retry_429:
                return status, payload
            retry_after = self._retry_after(payload, min(2 ** attempt, 30))
            if attempt >= attempts:
                message = payload.get('message') if isinstance(payload, dict) else None
                raise CloudError(payload.get('error', 'too_many_concurrent_scans') if isinstance(payload, dict)
                                 else 'too_many_concurrent_scans',
                                 message or f'another scan is already running; retry after {retry_after:g}s',
                                 status=429)
            print(f'Another scan is running; waiting {retry_after:g}s before retry '
                  f'({attempt + 1}/{attempts})...', file=self.out)
            self.sleep(retry_after)
        return status, payload

    # ------------------------------------------------------------ auth source

    def auth_token(self):
        """(source, bearer). CI key from the environment beats a stored login."""
        key = self.env.get('SHOTEN_API_KEY')
        if key:
            if not key.startswith('shoten_sk_'):
                raise CloudError('invalid_api_key_env', 'SHOTEN_API_KEY is not a Shoten API key')
            return 'api_key', key
        creds = load_credentials(self.env)
        if creds is None:
            raise CloudError('not_logged_in', 'not logged in: run `shotensec login` (or set SHOTEN_API_KEY in CI)')
        if creds.get('access_expires_at', 0) - REFRESH_MARGIN <= self.clock():
            creds = self.refresh(creds)
        return 'device_token', creds['access_token']

    def refresh(self, creds):
        status, payload = self.call('POST', '/v1/auth/token/refresh', {'refresh_token': creds.get('refresh_token')})
        if status != 200:
            if cloudflare_blocked(status, payload):
                raise _http_error(status, payload)
            delete_credentials(self.env)
            raise CloudError('session_expired', 'login expired or revoked: run `shotensec login` again')
        return self._store(payload)

    def _store(self, payload):
        now = self.clock()
        creds = dict(access_token=payload['access_token'], refresh_token=payload['refresh_token'],
                     access_expires_at=int(now + payload['expires_in']),
                     refresh_expires_at=int(now + payload.get('refresh_expires_in', 0)),
                     scope=payload.get('scope'), account_id=payload.get('account_id'),
                     email=payload.get('email'), api=self.base)
        save_credentials(creds, self.env)
        return creds

    # ------------------------------------------------------------ commands

    def login(self, client_name=None, max_wait=None):
        if self.env.get('SHOTEN_API_KEY'):
            print('note: SHOTEN_API_KEY is set and will keep taking precedence over this login '
                  '(unset it outside CI).', file=self.out)
        status, start = self.call('POST', '/v1/auth/device/start', {'client_name': client_name or default_client_name()})
        if status != 200:
            raise _http_error(status, start, 'device_start_failed')
        print(f"To sign in, open {start['verification_uri']}\nand enter the code: {start['user_code']}\n"
              f"(direct link: {start['verification_uri_complete']})\nWaiting for approval…", file=self.out)
        interval = int(start.get('interval', 5))
        deadline = self.clock() + min(int(start.get('expires_in', 600)), max_wait or 10**9)
        while self.clock() < deadline:
            self.sleep(interval)
            status, payload = self.call('POST', '/v1/auth/device/poll', {'device_code': start['device_code']})
            if status == 200:
                creds = self._store(payload)
                print(f"Logged in as {creds.get('email') or creds.get('account_id')}.", file=self.out)
                print(session_expiry_text(creds), file=self.out)
                self.print_quota_best_effort(token=creds['access_token'])
                return creds
            error = payload.get('error')
            if error == 'authorization_pending':
                continue
            if error == 'slow_down':
                interval = int(payload.get('interval', interval + 5))
                continue
            if error == 'access_denied':
                raise CloudError('access_denied', 'the sign-in request was denied')
            if error == 'expired_token':
                raise CloudError('expired_token', 'the code expired; run `shotensec login` again')
            raise CloudError(error or 'login_failed', status=status)
        raise CloudError('expired_token', 'the code expired; run `shotensec login` again')

    def whoami(self):
        source, token = self.auth_token()
        status, payload = self.call('GET', '/v1/account', token=token)
        if status != 200:
            raise _http_error(status, payload, 'whoami_failed')
        payload['credential_source'] = 'SHOTEN_API_KEY (environment)' if source == 'api_key' else 'shotensec login'
        if source != 'api_key':
            creds = load_credentials(self.env) or {}
            if creds.get('refresh_expires_at'):
                payload['login_refresh_expires_at'] = int(creds['refresh_expires_at'])
        return payload

    def print_quota_best_effort(self, token=None):
        """One short account request, no refresh, retries, or collection dependency."""
        try:
            if token is None:
                token = self.env.get('SHOTEN_API_KEY')
                if not token:
                    creds = load_credentials(self.env)
                    if not creds or creds.get('access_expires_at', 0) <= self.clock():
                        return None
                    token = creds.get('access_token')
            if not token:
                return None
            status, info = self.call('GET', '/v1/account', token=token,
                                     timeout=2, connect_timeout=2, retry_429=False)
            if status != 200 or not isinstance(info, dict):
                print('Account quota unavailable; run `shoten status` before choosing a scan mode.', file=self.out)
                return None
            print(quota_summary(info), file=self.out)
            return info
        except (CloudError, OSError, ValueError, TimeoutError):
            print('Account quota unavailable; run `shoten status` before choosing a scan mode.', file=self.out)
            return None

    def logout(self):
        creds = None
        try:
            creds = load_credentials(self.env)
        except CloudError:
            pass
        server = 'not_logged_in'
        if creds:
            try:
                status, _ = self.call('POST', '/v1/auth/logout', {'refresh_token': creds.get('refresh_token')},
                                      token=creds.get('access_token'))
                server = 'revoked' if status == 200 else 'server_error'
            except CloudError:
                server = 'unreachable'
        removed = delete_credentials(self.env)
        return {'server': server, 'local_credentials_removed': removed,
                'api_key_env_still_set': bool(self.env.get('SHOTEN_API_KEY'))}

    def upload_scan(self, bundle, mode='free', wait=True, timeout=900, idempotency_key=None,
                    upload_timeout=UPLOAD_TIMEOUT, connect_timeout=UPLOAD_CONNECT_TIMEOUT):
        _, token = self.auth_token()
        # P1-4 (Wave 3 audit): one fresh key per upload_scan invocation. Retries of
        # this same upload reuse it, while a rescan of an unchanged repo (or a
        # free -> full upgrade) gets a new one instead of replaying the old row.
        key = idempotency_key or scan_idempotency_key(bundle, mode)
        headers = {'Idempotency-Key': key}
        body = {'bundle': bundle, 'mode': mode, 'authorization_confirmed': True}
        try:
            status, payload = self.call('POST', '/v1/scans', body, token=token, headers=headers,
                                        timeout=upload_timeout, connect_timeout=connect_timeout)
        except CloudError as exc:
            if exc.code != 'network_error':
                raise
            # The server may have accepted the upload before the socket timed out.
            # The same Idempotency-Key makes the retry collapse onto that scan.
            print('upload interrupted after sending; retrying once with the same '
                  'Idempotency-Key...', file=self.out)
            try:
                status, payload = self.call('POST', '/v1/scans', body, token=token, headers=headers,
                                            timeout=upload_timeout, connect_timeout=connect_timeout)
            except CloudError as retry_exc:
                if retry_exc.code != 'network_error':
                    raise
                recovered = self._recover_scan(token, key)
                if recovered is None:
                    raise retry_exc
                status, payload = 200, recovered
        if status not in (200, 202):
            raise _http_error(status, payload, 'scan_rejected')
        if not isinstance(payload, dict):
            raise CloudError('scan_rejected', 'upload response was not a JSON object', status=status)
        if not wait:
            return payload
        scan_id = payload.get('id')
        if not scan_id:
            raise CloudError('scan_rejected', 'upload response did not include a scan id', status=status)
        return self._wait_scan(scan_id, token, timeout)

    def _recover_scan(self, token, key):
        """Best-effort recovery of an upload that timed out after the server accepted it."""
        try:
            status, listing = self.call('GET', '/v1/scans', token=token, retry_429=False)
        except CloudError:
            return None
        if status != 200 or not isinstance(listing, dict):
            return None
        items = listing.get('scans') or listing.get('items') or []
        if not isinstance(items, list):
            return None
        for item in items:
            if not isinstance(item, dict):
                continue
            if key in (item.get('idempotency_key'), item.get('bundle_sha256')):
                return dict(item, id=item.get('id')) if item.get('id') else None
        return None

    def _wait_scan(self, scan_id, token, timeout):
        deadline = self.clock() + timeout
        delay, start = 2, self.clock()
        last_status, last_queue, last_report = None, object(), start
        while True:
            status, view = self.call('GET', f'/v1/scans/{scan_id}', token=token)
            if status != 200:
                raise _http_error(status, view, 'scan_lookup_failed')
            if not isinstance(view, dict):
                raise CloudError('scan_lookup_failed', 'scan response was not a JSON object', status=status)
            current = view.get('status')
            queue = view.get('queue_position')
            now = self.clock()
            if current != last_status or queue != last_queue or now - last_report >= 10:
                detail = f', queue_position={queue}' if queue is not None else ''
                print(f'scan {scan_id}: {current}{detail} ({int(max(0, now - start))}s elapsed)',
                      file=self.out)
                last_status, last_queue, last_report = current, queue, now
            if current in ('completed', 'failed'):
                return view
            if now >= deadline:
                raise CloudError('scan_timeout', f'scan {scan_id} still {current}')
            self.sleep(delay)
            delay = min(delay * 2, 15)


def quota_summary(info):
    summary = (f"Account: {info.get('email') or info.get('account_id') or 'unknown'} | "
               f"Plan: {info.get('plan', 'unknown')} | "
               f"Free scans remaining: {info.get('free_scans_remaining', 'unknown')} | "
               f"Paid credits: {info.get('credits', 'unknown')} (1 credit per full scan)")
    if info.get('free_scans_remaining') == 0:
        summary += ' | Free scan already used (use --mode full, 1 credit)'
    if info.get('login_refresh_expires_at'):
        summary += ' | ' + session_expiry_text({'refresh_expires_at': info['login_refresh_expires_at']})
    return summary


def session_expiry_text(creds):
    """0.2.7 (G): the CLI login ends after a period without any refresh exchange."""
    at = int(creds.get('refresh_expires_at') or 0)
    if at <= 0:
        return 'Login expiry: unknown (server did not report it)'
    when = time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(at))
    return f'Login expires if unused until {when}; using the CLI before then renews it'


def write_history(root, bundle_text, view, receipt=None, clock=time.time, env=None):
    """Write private per-user history exactly once per scan; never overwrite."""
    stamp = time.strftime('%Y-%m-%dT%H-%M-%SZ', time.gmtime(clock()))
    env = os.environ if env is None else env
    # Explicit roots remain supported; defaults never derive from a scan scope.
    history = (Path(root) / '.shoten' / 'history') if root is not None else (
        Path(env.get('XDG_CACHE_HOME') or (Path.home() / '.cache')) / 'shoten' / 'history')
    import uuid
    _secure_dir(history)
    folder = history / (stamp + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    os.chmod(folder, 0o700)
    for name, content in (('bundle.json', bundle_text),
                          ('findings.json', json.dumps(view.get('findings'), indent=2, sort_keys=True)),
                          ('report.md', view.get('report') or ''),
                          ('scan.json', json.dumps({k: v for k, v in view.items() if k not in ('findings', 'report')},
                                                   indent=2, sort_keys=True)),
                          ('receipt.json', json.dumps(receipt, indent=2, sort_keys=True) if receipt else '')):
        if name == 'receipt.json' and not receipt:
            continue
        fd = os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(fd, 'w') as f:
            f.write(content)
    return folder
