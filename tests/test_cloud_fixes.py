"""P1 #9/#10 and P2 #6/#7: upload resilience, 429 backoff, User-Agent, progress."""
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shotensec import cloud  # noqa: E402

ENV = {'SHOTEN_API_KEY': 'shoten_sk_test_key'}


class FakeTransport:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, body=None, headers=None, timeout=None, connect_timeout=None):
        self.calls.append(dict(method=method, url=url, body=body, headers=dict(headers or {}),
                               timeout=timeout, connect_timeout=connect_timeout))
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def client(transport, **kwargs):
    kwargs.setdefault('env', ENV)
    kwargs.setdefault('sleep', lambda seconds: None)
    return cloud.Client(transport=transport, **kwargs)


BUNDLE = {'schema_version': 1, 'files': []}


class UploadTimeouts(unittest.TestCase):
    def test_upload_sends_a_fresh_per_call_idempotency_key_and_long_timeouts(self):
        transport = FakeTransport([(202, {'id': 'scan-1', 'status': 'queued'})])
        view = client(transport).upload_scan(BUNDLE, wait=False)
        self.assertEqual(view['id'], 'scan-1')
        call = transport.calls[0]
        key = call['headers']['Idempotency-Key']
        self.assertEqual(len(key), 64)
        int(key, 16)  # hex sha256
        self.assertNotEqual(key, cloud.canonical_bundle_sha256(BUNDLE))
        self.assertGreaterEqual(call['timeout'], 180)
        self.assertEqual(call['connect_timeout'], cloud.UPLOAD_CONNECT_TIMEOUT)
        self.assertLess(call['connect_timeout'], call['timeout'])

    def test_explicit_idempotency_key_wins(self):
        transport = FakeTransport([(202, {'id': 's', 'status': 'queued'})])
        client(transport).upload_scan(BUNDLE, wait=False, idempotency_key='manual-key')
        self.assertEqual(transport.calls[0]['headers']['Idempotency-Key'], 'manual-key')

    def test_network_error_retries_with_same_key_then_returns_scan(self):
        transport = FakeTransport([
            cloud.CloudError('network_error', 'dropped'),
            (202, {'id': 'scan-2', 'status': 'queued'}),
            (200, {'id': 'scan-2', 'status': 'completed'}),
        ])
        out = io.StringIO()
        view = client(transport, out=out).upload_scan(BUNDLE)
        self.assertEqual(view['status'], 'completed')
        posts = [c for c in transport.calls if c['method'] == 'POST']
        self.assertEqual(len(posts), 2)
        self.assertEqual(posts[0]['headers']['Idempotency-Key'], posts[1]['headers']['Idempotency-Key'])
        self.assertIn('retrying once', out.getvalue())

    def test_double_network_error_recovers_via_scan_listing(self):
        transport = FakeTransport([
            cloud.CloudError('network_error', 'dropped'),
            cloud.CloudError('network_error', 'dropped again'),
            (200, {'scans': [{'id': 'scan-9', 'idempotency_key': 'fixed-key'}]}),
            (200, {'id': 'scan-9', 'status': 'completed'}),
        ])
        with mock.patch.object(cloud, 'scan_idempotency_key', return_value='fixed-key'):
            view = client(transport).upload_scan(BUNDLE)
        self.assertEqual(view['id'], 'scan-9')
        self.assertEqual(transport.calls[2]['method'], 'GET')
        self.assertTrue(transport.calls[2]['url'].endswith('/v1/scans'))

    def test_rescan_of_an_unchanged_bundle_gets_a_new_key(self):
        transport = FakeTransport([(202, {'id': 'a', 'status': 'queued'}),
                                   (202, {'id': 'b', 'status': 'queued'})])
        c = client(transport)
        c.upload_scan(BUNDLE, wait=False)
        c.upload_scan(BUNDLE, wait=False)
        self.assertNotEqual(transport.calls[0]['headers']['Idempotency-Key'],
                            transport.calls[1]['headers']['Idempotency-Key'])

    def test_free_to_full_upgrade_changes_the_key_seed(self):
        with mock.patch.object(cloud.uuid, 'uuid4', return_value=mock.Mock(hex='deadbeef')):
            free = cloud.scan_idempotency_key(BUNDLE, 'free')
            full = cloud.scan_idempotency_key(BUNDLE, 'full')
        self.assertNotEqual(free, full)

    def test_unrecoverable_network_error_is_still_reported(self):
        transport = FakeTransport([
            cloud.CloudError('network_error', 'dropped'),
            cloud.CloudError('network_error', 'dropped again'),
            (500, {'error': 'boom'}),
        ])
        with self.assertRaises(cloud.CloudError) as ctx:
            client(transport).upload_scan(BUNDLE)
        self.assertEqual(ctx.exception.code, 'network_error')


class RateLimitBackoff(unittest.TestCase):
    def test_429_retry_after_json_is_printed_and_slept(self):
        sleeps = []
        transport = FakeTransport([
            (429, {'error': 'too_many_concurrent_scans', 'retry_after': 3}),
            (200, {'email': 'a@example.test', 'plan': 'free', 'credits': 1}),
        ])
        out = io.StringIO()
        status, payload = client(transport, sleep=sleeps.append, out=out).call('GET', '/v1/account')
        self.assertEqual(status, 200)
        self.assertEqual(sleeps, [3.0])
        self.assertIn('Another scan is running; waiting 3s', out.getvalue())

    def test_retry_after_header_is_read(self):
        sleeps = []
        transport = FakeTransport([
            (429, {'error': 'too_many_concurrent_scans', '_retry_after_header': '7'}),
            (200, {'ok': True}),
        ])
        client(transport, sleep=sleeps.append).call('GET', '/v1/x')
        self.assertEqual(sleeps, [7.0])

    def test_429_is_bounded_and_raises_clear_error(self):
        sleeps = []
        transport = FakeTransport([(429, {'error': 'too_many_concurrent_scans', 'retry_after': 1})] * 2)
        with self.assertRaises(cloud.CloudError) as ctx:
            client(transport, sleep=sleeps.append, max_rate_limit_retries=1).call('GET', '/v1/x')
        self.assertEqual(ctx.exception.code, 'too_many_concurrent_scans')
        self.assertIn('retry after', str(ctx.exception))
        self.assertEqual(len(sleeps), 1)

    def test_transport_may_return_response_headers_as_third_element(self):
        sleeps = []
        transport = FakeTransport([
            (429, {'error': 'too_many_concurrent_scans'}, {'Retry-After': '4'}),
            (200, {'ok': True}),
        ])
        client(transport, sleep=sleeps.append).call('GET', '/v1/x')
        self.assertEqual(sleeps, [4.0])

    def test_retry_after_http_date(self):
        sleeps = []
        transport = FakeTransport([
            (429, {'error': 'too_many_concurrent_scans', '_retry_after_header': 'Wed, 21 Oct 2015 07:28:00 GMT'}),
            (200, {'ok': True}),
        ])
        # A past HTTP date clamps to zero rather than blocking.
        client(transport, sleep=sleeps.append).call('GET', '/v1/x')
        self.assertEqual(sleeps, [0.0])


class TransportBehaviour(unittest.TestCase):
    def test_user_agent_always_has_version(self):
        self.assertRegex(cloud.USER_AGENT, r'^shotensec-cli/\d+\.\d+')

    def test_transport_forces_user_agent_and_split_timeouts(self):
        seen = {}

        class Response:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                return False
            def read(self):
                return b'{}'

        def fake_open(request, timeout, connect_timeout):
            seen['agent'] = request.get_header('User-agent')
            seen['timeout'] = timeout
            seen['connect'] = connect_timeout
            return Response()

        original = cloud._open
        cloud._open = fake_open
        try:
            cloud.urllib_transport('GET', 'https://api.example.test/v1/account',
                                   headers={'User-Agent': 'spoofed'}, timeout=180, connect_timeout=15)
        finally:
            cloud._open = original
        self.assertEqual(seen['agent'], cloud.USER_AGENT)
        self.assertEqual((seen['timeout'], seen['connect']), (180, 15))

    def test_retry_after_header_survives_http_error(self):
        import urllib.error

        def fake_open(request, timeout, connect_timeout):
            raise urllib.error.HTTPError('https://api.example.test/v1/scans', 429, 'Too Many',
                                         {'Retry-After': '9'}, io.BytesIO(b'{"error":"too_many_concurrent_scans"}'))

        original = cloud._open
        cloud._open = fake_open
        try:
            status, payload = cloud.urllib_transport('POST', 'https://api.example.test/v1/scans')
        finally:
            cloud._open = original
        self.assertEqual(status, 429)
        self.assertEqual(payload['_retry_after_header'], '9')

    def test_cloudflare_1010_403_is_named(self):
        self.assertTrue(cloud.cloudflare_blocked(403, {'error': 'http_error', 'body': 'error code: 1010'}))
        self.assertFalse(cloud.cloudflare_blocked(200, {}))
        transport = FakeTransport([(403, {'error': 'http_error', 'body': 'Cloudflare error code: 1010'})])
        with self.assertRaises(cloud.CloudError) as ctx:
            client(transport).whoami()
        self.assertEqual(ctx.exception.code, 'cloudflare_blocked')
        self.assertIn('1010', str(ctx.exception))

    def test_upload_403_cloudflare_is_named(self):
        transport = FakeTransport([(403, {'error': 'http_error', 'body': 'error code: 1010'})])
        with self.assertRaises(cloud.CloudError) as ctx:
            client(transport).upload_scan(BUNDLE, wait=False)
        self.assertEqual(ctx.exception.code, 'cloudflare_blocked')

    def test_polling_progress_reports_state_queue_and_elapsed(self):
        transport = FakeTransport([
            (202, {'id': 'scan-3', 'status': 'queued'}),
            (200, {'id': 'scan-3', 'status': 'running', 'queue_position': 2}),
            (200, {'id': 'scan-3', 'status': 'completed'}),
        ])
        out = io.StringIO()
        view = client(transport, out=out).upload_scan(BUNDLE)
        self.assertEqual(view['status'], 'completed')
        progress = out.getvalue()
        self.assertIn('scan scan-3: running, queue_position=2', progress)
        self.assertIn('elapsed', progress)
        self.assertIn('scan scan-3: completed', progress)


class HttpDate(unittest.TestCase):
    def test_retry_after_future_date_is_clamped_to_60s(self):
        sleeps = []
        transport = FakeTransport([
            (429, {'_retry_after_header': 'Wed, 21 Oct 2099 07:28:00 GMT'}),
            (200, {}),
        ])
        client(transport, sleep=sleeps.append).call('GET', '/v1/x')
        self.assertEqual(sleeps, [cloud.RATE_LIMIT_MAX_SLEEP])


if __name__ == '__main__':
    unittest.main()
