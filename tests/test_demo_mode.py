"""Public demo mode (SECULOG_DEMO=1): the limits a hosted instance relies on.

The dashboard has no accounts, so on a public host these are what stop one
visitor tying up the server or leaving their logs on it.
"""

import importlib
import io
import json
import os
import time

import pytest

from web import app as app_module


def _reload(monkeypatch, **env):
    for key in ('SECULOG_DEMO', 'SECULOG_PROXY_HOPS'):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    importlib.reload(app_module)
    app_module.app.config['TESTING'] = True
    return app_module.app.test_client()


@pytest.fixture
def restore_app(monkeypatch):
    """Reload the app with the real environment once the test is done."""
    yield
    monkeypatch.delenv('SECULOG_DEMO', raising=False)
    monkeypatch.delenv('SECULOG_PROXY_HOPS', raising=False)
    importlib.reload(app_module)


@pytest.fixture
def stub_analysis(monkeypatch):
    """Skip the real pipeline: these tests are about the limits around it."""
    def stub(*_args, **_kwargs):
        return {'result_id': '0123456789ab'}

    def install():
        monkeypatch.setattr(app_module, 'run_analysis', stub)
    return install


class TestOffByDefault:
    def test_local_limits_are_unchanged(self, monkeypatch, restore_app):
        client = _reload(monkeypatch)
        assert app_module.DEMO_MODE is False
        assert app_module.app.config['MAX_CONTENT_LENGTH'] == 50 * 1024 * 1024
        assert app_module.RESULT_TTL_SECONDS is None
        assert b'PUBLIC DEMO' not in client.get('/').data

    def test_no_rate_limit(self, monkeypatch, restore_app, stub_analysis):
        client = _reload(monkeypatch)
        stub_analysis()
        codes = {client.post('/use-sample', data={'sample': 'auth'}).status_code
                 for _ in range(app_module.RATE_LIMIT + 5)}
        assert codes == {302}


class TestDemoMode:
    def test_notice_is_shown(self, monkeypatch, restore_app):
        page = _reload(monkeypatch, SECULOG_DEMO='1').get('/').data
        assert b'PUBLIC DEMO' in page
        assert b'Uploads up to 2 MB' in page

    def test_upload_limit_is_2_mb(self, monkeypatch, restore_app):
        client = _reload(monkeypatch, SECULOG_DEMO='1')
        big = io.BytesIO(b'x' * (2 * 1024 * 1024 + 1))
        response = client.post('/analyze', data={'logfile': (big, 'auth.log')},
                               content_type='multipart/form-data')
        assert response.status_code == 413
        assert b'larger than the 2 MB limit' in response.data

    @pytest.mark.parametrize('route, data', [
        ('/use-sample', {'sample': 'auth'}),
        ('/analyze', {'logfile': (b'Jan 10 08:00:00 h sshd[1]: Failed password for root '
                                  b'from 10.0.0.1 port 22 ssh2\n', 'auth.log')}),
    ])
    def test_analyses_are_rate_limited(self, monkeypatch, restore_app, stub_analysis, route, data):
        client = _reload(monkeypatch, SECULOG_DEMO='1')
        stub_analysis()

        def post():
            body = {k: (io.BytesIO(v[0]), v[1]) if isinstance(v, tuple) else v
                    for k, v in data.items()}
            return client.post(route, data=body, content_type='multipart/form-data')

        for _ in range(app_module.RATE_LIMIT):
            assert post().status_code == 302
        refused = post()
        assert refused.status_code == 429
        assert b'Wait a minute and try again' in refused.data

    def test_limit_is_per_address(self, monkeypatch, restore_app, stub_analysis):
        client = _reload(monkeypatch, SECULOG_DEMO='1')
        stub_analysis()
        for _ in range(app_module.RATE_LIMIT + 1):
            client.post('/use-sample', data={'sample': 'auth'},
                        environ_base={'REMOTE_ADDR': '198.51.100.1'})
        other = client.post('/use-sample', data={'sample': 'auth'},
                            environ_base={'REMOTE_ADDR': '198.51.100.2'})
        assert other.status_code == 302

    def test_forwarded_header_is_ignored_without_a_proxy(self, monkeypatch, restore_app, stub_analysis):
        """With no proxy configured, a visitor's own X-Forwarded-For must not buy fresh limits."""
        client = _reload(monkeypatch, SECULOG_DEMO='1')
        stub_analysis()
        codes = [client.post('/use-sample', data={'sample': 'auth'},
                             headers={'X-Forwarded-For': f'203.0.113.{i}'}).status_code
                 for i in range(app_module.RATE_LIMIT + 1)]
        assert codes[-1] == 429

    def test_forwarded_address_is_used_behind_a_proxy(self, monkeypatch, restore_app, stub_analysis):
        """Behind one proxy every visitor shares its address; the header tells them apart."""
        client = _reload(monkeypatch, SECULOG_DEMO='1', SECULOG_PROXY_HOPS='1')
        stub_analysis()
        codes = [client.post('/use-sample', data={'sample': 'auth'},
                             headers={'X-Forwarded-For': f'203.0.113.{i}'}).status_code
                 for i in range(app_module.RATE_LIMIT + 5)]
        assert set(codes) == {302}


class TestRateLimiter:
    def test_window_slides(self):
        limiter = app_module._RateLimiter(limit=2, window=60)
        assert limiter.allow('a', now=0)
        assert limiter.allow('a', now=10)
        assert not limiter.allow('a', now=59)
        assert limiter.allow('a', now=60.5)    # the first hit has left the window

    def test_idle_clients_are_forgotten_when_full(self):
        limiter = app_module._RateLimiter(limit=1, window=60, max_clients=3)
        for i in range(3):
            limiter.allow(f'c{i}', now=0)
        limiter.allow('new', now=120)          # all three idle for a full window
        assert set(limiter._hits) == {'new'}


class TestResultExpiry:
    @pytest.fixture
    def results_dir(self, monkeypatch, tmp_path):
        monkeypatch.setattr(app_module, 'RESULTS_FOLDER', str(tmp_path))
        return tmp_path

    def _write(self, folder, result_id, age_seconds):
        path = folder / f'{result_id}.json'
        path.write_text(json.dumps({'result_id': result_id}))
        then = time.time() - age_seconds
        os.utime(path, (then, then))
        return path

    def test_old_results_are_not_served_and_are_deleted(self, monkeypatch, results_dir):
        monkeypatch.setattr(app_module, 'RESULT_TTL_SECONDS', 3600)
        old = self._write(results_dir, 'aaaaaaaaaaaa', age_seconds=3601)
        new = self._write(results_dir, 'bbbbbbbbbbbb', age_seconds=60)

        assert app_module._load_results('aaaaaaaaaaaa') is None
        assert app_module._load_results('bbbbbbbbbbbb') == {'result_id': 'bbbbbbbbbbbb'}

        assert app_module._purge_expired_results() == 1
        assert not old.exists() and new.exists()

    def test_nothing_expires_outside_demo_mode(self, monkeypatch, results_dir):
        monkeypatch.setattr(app_module, 'RESULT_TTL_SECONDS', None)
        old = self._write(results_dir, 'aaaaaaaaaaaa', age_seconds=30 * 86400)
        assert app_module._load_results('aaaaaaaaaaaa') == {'result_id': 'aaaaaaaaaaaa'}
        assert app_module._purge_expired_results() == 0
        assert old.exists()

    def test_a_new_analysis_clears_expired_results(self, monkeypatch, results_dir, fixture_path):
        monkeypatch.setattr(app_module, 'RESULT_TTL_SECONDS', 3600)
        old = self._write(results_dir, 'aaaaaaaaaaaa', age_seconds=7200)
        result = app_module.run_analysis(fixture_path('auth_sample.log'), 'auth')
        assert not old.exists()
        assert (results_dir / f"{result['result_id']}.json").exists()
