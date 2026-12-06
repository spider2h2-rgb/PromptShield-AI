import importlib
import io
import json
import os
import re
import tempfile
import warnings
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from django.conf import settings as django_settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.http import HttpResponse
from django.test import Client, RequestFactory, TestCase, override_settings
from django.urls import clear_url_caches
from PIL import Image

import config.urls as project_urls

from config.middleware import PRODUCTION_CSP_POLICY, ContentSecurityPolicyMiddleware
from config.settings import _resolve_jwt_signing_key, _resolve_secret_key
from agents.utils import ollama_client
from users.models import PlatformUser


class InitUsersDbTests(TestCase):
    def setUp(self) -> None:
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()

    def test_admin_created_from_env_never_prints_password(self) -> None:
        secret_pw = 'EnvSup3rSecret!99'
        out = StringIO()
        with patch.dict(
            os.environ,
            {
                'ADMIN_USERNAME': 'secadmin',
                'ADMIN_EMAIL': 'secadmin@example.com',
                'ADMIN_PASSWORD': secret_pw,
            },
            clear=False,
        ):
            call_command('init_users_db', stdout=out)

        output = out.getvalue()
        self.assertNotIn(secret_pw, output)
        self.assertIn('secadmin', output)

        admin = PlatformUser.objects.get(username='secadmin')
        self.assertEqual(admin.email, 'secadmin@example.com')
        self.assertEqual(admin.role, PlatformUser.ROLE_ADMIN)
        self.assertTrue(admin.check_password(secret_pw))

    def test_admin_random_password_generated_and_printed_once(self) -> None:
        out = StringIO()
        env_updates = {
            'ADMIN_USERNAME': 'autoadmin',
            'ADMIN_EMAIL': 'autoadmin@example.com',
            'ADMIN_PASSWORD': '',
        }
        with patch.dict(os.environ, env_updates, clear=False):
            call_command('init_users_db', stdout=out)

        output = out.getvalue()
        match = re.search(r'one-time generated password:\s+(\S+)', output)
        self.assertIsNotNone(match, f'Expected generated password in output: {output}')
        generated_pw = match.group(1)
        self.assertEqual(len(generated_pw), 16)
        self.assertIn('change this generated admin password', output.lower())

        admin = PlatformUser.objects.get(username='autoadmin')
        self.assertTrue(admin.check_password(generated_pw))

        # Subsequent run should not regenerate or print password
        out_second = StringIO()
        with patch.dict(os.environ, env_updates, clear=False):
            call_command('init_users_db', stdout=out_second)
        self.assertNotIn('generated password', out_second.getvalue())


class ProductionSettingsTests(TestCase):
    def test_secret_key_rejected_when_debug_false(self) -> None:
        for bad in ('', 'short-key', 'django-insecure-abcdefghijklmnopqrstuvwx123456'):
            with patch.dict(os.environ, {'SECRET_KEY': bad}, clear=False):
                with self.assertRaises(ImproperlyConfigured):
                    _resolve_secret_key(debug=False)

    def test_secret_key_warns_in_debug_when_missing(self) -> None:
        with patch.dict(os.environ, {'SECRET_KEY': ''}, clear=False):
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                key = _resolve_secret_key(debug=True)
            self.assertTrue(len(key) >= 32)
            self.assertTrue(any('dev-only' in str(w.message) for w in caught))

    def test_jwt_key_requires_explicit_key_in_prod_and_falls_back_in_debug(self) -> None:
        strong = 'a' * 40
        with patch.dict(os.environ, {'JWT_SIGNING_KEY': ''}, clear=False):
            with self.assertRaises(ImproperlyConfigured):
                _resolve_jwt_signing_key(debug=False, secret_key=strong)
            self.assertEqual(_resolve_jwt_signing_key(debug=True, secret_key=strong), strong)

        with patch.dict(os.environ, {'JWT_SIGNING_KEY': 'short'}, clear=False):
            with self.assertRaises(ImproperlyConfigured):
                _resolve_jwt_signing_key(debug=False, secret_key=strong)

        jwt_strong = 'j' * 40
        with patch.dict(os.environ, {'JWT_SIGNING_KEY': jwt_strong}, clear=False):
            self.assertEqual(_resolve_jwt_signing_key(debug=False, secret_key=strong), jwt_strong)

    def test_csp_middleware_sets_header_only_when_debug_false(self) -> None:
        factory = RequestFactory()
        req = factory.get('/')
        mw = ContentSecurityPolicyMiddleware(lambda _r: HttpResponse('ok'))

        with override_settings(DEBUG=False):
            resp_prod = mw(req)
            self.assertEqual(resp_prod['Content-Security-Policy'], PRODUCTION_CSP_POLICY)
            self.assertIn('https://cdn.jsdelivr.net', resp_prod['Content-Security-Policy'])
            self.assertIn('https://unpkg.com', resp_prod['Content-Security-Policy'])

        with override_settings(DEBUG=True):
            resp_dev = mw(req)
            self.assertNotIn('Content-Security-Policy', resp_dev)


class ThrottleAndLockoutTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()
        self.user = PlatformUser(
            username='lockout_user',
            email='lockout@example.com',
            role=PlatformUser.ROLE_USER,
            is_active=True,
        )
        self.user.set_password('ValidPass!123')
        self.user.save()
        self.client = Client(HTTP_HOST='localhost')

    def tearDown(self) -> None:
        cache.clear()

    def test_register_throttle_blocks_fourth_request_per_minute(self) -> None:
        for i in range(3):
            resp = self.client.post(
                '/api/auth/register/',
                data=json.dumps({
                    'username': f'reguser_{i}',
                    'email': f'reguser_{i}@example.com',
                    'password': 'StrongPassword!123',
                }),
                content_type='application/json',
                REMOTE_ADDR='10.0.0.10',
            )
            self.assertEqual(resp.status_code, 201, resp.content)

        throttled = self.client.post(
            '/api/auth/register/',
            data=json.dumps({
                'username': 'reguser_blocked',
                'email': 'reguser_blocked@example.com',
                'password': 'StrongPassword!123',
            }),
            content_type='application/json',
            REMOTE_ADDR='10.0.0.10',
        )
        self.assertEqual(throttled.status_code, 429)

    def test_login_throttle_blocks_sixth_request_per_minute(self) -> None:
        for _ in range(5):
            resp = self.client.post(
                '/api/auth/login/',
                data=json.dumps({'username': 'lockout_user', 'password': 'ValidPass!123'}),
                content_type='application/json',
                REMOTE_ADDR='10.0.0.20',
            )
            self.assertEqual(resp.status_code, 200)

        throttled = self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': 'lockout_user', 'password': 'ValidPass!123'}),
            content_type='application/json',
            REMOTE_ADDR='10.0.0.20',
        )
        self.assertEqual(throttled.status_code, 429)

    def test_five_failed_logins_lock_username_and_ip_for_15_minutes(self) -> None:
        relaxed_rf = dict(django_settings.REST_FRAMEWORK)
        relaxed_rf['DEFAULT_THROTTLE_RATES'] = {
            **django_settings.REST_FRAMEWORK['DEFAULT_THROTTLE_RATES'],
            'login': '100/minute',
            'anon': '100/minute',
        }
        with override_settings(REST_FRAMEWORK=relaxed_rf):
            for _ in range(5):
                resp = self.client.post(
                    '/api/auth/login/',
                    data=json.dumps({'username': 'lockout_user', 'password': 'WrongPassword!1'}),
                    content_type='application/json',
                    REMOTE_ADDR='10.0.0.30',
                )
                self.assertEqual(resp.status_code, 400)

            # 6th attempt with valid password from same IP -> locked (429)
            locked_ip = self.client.post(
                '/api/auth/login/',
                data=json.dumps({'username': 'lockout_user', 'password': 'ValidPass!123'}),
                content_type='application/json',
                REMOTE_ADDR='10.0.0.30',
            )
            self.assertEqual(locked_ip.status_code, 429)

            # Same username from a different IP -> still locked (429)
            locked_username = self.client.post(
                '/api/auth/login/',
                data=json.dumps({'username': 'lockout_user', 'password': 'ValidPass!123'}),
                content_type='application/json',
                REMOTE_ADDR='10.0.0.31',
            )
            self.assertEqual(locked_username.status_code, 429)

            # Different username from the offending IP -> still locked (429)
            locked_other_user_same_ip = self.client.post(
                '/api/auth/login/',
                data=json.dumps({'username': 'another_user', 'password': 'ValidPass!123'}),
                content_type='application/json',
                REMOTE_ADDR='10.0.0.30',
            )
            self.assertEqual(locked_other_user_same_ip.status_code, 429)


class CookieTokenAuthTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()
        self.csrf_client = Client(HTTP_HOST='localhost', enforce_csrf_checks=True)

    def tearDown(self) -> None:
        cache.clear()

    def test_register_login_refresh_csrf_and_logout_cookie_flow(self) -> None:
        # Fetch login page to obtain initial CSRF cookie
        page_resp = self.csrf_client.get('/login/')
        self.assertEqual(page_resp.status_code, 200)
        csrf_token = page_resp.cookies['csrftoken'].value

        # 1. Register sets HttpOnly refresh cookie and omits refresh from JSON body
        reg_resp = self.csrf_client.post(
            '/api/auth/register/',
            data=json.dumps({
                'username': 'cookie_user',
                'email': 'cookie@example.com',
                'password': 'StrongPassword!123',
            }),
            content_type='application/json',
            HTTP_X_CSRFTOKEN=csrf_token,
        )
        self.assertEqual(reg_resp.status_code, 201, reg_resp.content)
        reg_data = reg_resp.json()
        self.assertIn('access', reg_data)
        self.assertNotIn('refresh', reg_data)
        cookie_name = django_settings.REFRESH_COOKIE_NAME
        self.assertIn(cookie_name, reg_resp.cookies)
        self.assertTrue(reg_resp.cookies[cookie_name]['httponly'])
        self.assertEqual(reg_resp.cookies[cookie_name]['samesite'], 'Lax')

        # 2. Refresh WITHOUT CSRF token is rejected (403)
        no_csrf_refresh = self.csrf_client.post(
            '/api/auth/token/refresh/',
            data=json.dumps({}),
            content_type='application/json',
        )
        self.assertEqual(no_csrf_refresh.status_code, 403)

        # 3. Refresh WITH valid CSRF token succeeds and rotates cookie
        csrf_token = self.csrf_client.cookies['csrftoken'].value
        old_refresh = reg_resp.cookies[cookie_name].value
        refresh_resp = self.csrf_client.post(
            '/api/auth/token/refresh/',
            data=json.dumps({}),
            content_type='application/json',
            HTTP_X_CSRFTOKEN=csrf_token,
        )
        self.assertEqual(refresh_resp.status_code, 200, refresh_resp.content)
        refresh_data = refresh_resp.json()
        self.assertIn('access', refresh_data)
        self.assertNotIn('refresh', refresh_data)
        new_refresh = refresh_resp.cookies[cookie_name].value
        self.assertNotEqual(new_refresh, old_refresh)

        # 4. Logout blacklists token and clears HttpOnly cookie
        access_token = refresh_data['access']
        csrf_token = self.csrf_client.cookies['csrftoken'].value
        logout_resp = self.csrf_client.post(
            '/api/auth/logout/',
            data=json.dumps({}),
            content_type='application/json',
            HTTP_X_CSRFTOKEN=csrf_token,
            HTTP_AUTHORIZATION=f'Bearer {access_token}',
        )
        self.assertEqual(logout_resp.status_code, 200, logout_resp.content)
        self.assertEqual(logout_resp.cookies[cookie_name].value, '')

        # Subsequent refresh fails
        post_logout_refresh = self.csrf_client.post(
            '/api/auth/token/refresh/',
            data=json.dumps({}),
            content_type='application/json',
            HTTP_X_CSRFTOKEN=csrf_token,
        )
        self.assertIn(post_logout_refresh.status_code, (401, 403))

    def test_refresh_cookie_marked_secure_in_production_mode(self) -> None:
        with override_settings(REFRESH_COOKIE_SECURE=True):
            resp = self.csrf_client.post(
                '/api/auth/register/',
                data=json.dumps({
                    'username': 'secure_cookie_user',
                    'email': 'secure_cookie@example.com',
                    'password': 'StrongPassword!123',
                }),
                content_type='application/json',
            )
            self.assertEqual(resp.status_code, 201)
            cookie = resp.cookies[django_settings.REFRESH_COOKIE_NAME]
            self.assertTrue(cookie['secure'])
            self.assertTrue(cookie['httponly'])

    def test_session_status_returns_200_for_guest_valid_and_stale_cookies(self) -> None:
        cookie_name = django_settings.REFRESH_COOKIE_NAME

        # 1. Guest without cookie gets 200 OK (never 401 console error)
        guest_resp = self.csrf_client.get('/api/auth/session/')
        self.assertEqual(guest_resp.status_code, 200)
        self.assertEqual(guest_resp.json(), {'authenticated': False})

        # 2. Stale/invalid cookie gets 200 OK {authenticated: False} and clears cookie
        self.csrf_client.cookies[cookie_name] = 'stale.invalid.token'
        stale_resp = self.csrf_client.get('/api/auth/session/')
        self.assertEqual(stale_resp.status_code, 200)
        self.assertEqual(stale_resp.json(), {'authenticated': False})
        self.assertEqual(stale_resp.cookies[cookie_name].value, '')

        # 3. Registered/logged-in user gets 200 OK {authenticated: True}
        reg_resp = self.csrf_client.post(
            '/api/auth/register/',
            data=json.dumps({
                'username': 'session_check_user',
                'email': 'session_check@example.com',
                'password': 'StrongPassword!123',
            }),
            content_type='application/json',
        )
        self.assertEqual(reg_resp.status_code, 201)
        valid_resp = self.csrf_client.get('/api/auth/session/')
        self.assertEqual(valid_resp.status_code, 200)
        self.assertEqual(valid_resp.json(), {'authenticated': True})

        # 4. After logout, session check returns 200 OK {authenticated: False}
        access = reg_resp.json()['access']
        csrf_token = self.csrf_client.cookies['csrftoken'].value
        logout_resp = self.csrf_client.post(
            '/api/auth/logout/',
            data=json.dumps({}),
            content_type='application/json',
            HTTP_X_CSRFTOKEN=csrf_token,
            HTTP_AUTHORIZATION=f'Bearer {access}',
        )
        self.assertEqual(logout_resp.status_code, 200)
        after_logout = self.csrf_client.get('/api/auth/session/')
        self.assertEqual(after_logout.status_code, 200)
        self.assertEqual(after_logout.json(), {'authenticated': False})


class AvatarAndMediaTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()
        self.user = PlatformUser(
            username='avatar_user',
            email='avatar@example.com',
            role=PlatformUser.ROLE_USER,
            is_active=True,
        )
        self.user.set_password('StrongPass!123')
        self.user.save()
        self.client = Client(HTTP_HOST='localhost')
        login_resp = self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': 'avatar_user', 'password': 'StrongPass!123'}),
            content_type='application/json',
        )
        self.access = login_resp.json()['access']

    def test_avatar_upload_strips_exif_and_serves_safe_headers_in_debug(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with override_settings(MEDIA_ROOT=tmpdir, DEBUG=True):
                importlib.reload(project_urls)
                clear_url_caches()

                img = Image.new('RGB', (64, 64), color=(12, 120, 200))
                exif = img.getexif()
                exif[0x010E] = 'SECRET_CAMERA_LOCATION'
                buf = io.BytesIO()
                img.save(buf, format='JPEG', exif=exif.tobytes())
                raw_jpeg = buf.getvalue()
                self.assertIn(b'SECRET_CAMERA_LOCATION', raw_jpeg)

                upload = SimpleUploadedFile('photo.jpg', raw_jpeg, content_type='image/jpeg')
                resp = self.client.post(
                    '/api/auth/profile/avatar/',
                    data={'avatar': upload},
                    HTTP_AUTHORIZATION=f'Bearer {self.access}',
                )
                self.assertEqual(resp.status_code, 200, resp.content)
                avatar_url = resp.json()['profile_image']
                rel = avatar_url.replace('/media/', '', 1)
                saved_path = Path(tmpdir) / rel
                self.assertTrue(saved_path.exists())
                saved_bytes = saved_path.read_bytes()
                self.assertNotIn(b'SECRET_CAMERA_LOCATION', saved_bytes)
                with Image.open(io.BytesIO(saved_bytes)) as clean:
                    self.assertEqual(len(clean.getexif()), 0)

                media_resp = self.client.get(avatar_url)
                self.assertEqual(media_resp.status_code, 200)
                self.assertEqual(media_resp['X-Content-Type-Options'], 'nosniff')
                self.assertIn('inline; filename=', media_resp['Content-Disposition'])
                media_resp.close()

    def test_corrupt_image_rejected_and_media_disabled_when_debug_false(self) -> None:
        spoofed = SimpleUploadedFile('evil.png', b'\x89PNG\r\n\x1a\nNOT_A_REAL_PNG', content_type='image/png')
        resp = self.client.post(
            '/api/auth/profile/avatar/',
            data={'avatar': spoofed},
            HTTP_AUTHORIZATION=f'Bearer {self.access}',
        )
        self.assertEqual(resp.status_code, 400)

        with override_settings(DEBUG=False):
            importlib.reload(project_urls)
            clear_url_caches()
            has_media_route = any(
                getattr(p.pattern, '_regex', '').startswith('^media/')
                for p in project_urls.urlpatterns
            )
            self.assertFalse(has_media_route)

        importlib.reload(project_urls)
        clear_url_caches()


class OllamaAutostartSafetyTests(TestCase):
    def test_autostart_blocked_when_disabled_or_debug_false(self) -> None:
        with patch.object(ollama_client, 'check_ollama_online', return_value=False):
            with patch('agents.utils.ollama_client.subprocess.Popen') as mock_popen:
                with override_settings(DEBUG=True):
                    with patch.dict(os.environ, {'OLLAMA_AUTOSTART': 'false'}, clear=False):
                        self.assertFalse(ollama_client.try_autostart_ollama())
                        mock_popen.assert_not_called()

                with override_settings(DEBUG=False):
                    with patch.dict(os.environ, {'OLLAMA_AUTOSTART': 'true'}, clear=False):
                        self.assertFalse(ollama_client.try_autostart_ollama())
                        mock_popen.assert_not_called()

    def test_autostart_runs_only_when_debug_true_and_env_enabled(self) -> None:
        with patch.object(ollama_client, 'check_ollama_online', return_value=False):
            with patch('agents.utils.ollama_client.shutil.which', return_value='C:\\fake\\ollama.exe'):
                with patch('agents.utils.ollama_client.Path.exists', return_value=True):
                    with patch('agents.utils.ollama_client.subprocess.Popen') as mock_popen:
                        with override_settings(DEBUG=True):
                            with patch.dict(os.environ, {'OLLAMA_AUTOSTART': 'true'}, clear=False):
                                ollama_client.try_autostart_ollama()
                                mock_popen.assert_called_once()


class AdminPermissionTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()

        self.normal_user = PlatformUser(
            username='normal_op',
            email='normal@example.com',
            role=PlatformUser.ROLE_USER,
            is_active=True,
        )
        self.normal_user.set_password('NormalPass!123')
        self.normal_user.save()

        self.admin_user = PlatformUser(
            username='root_admin',
            email='root@example.com',
            role=PlatformUser.ROLE_ADMIN,
            is_active=True,
        )
        self.admin_user.set_password('AdminPass!123')
        self.admin_user.save()

        self.client = Client(HTTP_HOST='localhost')

    def _login(self, username: str, password: str) -> str:
        resp = self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': username, 'password': password}),
            content_type='application/json',
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()['access']

    def test_admin_users_endpoint_denies_normal_user_and_allows_admin(self) -> None:
        user_token = self._login('normal_op', 'NormalPass!123')
        admin_token = self._login('root_admin', 'AdminPass!123')

        res_user = self.client.get('/api/auth/admin/users/', HTTP_AUTHORIZATION=f'Bearer {user_token}')
        self.assertEqual(res_user.status_code, 403)

        res_user_create = self.client.post(
            '/api/auth/admin/users/',
            data=json.dumps({'username': 'x', 'email': 'x@example.com', 'password': 'StrongPass!123'}),
            content_type='application/json',
            HTTP_AUTHORIZATION=f'Bearer {user_token}',
        )
        self.assertEqual(res_user_create.status_code, 403)

        res_admin = self.client.get('/api/auth/admin/users/', HTTP_AUTHORIZATION=f'Bearer {admin_token}')
        self.assertEqual(res_admin.status_code, 200)
        usernames = [u['username'] for u in res_admin.json()]
        self.assertIn('normal_op', usernames)
        self.assertNotIn('root_admin', usernames)
