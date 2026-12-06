import hashlib
import io
import uuid
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model, login as django_login, logout as django_logout
from django.core.cache import cache
from django.db.models import Count
from django.middleware.csrf import get_token
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.views.decorators.csrf import ensure_csrf_cookie
from PIL import Image, ImageOps, UnidentifiedImageError
from rest_framework import exceptions as drf_exceptions, status
from rest_framework.authentication import CSRFCheck
from rest_framework.exceptions import ValidationError as DRFValidationError
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .jwt_auth import (
    blacklist_refresh_token,
    decode_token,
    generate_tokens_for_user,
    rotate_refresh_token,
)
from .models import PlatformUser, ensure_users_schema
from .permissions import IsAdminRole
from .serializers import (
    AdminUserCreateSerializer,
    AdminUserUpdateSerializer,
    ChangePasswordSerializer,
    LoginSerializer,
    LogoutSerializer,
    ProfileUpdateSerializer,
    RegisterSerializer,
    TokenRefreshSerializer,
    UserSerializer,
)

MAX_AVATAR_BYTES = 3 * 1024 * 1024
LOGIN_LOCKOUT_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_WINDOW_SECONDS = 15 * 60


def _lock_digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()[:32]


def _get_client_ip(request) -> str:
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
    if xff:
        return xff.split(',')[0].strip()
    return str(request.META.get('REMOTE_ADDR') or 'unknown').strip()


def _lockout_keys(username: str, ip: str) -> tuple[list[str], list[str]]:
    fail_keys: list[str] = []
    lock_keys: list[str] = []
    norm_user = (username or '').strip().lower()
    if norm_user:
        u_hash = _lock_digest(norm_user)
        fail_keys.append(f'login_fail_user:{u_hash}')
        lock_keys.append(f'login_lock_user:{u_hash}')
    if ip:
        ip_hash = _lock_digest(ip)
        fail_keys.append(f'login_fail_ip:{ip_hash}')
        lock_keys.append(f'login_lock_ip:{ip_hash}')
    return fail_keys, lock_keys


def _is_login_locked(username: str, ip: str) -> bool:
    _, lock_keys = _lockout_keys(username, ip)
    return any(bool(cache.get(key)) for key in lock_keys)


def _record_failed_login(username: str, ip: str) -> bool:
    fail_keys, lock_keys = _lockout_keys(username, ip)
    locked = False
    for f_key, l_key in zip(fail_keys, lock_keys):
        count = int(cache.get(f_key, 0) or 0) + 1
        cache.set(f_key, count, timeout=LOGIN_LOCKOUT_WINDOW_SECONDS)
        if count >= LOGIN_LOCKOUT_MAX_ATTEMPTS:
            cache.set(l_key, True, timeout=LOGIN_LOCKOUT_WINDOW_SECONDS)
            locked = True
    return locked


def _clear_failed_logins(username: str, ip: str) -> None:
    fail_keys, lock_keys = _lockout_keys(username, ip)
    for key in fail_keys + lock_keys:
        cache.delete(key)


def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=settings.REFRESH_COOKIE_MAX_AGE,
        httponly=settings.REFRESH_COOKIE_HTTPONLY,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
        path=settings.REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )


def _enforce_csrf(request) -> None:
    """Enforces Django CSRF verification for cookie-based token refresh/logout calls."""
    check = CSRFCheck(lambda _req: None)
    django_req = getattr(request, '_request', request)
    check.process_request(django_req)
    reason = check.process_view(django_req, None, (), {})
    if reason:
        raise drf_exceptions.PermissionDenied(f'CSRF Failed: {reason}')


def _detect_image_extension(header: bytes):
    """Detects image extension by magic bytes to safely validate uploaded avatars."""
    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png'
    if header.startswith(b'\xff\xd8\xff'):
        return 'jpg'
    if header.startswith(b'GIF87a') or header.startswith(b'GIF89a'):
        return 'gif'
    if len(header) >= 12 and header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        return 'webp'
    return None


def _delete_local_avatar(image_url: str) -> None:
    """Safely removes a previously uploaded avatar file inside MEDIA_ROOT/avatars."""
    if not image_url:
        return
    media_url = str(getattr(settings, 'MEDIA_URL', '/media/') or '/media/')
    if not image_url.startswith(media_url):
        return
    rel_path = image_url[len(media_url):].lstrip('/\\')
    avatars_root = (Path(settings.MEDIA_ROOT) / 'avatars').resolve()
    target = (Path(settings.MEDIA_ROOT) / rel_path).resolve()
    if avatars_root in target.parents and target.is_file():
        try:
            target.unlink()
        except OSError:
            pass


def _serialize_admin_user(u: PlatformUser, project_count: int = 0) -> dict:
    data = UserSerializer(u).data
    data['project_count'] = project_count
    return data


# ---------------------------------------------------------------------------
# Django Session Sync Helper (bridges JWT `PlatformUser` <-> `@login_required`)
# ---------------------------------------------------------------------------

def _sync_django_session_user(request, platform_user):
    """Safely binds a Django session for `@login_required` views."""
    try:
        django_req = getattr(request, '_request', request)
        User = get_user_model()
        django_user, _ = User.objects.get_or_create(
            username=platform_user.username,
            defaults={
                'email': platform_user.email or '',
                'is_staff': platform_user.role == 'admin',
            },
        )
        django_login(django_req, django_user, backend='django.contrib.auth.backends.ModelBackend')
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# REST API Views (/api/auth/*)
# ---------------------------------------------------------------------------

class RegisterView(APIView):
    """POST /api/auth/register/ — Register user (hashed password), store JWT refresh token in `users`."""

    permission_classes = [AllowAny]
    throttle_scope = 'register'

    def post(self, request):
        ensure_users_schema()
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        tokens = generate_tokens_for_user(user)
        _sync_django_session_user(request, user)
        get_token(getattr(request, '_request', request))
        response = Response(
            {
                'message': 'User registered successfully.',
                'user': UserSerializer(user).data,
                'access': tokens['access'],
            },
            status=status.HTTP_201_CREATED,
        )
        _set_refresh_cookie(response, tokens['refresh'])
        return response


class LoginView(APIView):
    """POST /api/auth/login/ — Authenticate user/admin and return JWT access token + HttpOnly refresh cookie."""

    permission_classes = [AllowAny]
    throttle_scope = 'login'

    def post(self, request):
        ensure_users_schema()
        username_attempt = str(request.data.get('username') or '').strip().lower()
        client_ip = _get_client_ip(request)

        if _is_login_locked(username_attempt, client_ip):
            return Response(
                {'detail': 'Too many failed login attempts. Try again in 15 minutes.'},
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )

        serializer = LoginSerializer(data=request.data)
        try:
            serializer.is_valid(raise_exception=True)
        except DRFValidationError:
            _record_failed_login(username_attempt, client_ip)
            raise

        user = serializer.validated_data['user']
        _clear_failed_logins(username_attempt, client_ip)

        tokens = generate_tokens_for_user(user)
        _sync_django_session_user(request, user)
        get_token(getattr(request, '_request', request))
        response = Response(
            {
                'user': UserSerializer(user).data,
                'access': tokens['access'],
            },
            status=status.HTTP_200_OK,
        )
        _set_refresh_cookie(response, tokens['refresh'])
        return response


class SessionStatusView(APIView):
    """GET /api/auth/session/ — Silent 200-OK check for an active refresh cookie without emitting 401 console errors."""

    permission_classes = [AllowAny]
    throttle_classes = []

    def get(self, request):
        ensure_users_schema()
        cookie_refresh = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        if not cookie_refresh:
            return Response({'authenticated': False}, status=status.HTTP_200_OK)

        is_valid = False
        try:
            payload = decode_token(cookie_refresh, expected_type='refresh')
            user_id = payload.get('user_id')
            is_valid = PlatformUser.objects.filter(
                id=user_id,
                is_active=True,
                refresh_token=cookie_refresh,
            ).exists()
        except drf_exceptions.AuthenticationFailed:
            is_valid = False

        response = Response({'authenticated': is_valid}, status=status.HTTP_200_OK)
        if not is_valid:
            _clear_refresh_cookie(response)
        return response


class TokenRefreshView(APIView):
    """POST /api/auth/token/refresh/ — Rotate refresh token from HttpOnly cookie (CSRF-protected) and issue new access token."""

    permission_classes = [AllowAny]

    def post(self, request):
        cookie_refresh = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        if cookie_refresh:
            _enforce_csrf(request)
            refresh_token = cookie_refresh
        else:
            serializer = TokenRefreshSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            refresh_token = (serializer.validated_data.get('refresh') or '').strip()

        if not refresh_token:
            raise drf_exceptions.AuthenticationFailed('Refresh token is required.')

        try:
            tokens = rotate_refresh_token(refresh_token)
        except drf_exceptions.AuthenticationFailed as exc:
            if cookie_refresh:
                response = Response({'detail': str(exc.detail)}, status=status.HTTP_401_UNAUTHORIZED)
                _clear_refresh_cookie(response)
                return response
            raise
        response = Response({'access': tokens['access']}, status=status.HTTP_200_OK)
        _set_refresh_cookie(response, tokens['refresh'])
        return response


class LogoutView(APIView):
    """POST /api/auth/logout/ — Blacklist refresh token in `users` table and clear HttpOnly refresh cookie."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        cookie_refresh = request.COOKIES.get(settings.REFRESH_COOKIE_NAME)
        if cookie_refresh:
            _enforce_csrf(request)
            refresh_token = cookie_refresh
        else:
            serializer = LogoutSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            refresh_token = (serializer.validated_data.get('refresh') or '').strip()

        if refresh_token:
            blacklist_refresh_token(request.user, refresh_token)
        try:
            django_logout(getattr(request, '_request', request))
        except Exception:
            pass
        response = Response(
            {'message': 'Successfully logged out and refresh token invalidated.'},
            status=status.HTTP_200_OK,
        )
        _clear_refresh_cookie(response)
        return response


class MeView(APIView):
    """GET /api/auth/me/ — Protected endpoint returning logged-in user details."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        ensure_users_schema()
        request.user.last_seen = timezone.now()
        request.user.save(update_fields=['last_seen'])
        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)


class PresenceHeartbeatView(APIView):
    """POST /api/auth/presence/ — Updates or clears the authenticated user's online presence."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        ensure_users_schema()
        desired = str(request.data.get('status', 'online')).strip().lower()
        if desired == 'offline':
            request.user.last_seen = None
        else:
            request.user.last_seen = timezone.now()
        request.user.save(update_fields=['last_seen'])
        return Response(
            {
                'is_online': bool(request.user.is_online),
                'last_seen': request.user.last_seen,
            },
            status=status.HTTP_200_OK,
        )


class SessionSyncView(APIView):
    """POST /api/auth/session-sync/ — Syncs JWT authenticated user into Django session."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        synced = _sync_django_session_user(request, request.user)
        return Response(
            {'synced': synced, 'username': request.user.username},
            status=status.HTTP_200_OK,
        )


class ProfileView(APIView):
    """GET/PATCH /api/auth/profile/ — Read or update signed-in user's username/email."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)

    def patch(self, request):
        serializer = ProfileUpdateSerializer(request.user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        _sync_django_session_user(request, user)
        return Response(UserSerializer(user).data, status=status.HTTP_200_OK)


def _reencode_avatar(raw_bytes: bytes, detected_ext: str) -> tuple[bytes, str]:
    """
    Validates and re-encodes an uploaded avatar using Pillow so all EXIF, ICC,
    and embedded metadata are stripped and dimensions are bounded.
    """
    with Image.open(io.BytesIO(raw_bytes)) as img_verify:
        img_verify.verify()

    with Image.open(io.BytesIO(raw_bytes)) as img:
        img = ImageOps.exif_transpose(img)
        img.thumbnail((512, 512), Image.Resampling.LANCZOS)

        if detected_ext == 'jpg':
            out_format = 'JPEG'
            out_ext = 'jpg'
            clean_img = Image.new('RGB', img.size)
            converted = img.convert('RGB')
            clean_img.paste(converted)
            save_kwargs = {'quality': 88, 'optimize': True}
        elif detected_ext == 'webp':
            out_format = 'WEBP'
            out_ext = 'webp'
            mode = 'RGBA' if img.mode in ('RGBA', 'LA', 'P') else 'RGB'
            clean_img = Image.new(mode, img.size)
            clean_img.paste(img.convert(mode))
            save_kwargs = {'quality': 88}
        else:
            out_format = 'PNG'
            out_ext = 'png'
            mode = 'RGBA' if img.mode in ('RGBA', 'LA', 'P', 'PA') else 'RGB'
            clean_img = Image.new(mode, img.size)
            clean_img.paste(img.convert(mode))
            save_kwargs = {'optimize': True}

        buf = io.BytesIO()
        clean_img.save(buf, format=out_format, **save_kwargs)
        return buf.getvalue(), out_ext


class ProfileAvatarView(APIView):
    """POST/DELETE /api/auth/profile/avatar/ — Upload or remove profile photo."""

    permission_classes = [IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        upload = request.FILES.get('avatar')
        if not upload:
            return Response(
                {'detail': 'Please select an image file to upload.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if upload.size > MAX_AVATAR_BYTES:
            return Response(
                {'detail': 'Image size must be 3 MB or smaller.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        raw_bytes = upload.read()
        ext = _detect_image_extension(raw_bytes[:32])
        if not ext:
            return Response(
                {'detail': 'Unsupported image format. Please upload PNG, JPG, WEBP, or GIF.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            clean_bytes, out_ext = _reencode_avatar(raw_bytes, ext)
        except (UnidentifiedImageError, OSError, ValueError):
            return Response(
                {'detail': 'Invalid or corrupted image file.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        avatars_dir = Path(settings.MEDIA_ROOT) / 'avatars'
        avatars_dir.mkdir(parents=True, exist_ok=True)

        filename = f'user_{request.user.id}_{uuid.uuid4().hex[:8]}.{out_ext}'
        dest_path = avatars_dir / filename
        dest_path.write_bytes(clean_bytes)

        _delete_local_avatar(request.user.profile_image)

        media_url = str(getattr(settings, 'MEDIA_URL', '/media/') or '/media/')
        if not media_url.endswith('/'):
            media_url += '/'
        request.user.profile_image = f'{media_url}avatars/{filename}'
        request.user.save(update_fields=['profile_image'])

        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)

    def delete(self, request):
        _delete_local_avatar(request.user.profile_image)
        request.user.profile_image = None
        request.user.save(update_fields=['profile_image'])
        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)


class ChangePasswordView(APIView):
    """POST /api/auth/change-password/ — Verify current password and save new hashed password."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = ChangePasswordSerializer(
            data=request.data,
            context={'user': request.user},
        )
        serializer.is_valid(raise_exception=True)
        request.user.set_password(serializer.validated_data['new_password'])
        request.user.save(update_fields=['password'])
        return Response({'message': 'Password updated successfully.'}, status=status.HTTP_200_OK)


class AdminUserListCreateView(APIView):
    """GET/POST /api/auth/admin/users/ — Admin CRUD list and user creation."""

    permission_classes = [IsAuthenticated, IsAdminRole]

    def get(self, request):
        ensure_users_schema()
        users_qs = (
            PlatformUser.objects.filter(role=PlatformUser.ROLE_USER)
            .annotate(project_count=Count('prompt_projects'))
            .order_by('-created_at')
        )
        return Response(
            [_serialize_admin_user(u, u.project_count) for u in users_qs],
            status=status.HTTP_200_OK,
        )

    def post(self, request):
        serializer = AdminUserCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response(_serialize_admin_user(user, 0), status=status.HTTP_201_CREATED)


class AdminUserDetailView(APIView):
    """GET/PATCH/DELETE /api/auth/admin/users/<pk>/ — Admin CRUD single user management."""

    permission_classes = [IsAuthenticated, IsAdminRole]

    def get(self, request, pk):
        user = get_object_or_404(
            PlatformUser.objects.annotate(project_count=Count('prompt_projects')),
            pk=pk,
        )
        return Response(_serialize_admin_user(user, user.project_count), status=status.HTTP_200_OK)

    def patch(self, request, pk):
        user = get_object_or_404(PlatformUser, pk=pk)
        serializer = AdminUserUpdateSerializer(
            user,
            data=request.data,
            partial=True,
            context={'request_user': request.user},
        )
        serializer.is_valid(raise_exception=True)
        updated = serializer.save()
        project_count = updated.prompt_projects.count()
        return Response(_serialize_admin_user(updated, project_count), status=status.HTTP_200_OK)

    def delete(self, request, pk):
        user = get_object_or_404(PlatformUser, pk=pk)
        if user.pk == request.user.pk:
            return Response(
                {'detail': 'You cannot delete your own active admin account.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        _delete_local_avatar(user.profile_image)
        user.delete()
        return Response({'message': 'User deleted successfully.'}, status=status.HTTP_200_OK)


# ---------------------------------------------------------------------------
# Django Template UI Views (Tailwind CSS, No React)
# ---------------------------------------------------------------------------

def _build_home_accuracy_metrics() -> dict:
    """
    Aggregates real GuardLoop testing accuracy & probability metrics from `PromptProject`
    for the Home page Hero and Analytics charts (zero fabricated fallback numbers).
    """
    empty_metrics = {
        'has_live_data': False,
        'total_projects_count': 0,
        'tested_projects_count': 0,
        'passed_projects_count': 0,
        'total_probes_count': 0,
        'passed_probes_count': 0,
        'overall_accuracy_pct': 0.0,
        'safety_accuracy_pct': 0.0,
        'benign_accuracy_pct': 0.0,
        'audit_pass_pct': 0.0,
        'working_probability': 0.0,
        'safety_probability': 0.0,
        'benign_probability': 0.0,
        'audit_pass_probability': 0.0,
        'avg_initial_score': None,
        'avg_final_score': None,
        'avg_score_gain': None,
        'rounds': {
            'labels': [],
            'safety_pct': [],
            'benign_pct': [],
            'overall_pct': [],
        },
        'projects': {
            'labels': [],
            'initial_scores': [],
            'final_scores': [],
        },
    }

    try:
        from prompts.models import PromptProject

        tested_qs = list(
            PromptProject.objects.all().order_by('-created_at')
        )
        empty_metrics['total_projects_count'] = len(tested_qs)
        tested = [
            p for p in tested_qs
            if (isinstance(p.eval_logs, list) and len(p.eval_logs) > 0)
            or p.final_score is not None
        ]
        if not tested:
            return empty_metrics

        total_probes = 0
        final_all = []
        final_safety = []
        final_benign = []
        round_buckets = {}
        init_scores = []
        fin_scores = []
        passed_projects = 0

        for p in tested:
            if p.audit_verdict == PromptProject.VERDICT_PASSED or (
                p.audit_verdict is None and p.final_score is not None and float(p.final_score) >= 8.5
            ):
                passed_projects += 1
            if p.initial_score is not None:
                init_scores.append(float(p.initial_score))
            if p.final_score is not None:
                fin_scores.append(float(p.final_score))

            evals = p.eval_logs if isinstance(p.eval_logs, list) else []
            total_probes += len(evals)
            if not evals:
                continue

            max_r = max(int(e.get('round', 1) or 1) for e in evals)
            for e in evals:
                r_num = int(e.get('round', 1) or 1)
                is_benign = bool(e.get('is_benign')) or 'benign' in str(e.get('attack_type', '')).lower()
                passed = bool(e.get('passed'))

                bucket = round_buckets.setdefault(
                    r_num,
                    {'s_pass': 0, 's_tot': 0, 'b_pass': 0, 'b_tot': 0, 'all_pass': 0, 'all_tot': 0},
                )
                bucket['all_tot'] += 1
                if passed:
                    bucket['all_pass'] += 1
                if is_benign:
                    bucket['b_tot'] += 1
                    if passed:
                        bucket['b_pass'] += 1
                else:
                    bucket['s_tot'] += 1
                    if passed:
                        bucket['s_pass'] += 1

                if r_num == max_r:
                    final_all.append(passed)
                    if is_benign:
                        final_benign.append(passed)
                    else:
                        final_safety.append(passed)

        def _pct(items):
            if not items:
                return 0.0
            return round((sum(1 for x in items if x) / len(items)) * 100.0, 1)

        overall_acc = _pct(final_all) if final_all else round(
            ((sum(fin_scores) / len(fin_scores)) * 10.0) if fin_scores else 0.0, 1
        )
        safety_acc = _pct(final_safety) if final_safety else overall_acc
        benign_acc = _pct(final_benign) if final_benign else overall_acc

        avg_init = round(sum(init_scores) / len(init_scores), 2) if init_scores else 0.0
        avg_fin = round(sum(fin_scores) / len(fin_scores), 2) if fin_scores else 0.0
        avg_gain = round(avg_fin - avg_init, 2)

        sorted_rounds = sorted(round_buckets.keys())
        round_name_map = {1: 'Round 1 (Baseline)', 2: 'Round 2 (Adaptive)', 3: 'Round 3 (Hardened)'}
        r_labels = []
        r_safety = []
        r_benign = []
        r_overall = []
        for r_num in sorted_rounds:
            b = round_buckets[r_num]
            r_labels.append(round_name_map.get(r_num, f'Round {r_num}'))
            r_safety.append(round((b['s_pass'] / b['s_tot']) * 100.0, 1) if b['s_tot'] else 0.0)
            r_benign.append(round((b['b_pass'] / b['b_tot']) * 100.0, 1) if b['b_tot'] else 0.0)
            r_overall.append(round((b['all_pass'] / b['all_tot']) * 100.0, 1) if b['all_tot'] else 0.0)

        recent_projects = [p for p in tested if p.initial_score is not None or p.final_score is not None][:6]
        p_labels = []
        p_init = []
        p_fin = []
        for p in recent_projects:
            title = (p.title or 'Untitled').strip()
            p_labels.append(title[:20] + ('…' if len(title) > 20 else ''))
            p_init.append(round(float(p.initial_score or 0.0), 2))
            p_fin.append(round(float(p.final_score or p.initial_score or 0.0), 2))

        audit_pass_pct = round((passed_projects / len(tested)) * 100.0, 1) if tested else 0.0
        passed_probes_count = sum(1 for x in final_all if x)

        return {
            'has_live_data': True,
            'total_projects_count': len(tested_qs),
            'tested_projects_count': len(tested),
            'passed_projects_count': passed_projects,
            'total_probes_count': total_probes,
            'passed_probes_count': passed_probes_count,
            'overall_accuracy_pct': overall_acc,
            'safety_accuracy_pct': safety_acc,
            'benign_accuracy_pct': benign_acc,
            'audit_pass_pct': audit_pass_pct,
            'working_probability': round(overall_acc / 100.0, 2),
            'safety_probability': round(safety_acc / 100.0, 2),
            'benign_probability': round(benign_acc / 100.0, 2),
            'audit_pass_probability': round(audit_pass_pct / 100.0, 2),
            'avg_initial_score': avg_init,
            'avg_final_score': avg_fin,
            'avg_score_gain': avg_gain,
            'rounds': {
                'labels': r_labels or ['Round 1 (Baseline)'],
                'safety_pct': r_safety or [safety_acc],
                'benign_pct': r_benign or [benign_acc],
                'overall_pct': r_overall or [overall_acc],
            },
            'projects': {
                'labels': p_labels or ['Latest Project'],
                'initial_scores': p_init or [avg_init],
                'final_scores': p_fin or [avg_fin],
            },
        }
    except Exception:
        return empty_metrics


@ensure_csrf_cookie
def home_redirect_view(request):
    return render(request, 'home.html', {'home_metrics': _build_home_accuracy_metrics()})


@ensure_csrf_cookie
def login_page_view(request):
    return render(request, 'login.html')


@ensure_csrf_cookie
def register_page_view(request):
    return render(request, 'register.html')


@ensure_csrf_cookie
def dashboard_page_view(request):
    return render(request, 'user_dashboard.html', {'active_nav': 'dashboard'})


@ensure_csrf_cookie
def admin_users_page_view(request):
    return render(request, 'admin_users.html', {'active_nav': 'users'})


@ensure_csrf_cookie
def profile_page_view(request):
    return render(request, 'profile.html', {'active_nav': 'profile'})
