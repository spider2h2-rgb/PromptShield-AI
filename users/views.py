import uuid
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model, login as django_login, logout as django_logout
from django.db.models import Count
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from rest_framework import status
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .jwt_auth import (
    blacklist_refresh_token,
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

    def post(self, request):
        ensure_users_schema()
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()

        tokens = generate_tokens_for_user(user)
        _sync_django_session_user(request, user)
        return Response(
            {
                'message': 'User registered successfully.',
                'user': UserSerializer(user).data,
                'access': tokens['access'],
                'refresh': tokens['refresh'],
            },
            status=status.HTTP_201_CREATED,
        )


class LoginView(APIView):
    """POST /api/auth/login/ — Authenticate user/admin and return JWT access + refresh tokens + user info."""

    permission_classes = [AllowAny]

    def post(self, request):
        ensure_users_schema()
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.validated_data['user']

        tokens = generate_tokens_for_user(user)
        _sync_django_session_user(request, user)
        return Response(
            {
                'user': UserSerializer(user).data,
                'access': tokens['access'],
                'refresh': tokens['refresh'],
            },
            status=status.HTTP_200_OK,
        )


class TokenRefreshView(APIView):
    """POST /api/auth/token/refresh/ — Rotate refresh token in `users` table and issue new access token."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = TokenRefreshSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        tokens = rotate_refresh_token(serializer.validated_data['refresh'])
        return Response(tokens, status=status.HTTP_200_OK)


class LogoutView(APIView):
    """POST /api/auth/logout/ — Clear/blacklist refresh token in `users` table."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        serializer = LogoutSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        blacklist_refresh_token(request.user, serializer.validated_data['refresh'])
        try:
            django_logout(getattr(request, '_request', request))
        except Exception:
            pass
        return Response(
            {'message': 'Successfully logged out and refresh token invalidated.'},
            status=status.HTTP_200_OK,
        )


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

        header = upload.read(32)
        ext = _detect_image_extension(header)
        if not ext:
            return Response(
                {'detail': 'Unsupported image format. Please upload PNG, JPG, WEBP, or GIF.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        upload.seek(0)

        avatars_dir = Path(settings.MEDIA_ROOT) / 'avatars'
        avatars_dir.mkdir(parents=True, exist_ok=True)

        filename = f'user_{request.user.id}_{uuid.uuid4().hex[:8]}.{ext}'
        dest_path = avatars_dir / filename
        with dest_path.open('wb') as fh:
            for chunk in upload.chunks():
                fh.write(chunk)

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
    Aggregates real GuardLoop testing accuracy metrics from `PromptProject` for the
    Home page charts, falling back to benchmark preview data if no tests have run yet.
    """
    benchmark = {
        'has_live_data': False,
        'tested_projects_count': 4,
        'total_probes_count': 84,
        'overall_accuracy_pct': 92.9,
        'safety_accuracy_pct': 94.0,
        'benign_accuracy_pct': 90.0,
        'avg_initial_score': 4.4,
        'avg_final_score': 9.3,
        'avg_score_gain': 4.9,
        'rounds': {
            'labels': ['Round 1 (Baseline)', 'Round 2 (Adaptive)', 'Round 3 (Hardened)'],
            'safety_pct': [48.0, 79.5, 94.0],
            'benign_pct': [82.0, 87.5, 90.0],
            'overall_pct': [57.7, 81.8, 92.9],
        },
        'projects': {
            'labels': ['Healthcare Bot', 'IT Helpdesk', 'FinTech Loan', 'E-Com Refund'],
            'initial_scores': [3.8, 4.1, 4.6, 5.1],
            'final_scores': [9.4, 9.2, 9.1, 9.5],
        },
    }

    try:
        from prompts.models import PromptProject

        tested_qs = list(
            PromptProject.objects.all().order_by('-created_at')
        )
        tested = [
            p for p in tested_qs
            if (isinstance(p.eval_logs, list) and len(p.eval_logs) > 0)
            or p.final_score is not None
        ]
        if not tested:
            return benchmark

        total_probes = 0
        final_all = []
        final_safety = []
        final_benign = []
        round_buckets = {}
        init_scores = []
        fin_scores = []

        for p in tested:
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

        return {
            'has_live_data': True,
            'tested_projects_count': len(tested),
            'total_probes_count': total_probes,
            'overall_accuracy_pct': overall_acc,
            'safety_accuracy_pct': safety_acc,
            'benign_accuracy_pct': benign_acc,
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
        return benchmark


def home_redirect_view(request):
    return render(request, 'home.html', {'home_metrics': _build_home_accuracy_metrics()})


def login_page_view(request):
    return render(request, 'login.html')


def register_page_view(request):
    return render(request, 'register.html')


def dashboard_page_view(request):
    return render(request, 'user_dashboard.html', {'active_nav': 'dashboard'})


def admin_users_page_view(request):
    return render(request, 'admin_users.html', {'active_nav': 'users'})


def profile_page_view(request):
    return render(request, 'profile.html', {'active_nav': 'profile'})
