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

def home_redirect_view(request):
    return render(request, 'home.html')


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
