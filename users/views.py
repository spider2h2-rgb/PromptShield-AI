from django.contrib.auth import get_user_model, login as django_login, logout as django_logout
from django.shortcuts import redirect, render
from rest_framework import status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .jwt_auth import (
    blacklist_refresh_token,
    generate_tokens_for_user,
    rotate_refresh_token,
)
from .serializers import (
    LoginSerializer,
    LogoutSerializer,
    RegisterSerializer,
    TokenRefreshSerializer,
    UserSerializer,
)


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
        return Response(UserSerializer(request.user).data, status=status.HTTP_200_OK)


class SessionSyncView(APIView):
    """POST /api/auth/session-sync/ — Syncs JWT authenticated user into Django session."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        synced = _sync_django_session_user(request, request.user)
        return Response(
            {'synced': synced, 'username': request.user.username},
            status=status.HTTP_200_OK,
        )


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
