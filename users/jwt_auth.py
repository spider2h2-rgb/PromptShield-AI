import uuid
from datetime import datetime, timezone as dt_timezone

import jwt
from django.conf import settings
from django.utils import timezone
from rest_framework import authentication, exceptions

from .models import PlatformUser, ensure_users_schema


def _jwt_cfg():
    return settings.JWT_AUTH_CONFIG


def generate_tokens_for_user(user: PlatformUser) -> dict:
    """
    Generates a fresh JWT Access Token (60 mins) and Refresh Token (7 days),
    persists the active refresh token in the `users` table, and updates last_login.
    """
    cfg = _jwt_cfg()
    now = datetime.now(dt_timezone.utc)

    access_payload = {
        'token_type': 'access',
        'user_id': user.id,
        'username': user.username,
        'role': user.role,
        'jti': uuid.uuid4().hex,
        'iat': now,
        'exp': now + cfg['ACCESS_TOKEN_LIFETIME'],
    }
    refresh_payload = {
        'token_type': 'refresh',
        'user_id': user.id,
        'username': user.username,
        'role': user.role,
        'jti': uuid.uuid4().hex,
        'iat': now,
        'exp': now + cfg['REFRESH_TOKEN_LIFETIME'],
    }

    access_token = jwt.encode(access_payload, cfg['SIGNING_KEY'], algorithm=cfg['ALGORITHM'])
    refresh_token = jwt.encode(refresh_payload, cfg['SIGNING_KEY'], algorithm=cfg['ALGORITHM'])

    now_django = timezone.now()
    user.refresh_token = refresh_token
    user.last_login = now_django
    user.last_seen = now_django
    user.save(update_fields=['refresh_token', 'last_login', 'last_seen'])

    return {
        'access': access_token,
        'refresh': refresh_token,
    }


def decode_token(token_str: str, expected_type: str) -> dict:
    """Decodes and validates a JWT token's signature, expiration, and type."""
    cfg = _jwt_cfg()
    try:
        payload = jwt.decode(
            token_str,
            cfg['SIGNING_KEY'],
            algorithms=[cfg['ALGORITHM']],
        )
    except jwt.ExpiredSignatureError:
        raise exceptions.AuthenticationFailed('Token has expired.')
    except jwt.InvalidTokenError:
        raise exceptions.AuthenticationFailed('Invalid token.')

    if payload.get('token_type') != expected_type:
        raise exceptions.AuthenticationFailed(f'Invalid token type; expected {expected_type}.')

    return payload


def rotate_refresh_token(refresh_token_str: str) -> dict:
    """
    Validates the refresh token against the `users` table, rotates it,
    and invalidates the previous token immediately.
    """
    payload = decode_token(refresh_token_str, expected_type='refresh')
    user_id = payload.get('user_id')

    try:
        user = PlatformUser.objects.get(id=user_id, is_active=True)
    except PlatformUser.DoesNotExist:
        raise exceptions.AuthenticationFailed('User not found or inactive.')

    if not user.refresh_token or user.refresh_token != refresh_token_str:
        raise exceptions.AuthenticationFailed('Refresh token has been blacklisted or rotated.')

    return generate_tokens_for_user(user)


def blacklist_refresh_token(user: PlatformUser, refresh_token_str: str) -> None:
    """Clears the refresh token from the `users` table so it can never be reused."""
    payload = decode_token(refresh_token_str, expected_type='refresh')
    if payload.get('user_id') != user.id:
        raise exceptions.AuthenticationFailed('Token does not belong to the authenticated user.')

    if not user.refresh_token or user.refresh_token != refresh_token_str:
        raise exceptions.AuthenticationFailed('Refresh token is already blacklisted or invalid.')

    user.refresh_token = None
    user.last_seen = None
    user.save(update_fields=['refresh_token', 'last_seen'])


class PlatformJWTAuthentication(authentication.BaseAuthentication):
    """DRF Authentication class using `Authorization: Bearer <access_token>` against `users` table."""

    keyword = 'Bearer'

    def authenticate(self, request):
        auth_header = authentication.get_authorization_header(request).decode('utf-8')
        if not auth_header:
            return None

        parts = auth_header.split()
        if len(parts) != 2 or parts[0] != self.keyword:
            return None

        token_str = parts[1]
        payload = decode_token(token_str, expected_type='access')
        user_id = payload.get('user_id')

        ensure_users_schema()
        try:
            user = PlatformUser.objects.get(id=user_id, is_active=True)
        except PlatformUser.DoesNotExist:
            raise exceptions.AuthenticationFailed('User not found or inactive.')

        return (user, payload)

    def authenticate_header(self, request):
        return self.keyword
