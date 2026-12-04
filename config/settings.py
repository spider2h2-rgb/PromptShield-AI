"""
Django settings for PromptShield AI (Multi-Agent LLMOps & Red-Teaming Platform).
Connected to XAMPP MySQL database `secure` with a single `users` table.
"""

import os
import warnings
from datetime import timedelta
from pathlib import Path
from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables from .env
load_dotenv(BASE_DIR / '.env', override=False)

DEBUG = os.getenv('DEBUG', 'False').lower() in ('true', '1', 'yes')

_DEV_FALLBACK_SECRET_KEY = 'dev-only-insecure-promptshield-key-do-not-use-in-production'


def _resolve_secret_key(debug: bool) -> str:
    raw = os.getenv('SECRET_KEY', '').strip()
    if not debug:
        if not raw or len(raw) < 32 or raw.startswith('django-insecure'):
            raise ImproperlyConfigured(
                'SECRET_KEY must be set to a strong key (>= 32 chars, not starting with '
                '"django-insecure") when DEBUG=False.'
            )
        return raw

    if not raw or len(raw) < 32 or raw.startswith('django-insecure'):
        warnings.warn(
            'Using dev-only fallback SECRET_KEY because DEBUG=True and SECRET_KEY is unset or weak.',
            RuntimeWarning,
            stacklevel=2,
        )
        return raw or _DEV_FALLBACK_SECRET_KEY
    return raw


def _resolve_jwt_signing_key(debug: bool, secret_key: str) -> str:
    raw = os.getenv('JWT_SIGNING_KEY', '').strip()
    if raw:
        if not debug and len(raw) < 32:
            raise ImproperlyConfigured('JWT_SIGNING_KEY must be at least 32 characters when DEBUG=False.')
        return raw
    if not debug:
        raise ImproperlyConfigured('JWT_SIGNING_KEY must be set (>= 32 chars) when DEBUG=False.')
    return secret_key


SECRET_KEY = _resolve_secret_key(DEBUG)
JWT_SIGNING_KEY = _resolve_jwt_signing_key(DEBUG, SECRET_KEY)

ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv('ALLOWED_HOSTS', 'localhost,127.0.0.1').split(',')
    if host.strip()
]

# Application definition
# Minimal apps enabled so we only manage our single `users` table in MySQL `secure`.

INSTALLED_APPS = [
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.staticfiles',

    # Third-party apps
    'rest_framework',
    'corsheaders',

    # Local apps
    'users',
    'prompts',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'config.middleware.ContentSecurityPolicyMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'config.context_processors.platform_sidebar_stats',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

# Database (XAMPP MySQL `secure` via PyMySQL)

if os.getenv('USE_SQLITE', 'False').lower() in ('true', '1', 'yes'):
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.mysql',
            'NAME': os.getenv('DB_NAME', 'secure'),
            'USER': os.getenv('DB_USER', 'root'),
            'PASSWORD': os.getenv('DB_PASSWORD', ''),
            'HOST': os.getenv('DB_HOST', '127.0.0.1'),
            'PORT': os.getenv('DB_PORT', '3306'),
            'OPTIONS': {
                'charset': 'utf8mb4',
                'init_command': "SET sql_mode='STRICT_TRANS_TABLES'",
            },
        }
    }

# Password validation

AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {'min_length': 8},
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Internationalization

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

# Static files

STATIC_URL = 'static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

STORAGES = {
    'default': {
        'BACKEND': 'django.core.files.storage.FileSystemStorage',
    },
    'staticfiles': {
        'BACKEND': 'whitenoise.storage.CompressedStaticFilesStorage',
    },
}

MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Cache (used for login lockout tracking & DRF throttling)

CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': 'promptshield-default-cache',
    }
}

# Django REST Framework Configuration (JWT Auth + Zero-Cost Rate Limiting)

REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': (
        'users.jwt_auth.PlatformJWTAuthentication',
    ),
    'DEFAULT_PERMISSION_CLASSES': (
        'rest_framework.permissions.IsAuthenticated',
    ),
    'DEFAULT_THROTTLE_CLASSES': (
        'rest_framework.throttling.AnonRateThrottle',
        'rest_framework.throttling.UserRateThrottle',
        'rest_framework.throttling.ScopedRateThrottle',
    ),
    'DEFAULT_THROTTLE_RATES': {
        'anon': os.getenv('THROTTLE_ANON', '30/minute'),
        'user': os.getenv('THROTTLE_USER', '180/minute'),
        'llm_ops': os.getenv('THROTTLE_LLM_OPS', '300/hour'),
        'login': os.getenv('THROTTLE_LOGIN', '5/minute'),
        'register': os.getenv('THROTTLE_REGISTER', '3/minute'),
    },
}

# Security Headers & Production Transport Hardening

SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = 'DENY'
SECURE_REFERRER_POLICY = 'same-origin'

if not DEBUG:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_SSL_REDIRECT = os.getenv('SECURE_SSL_REDIRECT', 'True').lower() in ('true', '1', 'yes')
    SECURE_HSTS_SECONDS = int(os.getenv('SECURE_HSTS_SECONDS', '31536000'))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True

# Auth URL for Django @login_required views
LOGIN_URL = '/login/'

# JWT Configuration (Access: 60 mins, Refresh: 7 days, Rotate + Invalidate in `users` table)

JWT_AUTH_CONFIG = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=60),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=7),
    'ALGORITHM': 'HS256',
    'SIGNING_KEY': JWT_SIGNING_KEY,
}

# CORS & CSRF Configuration (Supports HttpOnly Refresh Cookie + CSRF Protection)

CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        'CORS_ALLOWED_ORIGINS',
        'http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000',
    ).split(',')
    if origin.strip()
]
CORS_ALLOW_CREDENTIALS = True

CSRF_TRUSTED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        'CSRF_TRUSTED_ORIGINS',
        ','.join(CORS_ALLOWED_ORIGINS),
    ).split(',')
    if origin.strip()
]
CSRF_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_HTTPONLY = False

REFRESH_COOKIE_NAME = 'ps_refresh_token'
REFRESH_COOKIE_HTTPONLY = True
REFRESH_COOKIE_SAMESITE = 'Lax'
REFRESH_COOKIE_SECURE = os.getenv('REFRESH_COOKIE_SECURE', str(not DEBUG)).lower() in ('true', '1', 'yes')
REFRESH_COOKIE_PATH = '/api/auth/'
REFRESH_COOKIE_MAX_AGE = int(JWT_AUTH_CONFIG['REFRESH_TOKEN_LIFETIME'].total_seconds())
