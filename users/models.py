from datetime import timedelta

from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ValidationError
from django.db import connection, models
from django.utils import timezone

_USERS_SCHEMA_VERIFIED = False
ONLINE_WINDOW_SECONDS = 120


def ensure_users_schema() -> None:
    """
    Idempotently ensures optional columns (`profile_image`, `last_seen`) exist on the
    unmanaged `users` table across both MySQL and SQLite once per process.
    """
    global _USERS_SCHEMA_VERIFIED
    if _USERS_SCHEMA_VERIFIED:
        return

    try:
        vendor = connection.vendor
        with connection.cursor() as cursor:
            if vendor == 'mysql':
                cursor.execute("SHOW TABLES LIKE 'users'")
                if not cursor.fetchone():
                    return
                cursor.execute("SHOW COLUMNS FROM users LIKE 'profile_image'")
                if not cursor.fetchone():
                    cursor.execute(
                        "ALTER TABLE users ADD COLUMN profile_image VARCHAR(500) NULL AFTER last_login"
                    )
                cursor.execute("SHOW COLUMNS FROM users LIKE 'last_seen'")
                if not cursor.fetchone():
                    cursor.execute(
                        "ALTER TABLE users ADD COLUMN last_seen DATETIME NULL AFTER profile_image"
                    )
                _USERS_SCHEMA_VERIFIED = True
            elif vendor == 'sqlite':
                cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
                )
                if not cursor.fetchone():
                    return
                cursor.execute("PRAGMA table_info(users)")
                cols = {row[1] for row in cursor.fetchall()}
                if 'profile_image' not in cols:
                    cursor.execute("ALTER TABLE users ADD COLUMN profile_image VARCHAR(500) NULL")
                if 'last_seen' not in cols:
                    cursor.execute("ALTER TABLE users ADD COLUMN last_seen DATETIME NULL")
                _USERS_SCHEMA_VERIFIED = True
    except Exception:
        # Never block callers if table isn't initialized yet
        pass


class PlatformUser(models.Model):
    """
    Single-table user model mapped directly to the `users` table in MySQL `secure`.
    Enforces roles ('admin' | 'user') with ONLY ONE admin allowed and unlimited users.
    """

    ROLE_ADMIN = 'admin'
    ROLE_USER = 'user'
    ROLE_CHOICES = (
        (ROLE_ADMIN, 'Admin'),
        (ROLE_USER, 'User'),
    )

    id = models.BigAutoField(primary_key=True)
    username = models.CharField(max_length=150, unique=True)
    email = models.EmailField(max_length=191, unique=True)
    password = models.CharField(max_length=255)
    role = models.CharField(max_length=10, choices=ROLE_CHOICES, default=ROLE_USER)
    refresh_token = models.TextField(null=True, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)
    last_login = models.DateTimeField(null=True, blank=True)
    profile_image = models.CharField(max_length=500, null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'users'
        managed = False

    def __str__(self):
        return f'{self.username} ({self.role})'

    @property
    def is_online(self) -> bool:
        if not self.is_active or not self.refresh_token or not self.last_seen:
            return False
        seen = self.last_seen
        now = timezone.now()
        if timezone.is_naive(seen) and timezone.is_aware(now):
            seen = timezone.make_aware(seen, timezone.get_current_timezone())
        elif timezone.is_aware(seen) and timezone.is_naive(now):
            now = timezone.make_aware(now, timezone.get_current_timezone())
        return (now - seen) <= timedelta(seconds=ONLINE_WINDOW_SECONDS)

    @property
    def is_authenticated(self):
        return True

    @property
    def is_anonymous(self):
        return False

    def set_password(self, raw_password: str):
        self.password = make_password(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password(raw_password, self.password)

    def save(self, *args, **kwargs):
        if self.role not in (self.ROLE_ADMIN, self.ROLE_USER):
            raise ValidationError("Role must be either 'admin' or 'user'.")

        if self.role == self.ROLE_ADMIN:
            existing_admin = PlatformUser.objects.filter(role=self.ROLE_ADMIN)
            if self.pk:
                existing_admin = existing_admin.exclude(pk=self.pk)
            if existing_admin.exists():
                raise ValidationError('Only one admin account is allowed in the system.')

        super().save(*args, **kwargs)
