import os
import secrets
import string

from django.core.management.base import BaseCommand
from django.db import connection

from users.models import PlatformUser, ensure_users_schema

_PW_UPPER = string.ascii_uppercase
_PW_LOWER = string.ascii_lowercase
_PW_DIGITS = string.digits
_PW_SYMBOLS = '!@#$%^&*()-_=+'
_PW_ALL = _PW_UPPER + _PW_LOWER + _PW_DIGITS + _PW_SYMBOLS


def _generate_random_password(length: int = 16) -> str:
    """Generates a cryptographically random password containing mixed character classes."""
    required = [
        secrets.choice(_PW_UPPER),
        secrets.choice(_PW_LOWER),
        secrets.choice(_PW_DIGITS),
        secrets.choice(_PW_SYMBOLS),
    ]
    remaining = [secrets.choice(_PW_ALL) for _ in range(max(0, length - len(required)))]
    chars = required + remaining
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)

CREATE_USERS_TABLE_MYSQL = """
CREATE TABLE IF NOT EXISTS users (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(150) NOT NULL UNIQUE,
    email VARCHAR(191) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role ENUM('admin', 'user') NOT NULL DEFAULT 'user',
    single_admin_guard TINYINT(1) AS (IF(role = 'admin', 1, NULL)) PERSISTENT UNIQUE,
    refresh_token TEXT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME NULL,
    profile_image VARCHAR(500) NULL,
    last_seen DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
"""

CREATE_USERS_TABLE_SQLITE = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(150) NOT NULL UNIQUE,
    email VARCHAR(191) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(10) NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    refresh_token TEXT NULL,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME NULL,
    profile_image VARCHAR(500) NULL,
    last_seen DATETIME NULL
);
"""

CREATE_SINGLE_ADMIN_INDEX_SQLITE = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_single_admin
ON users (role)
WHERE role = 'admin';
"""


class Command(BaseCommand):
    help = 'Creates ONLY the `users` table in the `secure` database and seeds a default admin account.'

    def handle(self, *args, **options):
        vendor = connection.vendor
        ddl = CREATE_USERS_TABLE_MYSQL if vendor == 'mysql' else CREATE_USERS_TABLE_SQLITE

        with connection.cursor() as cursor:
            cursor.execute(ddl)
            if vendor == 'mysql':
                cursor.execute("SHOW COLUMNS FROM users LIKE 'single_admin_guard'")
                if not cursor.fetchone():
                    cursor.execute("UPDATE users SET role = 'admin' WHERE username = 'admin'")
                    cursor.execute("UPDATE users SET role = 'user' WHERE role NOT IN ('admin', 'user') OR role IS NULL")
                    cursor.execute(
                        "ALTER TABLE users MODIFY COLUMN role ENUM('admin', 'user') NOT NULL DEFAULT 'user'"
                    )
                    cursor.execute(
                        "ALTER TABLE users ADD COLUMN single_admin_guard TINYINT(1) "
                        "AS (IF(role = 'admin', 1, NULL)) PERSISTENT UNIQUE AFTER role"
                    )
            elif vendor == 'sqlite':
                cursor.execute(CREATE_SINGLE_ADMIN_INDEX_SQLITE)

        ensure_users_schema()
        self.stdout.write(self.style.SUCCESS(f'[OK] `users` table verified/created ({vendor}).'))

        # Seed default Admin account (hashed password) if no admin exists yet
        admin_username = os.getenv('ADMIN_USERNAME', 'admin').strip() or 'admin'
        admin_email = os.getenv('ADMIN_EMAIL', 'admin@promptshield.ai').strip() or 'admin@promptshield.ai'
        env_password = os.getenv('ADMIN_PASSWORD', '').strip()

        existing_admin = (
            PlatformUser.objects.filter(role=PlatformUser.ROLE_ADMIN).first()
            or PlatformUser.objects.filter(username=admin_username).first()
        )
        if not existing_admin:
            generated_password = False
            if env_password:
                raw_password = env_password
            else:
                raw_password = _generate_random_password(16)
                generated_password = True

            admin_user = PlatformUser(
                username=admin_username,
                email=admin_email,
                role=PlatformUser.ROLE_ADMIN,
                is_active=True,
            )
            admin_user.set_password(raw_password)
            admin_user.save()

            if generated_password:
                self.stdout.write(
                    self.style.SUCCESS(
                        f'[OK] Admin created -> username: {admin_username} | '
                        f'one-time generated password: {raw_password}'
                    )
                )
                self.stdout.write(
                    self.style.WARNING(
                        '[SECURITY] Please change this generated admin password immediately after first login.'
                    )
                )
            else:
                self.stdout.write(
                    self.style.SUCCESS(
                        f'[OK] Admin created -> username: {admin_username} (password loaded from ADMIN_PASSWORD).'
                    )
                )
        else:
            self.stdout.write(self.style.WARNING('[INFO] Default admin account already exists.'))
