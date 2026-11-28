from django.core.management.base import BaseCommand
from django.db import connection

from users.models import PlatformUser, ensure_users_schema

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

        # Seed default Admin account (hashed password) if not already present
        admin_user = PlatformUser.objects.filter(username='admin').first()
        if not admin_user:
            admin_user = PlatformUser(
                username='admin',
                email='admin@promptshield.ai',
                role='admin',
                is_active=True,
            )
            admin_user.set_password('Admin@123')
            admin_user.save()
            self.stdout.write(
                self.style.SUCCESS('[OK] Default admin created -> username: admin | password: Admin@123')
            )
        else:
            self.stdout.write(self.style.WARNING('[INFO] Default admin account already exists.'))
