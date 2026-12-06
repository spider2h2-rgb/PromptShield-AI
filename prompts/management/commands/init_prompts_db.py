from django.core.management.base import BaseCommand
from django.db import connection

CREATE_PROMPT_PROJECTS_MYSQL = """
CREATE TABLE IF NOT EXISTS prompt_projects (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id BIGINT NOT NULL,
    title VARCHAR(255) NOT NULL,
    original_prompt TEXT NOT NULL,
    optimized_prompt TEXT NULL,
    initial_score DOUBLE NULL,
    final_score DOUBLE NULL,
    avg_latency_ms DOUBLE NULL,
    total_tokens INT NULL,
    total_cost_usd DOUBLE NULL,
    rounds_taken INT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'Pending',
    audit_verdict VARCHAR(20) NULL,
    supervisor_logs LONGTEXT NOT NULL,
    eval_logs LONGTEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_prompt_projects_user
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
"""

CREATE_PROMPT_PROJECTS_SQLITE = """
CREATE TABLE IF NOT EXISTS prompt_projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    original_prompt TEXT NOT NULL,
    optimized_prompt TEXT NULL,
    initial_score REAL NULL,
    final_score REAL NULL,
    avg_latency_ms REAL NULL,
    total_tokens INTEGER NULL,
    total_cost_usd REAL NULL,
    rounds_taken INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'Pending',
    audit_verdict VARCHAR(20) NULL,
    supervisor_logs TEXT NOT NULL DEFAULT '[]',
    eval_logs TEXT NOT NULL DEFAULT '[]',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


class Command(BaseCommand):
    help = 'Creates and idempotently upgrades the `prompt_projects` table linked to `users`.'

    def handle(self, *args, **options):
        vendor = connection.vendor
        ddl = CREATE_PROMPT_PROJECTS_MYSQL if vendor == 'mysql' else CREATE_PROMPT_PROJECTS_SQLITE

        with connection.cursor() as cursor:
            cursor.execute(ddl)
            if vendor == 'mysql':
                cursor.execute("SHOW COLUMNS FROM prompt_projects LIKE 'audit_verdict'")
                if not cursor.fetchone():
                    cursor.execute(
                        "ALTER TABLE prompt_projects ADD COLUMN audit_verdict VARCHAR(20) NULL AFTER status"
                    )
            else:
                cursor.execute("PRAGMA table_info(prompt_projects)")
                cols = {row[1] for row in cursor.fetchall()}
                if 'audit_verdict' not in cols:
                    cursor.execute(
                        "ALTER TABLE prompt_projects ADD COLUMN audit_verdict VARCHAR(20) NULL"
                    )

        self.stdout.write(
            self.style.SUCCESS(f'[OK] `prompt_projects` table verified/created ({vendor}).')
        )
