from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ValidationError
from django.db import models
from django.utils import timezone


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

    class Meta:
        db_table = 'users'
        managed = False

    def __str__(self):
        return f'{self.username} ({self.role})'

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
