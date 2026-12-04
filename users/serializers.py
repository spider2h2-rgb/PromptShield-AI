from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

from .models import PlatformUser


def _validate_unique_username(value: str, exclude_pk=None) -> str:
    cleaned = value.strip()
    if len(cleaned) < 3:
        raise serializers.ValidationError('Username must be at least 3 characters long.')
    qs = PlatformUser.objects.filter(username__iexact=cleaned)
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    if qs.exists():
        raise serializers.ValidationError('A user with this username already exists.')
    return cleaned


def _validate_unique_email(value: str, exclude_pk=None) -> str:
    cleaned = value.strip().lower()
    qs = PlatformUser.objects.filter(email__iexact=cleaned)
    if exclude_pk is not None:
        qs = qs.exclude(pk=exclude_pk)
    if qs.exists():
        raise serializers.ValidationError('A user with this email address already exists.')
    return cleaned


class UserSerializer(serializers.ModelSerializer):
    """Serializer for returning authenticated user details from the `users` table."""

    is_online = serializers.SerializerMethodField()

    class Meta:
        model = PlatformUser
        fields = (
            'id',
            'username',
            'email',
            'role',
            'is_active',
            'is_online',
            'profile_image',
            'created_at',
            'last_login',
            'last_seen',
        )
        read_only_fields = fields

    def get_is_online(self, obj):
        return bool(obj.is_online)


class RegisterSerializer(serializers.Serializer):
    """Validates and registers a new user with a securely hashed password."""

    username = serializers.CharField(max_length=150, required=True)
    email = serializers.EmailField(max_length=191, required=True)
    password = serializers.CharField(
        write_only=True,
        required=True,
        validators=[validate_password],
        style={'input_type': 'password'},
    )
    role = serializers.ChoiceField(
        choices=[PlatformUser.ROLE_USER, PlatformUser.ROLE_ADMIN],
        default=PlatformUser.ROLE_USER,
        required=False,
    )

    def validate_username(self, value):
        return _validate_unique_username(value)

    def validate_email(self, value):
        return _validate_unique_email(value)

    def validate_role(self, value):
        if value == PlatformUser.ROLE_ADMIN and PlatformUser.objects.filter(role=PlatformUser.ROLE_ADMIN).exists():
            raise serializers.ValidationError('Only one admin account is allowed. Please register as a user.')
        return value

    def create(self, validated_data):
        user = PlatformUser(
            username=validated_data['username'],
            email=validated_data['email'],
            role=validated_data.get('role', PlatformUser.ROLE_USER),
            is_active=True,
        )
        user.set_password(validated_data['password'])
        user.save()
        return user


class ProfileUpdateSerializer(serializers.Serializer):
    """Validates self-service updates to username and email on Profile page."""

    username = serializers.CharField(max_length=150, required=False)
    email = serializers.EmailField(max_length=191, required=False)

    def validate_username(self, value):
        pk = self.instance.pk if self.instance else None
        return _validate_unique_username(value, exclude_pk=pk)

    def validate_email(self, value):
        pk = self.instance.pk if self.instance else None
        return _validate_unique_email(value, exclude_pk=pk)

    def update(self, instance, validated_data):
        if 'username' in validated_data:
            instance.username = validated_data['username']
        if 'email' in validated_data:
            instance.email = validated_data['email']
        instance.save(update_fields=['username', 'email'])
        return instance


class ChangePasswordSerializer(serializers.Serializer):
    """Validates current password verification and strong replacement password."""

    current_password = serializers.CharField(write_only=True, required=True)
    new_password = serializers.CharField(
        write_only=True,
        required=True,
        validators=[validate_password],
        style={'input_type': 'password'},
    )
    confirm_password = serializers.CharField(write_only=True, required=True)

    def validate(self, attrs):
        user = self.context['user']
        if not user.check_password(attrs['current_password']):
            raise serializers.ValidationError({'current_password': ['Current password is incorrect.']})
        if attrs['new_password'] != attrs['confirm_password']:
            raise serializers.ValidationError({'confirm_password': ['New passwords do not match.']})
        if attrs['current_password'] == attrs['new_password']:
            raise serializers.ValidationError(
                {'new_password': ['New password must differ from current password.']}
            )
        return attrs


class AdminUserCreateSerializer(serializers.Serializer):
    """Admin serializer to create a user or assign active/inactive status in DB."""

    username = serializers.CharField(max_length=150, required=True)
    email = serializers.EmailField(max_length=191, required=True)
    password = serializers.CharField(
        write_only=True,
        required=True,
        validators=[validate_password],
        style={'input_type': 'password'},
    )
    role = serializers.ChoiceField(
        choices=[PlatformUser.ROLE_USER, PlatformUser.ROLE_ADMIN],
        default=PlatformUser.ROLE_USER,
        required=False,
    )
    is_active = serializers.BooleanField(default=True, required=False)

    def validate_username(self, value):
        return _validate_unique_username(value)

    def validate_email(self, value):
        return _validate_unique_email(value)

    def validate_role(self, value):
        if value == PlatformUser.ROLE_ADMIN and PlatformUser.objects.filter(role=PlatformUser.ROLE_ADMIN).exists():
            raise serializers.ValidationError('Only one admin account is allowed in the system.')
        return value

    def create(self, validated_data):
        user = PlatformUser(
            username=validated_data['username'],
            email=validated_data['email'],
            role=validated_data.get('role', PlatformUser.ROLE_USER),
            is_active=validated_data.get('is_active', True),
        )
        user.set_password(validated_data['password'])
        user.save()
        return user


class AdminUserUpdateSerializer(serializers.Serializer):
    """Admin serializer to edit user metadata, active status, role, or reset password."""

    username = serializers.CharField(max_length=150, required=False)
    email = serializers.EmailField(max_length=191, required=False)
    role = serializers.ChoiceField(
        choices=[PlatformUser.ROLE_USER, PlatformUser.ROLE_ADMIN],
        required=False,
    )
    is_active = serializers.BooleanField(required=False)
    password = serializers.CharField(
        write_only=True,
        required=False,
        allow_blank=True,
        style={'input_type': 'password'},
    )

    def validate_username(self, value):
        pk = self.instance.pk if self.instance else None
        return _validate_unique_username(value, exclude_pk=pk)

    def validate_email(self, value):
        pk = self.instance.pk if self.instance else None
        return _validate_unique_email(value, exclude_pk=pk)

    def validate_password(self, value):
        if value:
            validate_password(value)
        return value

    def validate(self, attrs):
        request_user = self.context.get('request_user')
        instance = self.instance

        if 'role' in attrs:
            new_role = attrs['role']
            if new_role == PlatformUser.ROLE_ADMIN:
                other_admin = PlatformUser.objects.filter(role=PlatformUser.ROLE_ADMIN).exclude(pk=instance.pk)
                if other_admin.exists():
                    raise serializers.ValidationError({'role': ['Only one admin account is allowed in the system.']})
            if request_user and instance.pk == request_user.pk and new_role != PlatformUser.ROLE_ADMIN:
                raise serializers.ValidationError({'role': ['You cannot demote your own admin account.']})

        if 'is_active' in attrs and request_user and instance.pk == request_user.pk and not attrs['is_active']:
            raise serializers.ValidationError({'is_active': ['You cannot deactivate your own active admin account.']})

        return attrs

    def update(self, instance, validated_data):
        for field in ('username', 'email', 'role', 'is_active'):
            if field in validated_data:
                setattr(instance, field, validated_data[field])
        if validated_data.get('password'):
            instance.set_password(validated_data['password'])
        if 'is_active' in validated_data and not instance.is_active:
            instance.refresh_token = None
            instance.last_seen = None
        instance.save()
        return instance


class LoginSerializer(serializers.Serializer):
    """Validates username & password against hashed password in `users` table."""

    username = serializers.CharField(required=True)
    password = serializers.CharField(write_only=True, required=True)

    def validate(self, attrs):
        username = attrs['username'].strip()
        password = attrs['password']

        try:
            user = PlatformUser.objects.get(username__iexact=username, is_active=True)
        except PlatformUser.DoesNotExist:
            raise serializers.ValidationError({'detail': 'Invalid username or password.'})

        if not user.check_password(password):
            raise serializers.ValidationError({'detail': 'Invalid username or password.'})

        attrs['user'] = user
        return attrs


class TokenRefreshSerializer(serializers.Serializer):
    refresh = serializers.CharField(required=False, allow_blank=True, default='')


class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField(required=False, allow_blank=True, default='')
