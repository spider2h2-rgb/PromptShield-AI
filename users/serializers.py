from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers

from .models import PlatformUser


class UserSerializer(serializers.ModelSerializer):
    """Serializer for returning authenticated user details from the `users` table."""

    class Meta:
        model = PlatformUser
        fields = ('id', 'username', 'email', 'role', 'created_at', 'last_login')
        read_only_fields = fields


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
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise serializers.ValidationError('Username must be at least 3 characters long.')
        if PlatformUser.objects.filter(username__iexact=cleaned).exists():
            raise serializers.ValidationError('A user with this username already exists.')
        return cleaned

    def validate_email(self, value):
        cleaned = value.strip().lower()
        if PlatformUser.objects.filter(email__iexact=cleaned).exists():
            raise serializers.ValidationError('A user with this email address already exists.')
        return cleaned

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
    refresh = serializers.CharField(required=True)


class LogoutSerializer(serializers.Serializer):
    refresh = serializers.CharField(required=True)
