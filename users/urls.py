from django.urls import path

from .views import (
    AdminUserDetailView,
    AdminUserListCreateView,
    ChangePasswordView,
    LoginView,
    LogoutView,
    MeView,
    PresenceHeartbeatView,
    ProfileAvatarView,
    ProfileView,
    RegisterView,
    SessionStatusView,
    SessionSyncView,
    TokenRefreshView,
)

urlpatterns = [
    path('register/', RegisterView.as_view(), name='auth-register'),
    path('login/', LoginView.as_view(), name='auth-login'),
    path('session/', SessionStatusView.as_view(), name='auth-session-status'),
    path('token/refresh/', TokenRefreshView.as_view(), name='auth-token-refresh'),
    path('logout/', LogoutView.as_view(), name='auth-logout'),
    path('me/', MeView.as_view(), name='auth-me'),
    path('presence/', PresenceHeartbeatView.as_view(), name='auth-presence'),
    path('session-sync/', SessionSyncView.as_view(), name='auth-session-sync'),
    path('profile/', ProfileView.as_view(), name='auth-profile'),
    path('profile/avatar/', ProfileAvatarView.as_view(), name='auth-profile-avatar'),
    path('change-password/', ChangePasswordView.as_view(), name='auth-change-password'),
    path('admin/users/', AdminUserListCreateView.as_view(), name='admin-users-list-create'),
    path('admin/users/<int:pk>/', AdminUserDetailView.as_view(), name='admin-users-detail'),
]
