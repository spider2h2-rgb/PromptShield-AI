from django.urls import path

from .views import (
    admin_users_page_view,
    dashboard_page_view,
    home_redirect_view,
    login_page_view,
    profile_page_view,
    register_page_view,
)

urlpatterns = [
    path('', home_redirect_view, name='home'),
    path('login/', login_page_view, name='login-page'),
    path('register/', register_page_view, name='register-page'),
    path('dashboard/', dashboard_page_view, name='dashboard-page'),
    path('admin-users/', admin_users_page_view, name='admin-users-page'),
    path('profile/', profile_page_view, name='profile-page'),
]
