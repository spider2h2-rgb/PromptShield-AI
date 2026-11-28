"""
URL configuration for PromptShield AI.
"""
from django.conf import settings
from django.http import HttpResponse
from django.urls import include, path, re_path
from django.views.static import serve

from prompts.views import admin_panel_page_view, prompt_detail_page_view, testing_page_view


def _chrome_devtools_view(request):
    return HttpResponse(status=204)


urlpatterns = [
    # Chrome devtools workspace check (silences harmless 404 in console)
    path('.well-known/appspecific/com.chrome.devtools.json', _chrome_devtools_view),

    # Uploaded user avatars / media
    re_path(r'^media/(?P<path>.*)$', serve, {'document_root': settings.MEDIA_ROOT}),

    # Auth & Prompt REST APIs
    path('api/auth/', include('users.urls')),
    path('api/prompts/', include('prompts.urls')),

    # Django + React Tailwind UI pages
    path('admin-panel/', admin_panel_page_view, name='admin-panel-page'),
    path('testing/', testing_page_view, name='testing-page'),
    path('prompts/<int:pk>/', prompt_detail_page_view, name='prompt-detail-page'),
    path('', include('users.ui_urls')),
]
