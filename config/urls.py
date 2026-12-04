"""
URL configuration for PromptShield AI.
"""
from pathlib import PurePosixPath

from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.urls import include, path, re_path
from django.views.static import serve

from prompts.views import admin_panel_page_view, prompt_detail_page_view, testing_page_view


def _chrome_devtools_view(request: HttpRequest) -> HttpResponse:
    return HttpResponse(status=204)


def _serve_media_with_headers(
    request: HttpRequest,
    path: str,
    document_root: str | None = None,
) -> HttpResponse:
    """Serves local development media files with safe content headers."""
    response = serve(request, path, document_root=document_root)
    filename = PurePosixPath(path).name or 'file'
    safe_filename = ''.join(ch for ch in filename if ch.isalnum() or ch in ('-', '_', '.')) or 'file'
    response['X-Content-Type-Options'] = 'nosniff'
    response['Content-Disposition'] = f'inline; filename="{safe_filename}"'
    return response


urlpatterns = [
    # Chrome devtools workspace check (silences harmless 404 in console)
    path('.well-known/appspecific/com.chrome.devtools.json', _chrome_devtools_view),

    # Auth & Prompt REST APIs
    path('api/auth/', include('users.urls')),
    path('api/prompts/', include('prompts.urls')),

    # Django + React Tailwind UI pages
    path('admin-panel/', admin_panel_page_view, name='admin-panel-page'),
    path('testing/', testing_page_view, name='testing-page'),
    path('prompts/<int:pk>/', prompt_detail_page_view, name='prompt-detail-page'),
    path('', include('users.ui_urls')),
]

# Local development media serving only; production should serve /media/ via Nginx or cloud storage.
if settings.DEBUG:
    urlpatterns.append(
        re_path(
            r'^media/(?P<path>.*)$',
            _serve_media_with_headers,
            {'document_root': settings.MEDIA_ROOT},
        )
    )
