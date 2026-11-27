"""
URL configuration for PromptShield AI.
"""
from django.http import HttpResponse
from django.urls import include, path

from offensive.views import PromptFirewallScanAPIView
from prompts.views import admin_panel_page_view, prompt_detail_page_view


def _chrome_devtools_view(request):
    return HttpResponse(status=204)


urlpatterns = [
    # Chrome devtools workspace check (silences harmless 404 in console)
    path('.well-known/appspecific/com.chrome.devtools.json', _chrome_devtools_view),

    # Auth & Prompt REST APIs
    path('api/auth/', include('users.urls')),
    path('api/prompts/', include('prompts.urls')),
    path('api/shield/scan/', PromptFirewallScanAPIView.as_view(), name='prompt-firewall-scan'),
    path('offensive/', include('offensive.urls')),

    # Django + React Tailwind UI pages
    path('admin-panel/', admin_panel_page_view, name='admin-panel-page'),
    path('prompts/<int:pk>/', prompt_detail_page_view, name='prompt-detail-page'),
    path('', include('users.ui_urls')),
]
