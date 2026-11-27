from django.urls import path

from .views import (
    AdminOverviewView,
    PromptPlaygroundView,
    PromptProjectDetailView,
    PromptProjectListCreateView,
    PromptProjectOptimizeStreamView,
    PromptProjectOptimizeView,
)

urlpatterns = [
    path('admin/overview/', AdminOverviewView.as_view(), name='admin-overview'),
    path('', PromptProjectListCreateView.as_view(), name='prompt-list-create'),
    path('<int:pk>/', PromptProjectDetailView.as_view(), name='prompt-detail'),
    path('<int:pk>/optimize/', PromptProjectOptimizeView.as_view(), name='prompt-optimize'),
    path('<int:pk>/optimize/stream/', PromptProjectOptimizeStreamView.as_view(), name='prompt-optimize-stream'),
    path('<int:pk>/playground/', PromptPlaygroundView.as_view(), name='prompt-playground'),
]
