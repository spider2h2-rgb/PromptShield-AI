from django.urls import path

from .views import (
    AdminOverviewView,
    PromptPlaygroundView,
    PromptProjectDetailView,
    PromptProjectListCreateView,
    PromptProjectOptimizeStreamView,
    PromptProjectOptimizeView,
    UpdatedPromptsListView,
)

urlpatterns = [
    path('admin/overview/', AdminOverviewView.as_view(), name='admin-overview'),
    path('updated-prompts/', UpdatedPromptsListView.as_view(), name='prompt-updated-list'),
    path('', PromptProjectListCreateView.as_view(), name='prompt-list-create'),
    path('<int:pk>/', PromptProjectDetailView.as_view(), name='prompt-detail'),
    path('<int:pk>/optimize/', PromptProjectOptimizeView.as_view(), name='prompt-optimize'),
    path('<int:pk>/optimize/stream/', PromptProjectOptimizeStreamView.as_view(), name='prompt-optimize-stream'),
    path('<int:pk>/playground/', PromptPlaygroundView.as_view(), name='prompt-playground'),
]
