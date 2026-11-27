from django.urls import path

from . import views


app_name = "offensive"


urlpatterns = [

    path(
        "",
        views.assessment_home,
        name="home"
    ),

    path(
        "<uuid:assessment_id>/delete/",
        views.delete_assessment,
        name="delete"
    ),

    path(
        "start/",
        views.start_assessment,
        name="start"
    ),

    path(
        "<uuid:assessment_id>/",
        views.assessment_detail,
        name="detail"
    ),

    path(
        "<uuid:assessment_id>/report/",
        views.assessment_report,
        name="report"
    ),

    path(
        "<uuid:assessment_id>/progress/",
        views.assessment_progress,
        name="progress"
    ),

    path(
        "<uuid:assessment_id>/verify-fix/",
        views.verify_fix_view,
        name="verify-fix"
    ),

    path(
        "<uuid:assessment_id>/export/json/",
        views.export_assessment_json,
        name="export-json"
    ),

    path(
        "<uuid:assessment_id>/export/markdown/",
        views.export_assessment_markdown,
        name="export-markdown"
    ),

    path(
        "<uuid:assessment_id>/ci-gate/",
        views.assessment_ci_gate,
        name="ci-gate"
    ),

    path(
        "firewall/",
        views.firewall_playground,
        name="firewall"
    ),

]