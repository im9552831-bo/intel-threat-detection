
from django.urls import path
from . import views

app_name = "threats"

urlpatterns = [
    path("analyze/", views.analyze_threat, name="analyze"),
    path("file-scan/", views.scan_file, name="file_scan"),
    path("reports/", views.threat_reports, name="reports"),
    path("reports/export/", views.export_threat_reports, name="export_reports"),
    path("reports/export-pdf/", views.export_pdf_reports, name="export_pdf_reports"),
    path("ioc/", views.ioc_management, name="ioc"),
    path("ioc/<int:ioc_id>/delete/", views.delete_ioc, name="delete_ioc"),
path("ioc/<int:ioc_id>/toggle/", views.toggle_ioc_status, name="toggle_ioc"),
]
