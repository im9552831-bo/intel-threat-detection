from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("dashboard.urls")),
    path("threats/", include("threats.urls")),
    path("accounts/", include("accounts.urls")),
]
