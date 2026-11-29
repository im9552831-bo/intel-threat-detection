from django.contrib import admin
from .models import ThreatData, FileScanResult


@admin.register(ThreatData)
class ThreatDataAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'threat_type',
        'indicator',
        'severity',
        'is_malicious',
        'created_at'
    )

    list_filter = (
        'threat_type',
        'severity',
        'is_malicious'
    )

    search_fields = ('indicator', 'description')
    ordering = ('-created_at',)


@admin.register(FileScanResult)
class FileScanResultAdmin(admin.ModelAdmin):
    list_display = (
        'id',
        'file_name',
        'file_hash',
        'file_size',
        'scan_status',
        'created_at'
    )

    search_fields = ('file_name', 'file_hash')
    ordering = ('-created_at',)