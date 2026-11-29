
from datetime import timedelta

from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.utils import timezone

from threats.models import ThreatData, FileScanResult


@login_required(login_url="accounts:login")
def dashboard_home(request):

    # ==================================
    # 1. TOTAL THREAT STATISTICS
    # ==================================

    total_threats = ThreatData.objects.count()

    critical = ThreatData.objects.filter(
        severity="Critical"
    ).count()

    high = ThreatData.objects.filter(
        severity="High"
    ).count()

    medium = ThreatData.objects.filter(
        severity="Medium"
    ).count()

    low = ThreatData.objects.filter(
        severity="Low"
    ).count()

    # ==================================
    # 2. THREAT TYPE ANALYTICS
    # ==================================

    ip_count = ThreatData.objects.filter(
        threat_type="IP"
    ).count()

    url_count = ThreatData.objects.filter(
        threat_type="URL"
    ).count()

    other_count = total_threats - ip_count - url_count

    # ==================================
    # 3. FILE SCAN STATISTICS
    # ==================================

    total_files_scanned = FileScanResult.objects.count()

    # ==================================
    # 4. RECENT THREAT ACTIVITY
    # ==================================

    recent_threats = ThreatData.objects.order_by(
        "-created_at"
    )[:10]

    recent_files = FileScanResult.objects.order_by(
        "-created_at"
    )[:5]

    # ==================================
    # 5. LAST 7 DAYS ANALYTICS
    # ==================================

    today = timezone.localdate()

    daily_labels = []
    daily_counts = []

    for i in range(6, -1, -1):

        current_date = today - timedelta(days=i)

        count = ThreatData.objects.filter(
            created_at__date=current_date
        ).count()

        daily_labels.append(
            current_date.strftime("%d %b")
        )

        daily_counts.append(count)

    # ==================================
    # 6. SEVERITY ANALYTICS
    # ==================================

    severity_labels = [
        "Critical",
        "High",
        "Medium",
        "Low"
    ]

    severity_counts = [
        critical,
        high,
        medium,
        low
    ]

    # ==================================
    # 7. DASHBOARD CONTEXT
    # ==================================

    context = {

        "total_threats": total_threats,

        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,

        "ip_count": ip_count,
        "url_count": url_count,
        "other_count": other_count,

        "total_files_scanned": total_files_scanned,

        "recent_threats": recent_threats,
        "recent_files": recent_files,

        "daily_labels": daily_labels,
        "daily_counts": daily_counts,

        "severity_labels": severity_labels,
        "severity_counts": severity_counts,
    }

    return render(
        request,
        "dashboard/index.html",
        context
    )
