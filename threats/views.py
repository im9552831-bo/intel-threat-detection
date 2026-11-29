
import hashlib
import os
import csv

from django.shortcuts import render, redirect, get_object_or_404
from django.http import HttpResponse
from django.db.models import Q
from django.core.paginator import Paginator
from django.views.decorators.http import require_http_methods
from django.contrib.auth.decorators import login_required
from django.contrib import messages

from .models import ThreatData, FileScanResult, IndicatorOfCompromise

from networking.ip_analyzer import analyze_ip
from networking.url_analyzer import analyze_url
from networking.ioc_validator import validate_ioc

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm


# =====================================================
# IOC DATABASE MATCHING
# =====================================================

def find_ioc_match(indicator_type, value):

    match = IndicatorOfCompromise.objects.filter(
        indicator_type=indicator_type,
        value__iexact=value.strip(),
        is_active=True
    ).first()

    if match:
        return {
            "matched": True,
            "indicator": match,
            "message": "Matching active IoC found in the database."
        }

    return {
        "matched": False,
        "indicator": None,
        "message": "No matching active IoC found."
    }


# =====================================================
# 1. IP ADDRESS AND URL THREAT ANALYZER
# =====================================================

@login_required(login_url="accounts:login")
@require_http_methods(["GET", "POST"])
def analyze_threat(request):

    result = None

    if request.method == "POST":

        indicator = request.POST.get("indicator", "").strip()
        threat_type = request.POST.get("threat_type", "").strip()

        # Initialize IoC matching result
        ioc_match = None

        try:

            if not indicator:
                raise ValueError(
                    "Please enter an IP address or URL."
                )

            # -----------------------------------------
            # IP ADDRESS ANALYSIS
            # -----------------------------------------

            if threat_type == "IP":

                analysis = analyze_ip(indicator)

                if not analysis["valid"]:
                    raise ValueError("Invalid IP address.")

                # Check active IP indicators
                ioc_match = find_ioc_match("IP", indicator)

                analysis_severity = analysis["severity"]

                severity = (
                    analysis_severity
                    if analysis_severity in [
                        "Critical", "High", "Medium", "Low"
                    ]
                    else "Low"
                )

                risk_score = 0

                description = (
                    f"Analysis Type: IP Address\n"
                    f"Category: {analysis['category']}\n"
                    f"IP Version: {analysis['version']}\n"
                    f"Private IP: {analysis['is_private']}\n"
                    f"Public IP: {analysis['is_public']}\n"
                    f"Loopback: {analysis['is_loopback']}\n"
                    f"Reputation: {analysis['reputation']}"
                )

            # -----------------------------------------
            # URL ANALYSIS
            # -----------------------------------------

            elif threat_type == "URL":

                analysis = analyze_url(indicator)

                if not analysis["valid"]:
                    raise ValueError(
                        "Invalid URL. Enter a valid HTTP or HTTPS URL."
                    )

                # Check active URL indicators
                ioc_match = find_ioc_match("URL", indicator)

                risk_score = analysis["risk_score"]

                analysis_severity = analysis["severity"]

                severity = (
                    analysis_severity
                    if analysis_severity in [
                        "Critical", "High", "Medium", "Low"
                    ]
                    else "Low"
                )

                findings = analysis.get("findings", [])

                description = (
                    f"Analysis Type: URL\n"
                    f"Risk Score: {risk_score}/100\n"
                    f"Analysis Severity: {analysis_severity}\n"
                    f"Findings: {'; '.join(findings) if findings else 'No suspicious patterns detected'}\n"
                    f"Message: {analysis['message']}"
                )

            else:

                raise ValueError("Please select IP or URL.")

            # -----------------------------------------
            # SAVE ANALYSIS RESULT
            # -----------------------------------------

            record = ThreatData.objects.create(
                threat_type=threat_type,
                indicator=indicator,
                severity=severity,
                description=description,
                is_malicious=False
            )

            # -----------------------------------------
            # SUCCESS RESULT
            # -----------------------------------------

            result = {
                "success": True,
                "record": record,
                "analysis": analysis,
                "risk_score": risk_score,
                "analysis_severity": analysis_severity,
                "ioc_match": ioc_match,
                "message": "Analysis completed and saved successfully."
            }

        except ValueError as error:

            result = {
                "success": False,
                "message": str(error)
            }

    return render(
        request,
        "threats/analyze.html",
        {"result": result}
    )


# =====================================================
# 2. FILE SCANNER AND FILE SCAN HISTORY
# =====================================================

@login_required(login_url="accounts:login")
@require_http_methods(["GET", "POST"])
def scan_file(request):

    result = None

    if request.method == "POST":

        uploaded_file = request.FILES.get("file")

        if not uploaded_file:

            result = {
                "success": False,
                "message": "Please select a file."
            }

        elif uploaded_file.size > 10 * 1024 * 1024:

            result = {
                "success": False,
                "message": "File size must be below 10 MB."
            }

        else:

            try:

                sha256 = hashlib.sha256()

                for chunk in uploaded_file.chunks():
                    sha256.update(chunk)

                file_hash = sha256.hexdigest()
                # Check file hash against active IoC database
                ioc_match = find_ioc_match("HASH", file_hash)
                file_name = os.path.basename(
                    uploaded_file.name
                )

                record, created = FileScanResult.objects.get_or_create(
                    file_hash=file_hash,
                    defaults={
                        "file_name": file_name,
                        "file_size": uploaded_file.size,
                        "file_type": uploaded_file.content_type or "Unknown",
                        "scan_status": "Hash Calculated"
                    }
                )

                result = {
                    "success": True,
                    "record": record,
                    "created": created,
                    "ioc_match": ioc_match,
                    "message": (
                        "SHA-256 hash calculated successfully. "
                        "This does not confirm that the file is safe."
                    )
                }

            except Exception:

                result = {
                    "success": False,
                    "message": "Unable to process this file."
                }

    # FILE SCAN HISTORY

    file_scans = FileScanResult.objects.all().order_by(
        "-created_at"
    )

    search = request.GET.get("search", "").strip()

    if search:

        file_scans = file_scans.filter(
            Q(file_name__icontains=search) |
            Q(file_hash__icontains=search)
        )

    total_file_scans = file_scans.count()

    paginator = Paginator(file_scans, 10)

    page_obj = paginator.get_page(
        request.GET.get("page")
    )

    context = {
        "result": result,
        "file_scans": page_obj,
        "page_obj": page_obj,
        "search": search,
        "total_file_scans": total_file_scans,
    }

    return render(
        request,
        "threats/file_scan.html",
        context
    )


# =====================================================
# 3. THREAT REPORTS AND FILTERING
# =====================================================

@login_required(login_url="accounts:login")
def threat_reports(request):

    threats = ThreatData.objects.all().order_by(
        "-created_at"
    )

    search = request.GET.get("search", "").strip()
    severity = request.GET.get("severity", "")

    if search:

        threats = threats.filter(
            indicator__icontains=search
        )

    if severity in [
        "Critical", "High", "Medium", "Low"
    ]:

        threats = threats.filter(
            severity=severity
        )

    context = {
        "threats": threats,
        "search": search,
        "selected_severity": severity,
        "total_reports": threats.count(),
        "critical_count": threats.filter(
            severity="Critical"
        ).count(),
        "high_count": threats.filter(
            severity="High"
        ).count(),
        "medium_count": threats.filter(
            severity="Medium"
        ).count(),
        "low_count": threats.filter(
            severity="Low"
        ).count(),
    }

    return render(
        request,
        "threats/reports.html",
        context
    )


# =====================================================
# 4. EXPORT THREAT REPORTS TO CSV
# =====================================================

@login_required(login_url="accounts:login")
def export_threat_reports(request):

    response = HttpResponse(
        content_type="text/csv"
    )

    response["Content-Disposition"] = (
        'attachment; filename="threat_detection_reports.csv"'
    )

    writer = csv.writer(response)

    writer.writerow([
        "ID",
        "Threat Type",
        "Indicator",
        "Severity",
        "Description",
        "Is Malicious",
        "Created At"
    ])

    threats = ThreatData.objects.all().order_by(
        "-created_at"
    )

    for threat in threats:

        writer.writerow([
            threat.id,
            threat.threat_type,
            threat.indicator,
            threat.severity,
            threat.description,
            threat.is_malicious,
            threat.created_at.strftime(
                "%Y-%m-%d %H:%M:%S"
            ) if threat.created_at else ""
        ])

    return response


# =====================================================
# 5. EXPORT THREAT REPORTS TO PDF
# =====================================================

@login_required(login_url="accounts:login")
def export_pdf_reports(request):

    response = HttpResponse(
        content_type="application/pdf"
    )

    response["Content-Disposition"] = (
        'attachment; filename="threat_detection_report.pdf"'
    )

    document = SimpleDocTemplate(
        response,
        pagesize=landscape(A4),
        rightMargin=12 * mm,
        leftMargin=12 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm
    )

    styles = getSampleStyleSheet()

    elements = []

    elements.append(
        Paragraph(
            "INTEL-BASED THREAT DETECTION SYSTEM",
            styles["Title"]
        )
    )

    elements.append(
        Paragraph(
            "Threat Intelligence Security Report",
            styles["Heading2"]
        )
    )

    elements.append(
        Spacer(1, 15)
    )

    threats = ThreatData.objects.all().order_by(
        "-created_at"
    )

    data = [
        ["ID", "Type", "Indicator", "Severity", "Date"]
    ]

    for threat in threats:

        data.append([
            str(threat.id),
            threat.threat_type,
            threat.indicator,
            threat.severity,
            threat.created_at.strftime(
                "%d-%m-%Y %H:%M"
            ) if threat.created_at else ""
        ])

    elements.append(
        Paragraph(
            f"Total recorded indicators: {threats.count()}",
            styles["Heading3"]
        )
    )

    table = Table(
        data,
        repeatRows=1
    )

    table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#14243A")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),
            (
                "FONTSIZE",
                (0, 0),
                (-1, -1),
                8
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [
                    colors.white,
                    colors.HexColor("#EAF0F7")
                ]
            ),
            (
                "VALIGN",
                (0, 0),
                (-1, -1),
                "MIDDLE"
            ),
            (
                "PADDING",
                (0, 0),
                (-1, -1),
                7
            ),
        ])
    )

    elements.append(table)

    elements.append(
        Spacer(1, 15)
    )

    elements.append(
        Paragraph(
            "Disclaimer: Severity classifications are based on local "
            "screening rules and are not independently verified threat verdicts.",
            styles["Italic"]
        )
    )

    document.build(elements)

    return response


# =====================================================
# 6. IOC MANAGEMENT
# =====================================================

@login_required(login_url="accounts:login")
@require_http_methods(["GET", "POST"])
def ioc_management(request):

    if request.method == "POST":

        indicator_type = request.POST.get(
            "indicator_type", ""
        ).strip()

        value = request.POST.get(
            "value", ""
        ).strip()

        description = request.POST.get(
            "description", ""
        ).strip()

        severity = request.POST.get(
            "severity", "Medium"
        ).strip()

        source = request.POST.get(
            "source", ""
        ).strip()

        valid_types = ["IP", "URL", "DOMAIN", "HASH"]

        valid_severities = [
            "Critical", "High", "Medium", "Low"
        ]

        if indicator_type not in valid_types:

            messages.error(
                request,
                "Please select a valid indicator type."
            )

        elif not value:

            messages.error(
                request,
                "Please enter an indicator value."
            )

        elif severity not in valid_severities:

            messages.error(
                request,
                "Please select a valid severity."
            )

        else:

            is_valid, validation_message = validate_ioc(
                indicator_type,
                value
            )

            if not is_valid:

                messages.error(
                    request,
                    validation_message
                )

            elif IndicatorOfCompromise.objects.filter(
                value__iexact=value
            ).exists():

                messages.error(
                    request,
                    "This indicator already exists."
                )

            else:

                IndicatorOfCompromise.objects.create(
                    indicator_type=indicator_type,
                    value=value,
                    description=description,
                    severity=severity,
                    source=source
                )

                messages.success(
                    request,
                    "IoC indicator added successfully!"
                )

    indicators = IndicatorOfCompromise.objects.all().order_by(
        "-created_at"
    )

    search = request.GET.get("search", "").strip()

    indicator_type = request.GET.get(
        "type", ""
    ).strip()

    if search:

        indicators = indicators.filter(
            value__icontains=search
        )

    if indicator_type in [
        "IP", "URL", "DOMAIN", "HASH"
    ]:

        indicators = indicators.filter(
            indicator_type=indicator_type
        )

    context = {
        "indicators": indicators,
        "search": search,
        "selected_type": indicator_type,
        "total_iocs": IndicatorOfCompromise.objects.count(),
        "ip_ioc_count": IndicatorOfCompromise.objects.filter(
            indicator_type="IP"
        ).count(),
    }

    return render(
        request,
        "threats/ioc_management.html",
        context
    )


# =====================================================
# 7. DELETE IOC
# =====================================================

@login_required(login_url="accounts:login")
@require_http_methods(["POST"])
def delete_ioc(request, ioc_id):

    indicator = get_object_or_404(
        IndicatorOfCompromise,
        id=ioc_id
    )

    indicator.delete()

    messages.success(
        request,
        "IoC indicator deleted successfully."
    )

    return redirect("threats:ioc")


# =====================================================
# 8. TOGGLE IOC ACTIVE STATUS
# =====================================================

@login_required(login_url="accounts:login")
@require_http_methods(["POST"])
def toggle_ioc_status(request, ioc_id):

    indicator = get_object_or_404(
        IndicatorOfCompromise,
        id=ioc_id
    )

    indicator.is_active = not indicator.is_active

    indicator.save(
        update_fields=["is_active"]
    )

    messages.success(
        request,
        "IoC status updated successfully."
    )

    return redirect("threats:ioc")
