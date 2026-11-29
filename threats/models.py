
from django.db import models


class ThreatData(models.Model):

    SEVERITY_CHOICES = [
        ("Critical", "Critical"),
        ("High", "High"),
        ("Medium", "Medium"),
        ("Low", "Low"),
        ("Informational", "Informational"),
    ]

    THREAT_TYPES = [
        ("IP", "IP Address"),
        ("URL", "URL"),
        ("File", "File"),
        ("Hash", "File Hash"),
    ]

    threat_type = models.CharField(
        max_length=20,
        choices=THREAT_TYPES
    )

    indicator = models.CharField(max_length=500)

    severity = models.CharField(
        max_length=20,
        choices=SEVERITY_CHOICES
    )

    description = models.TextField(blank=True)

    is_malicious = models.BooleanField(default=False)

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.threat_type} - {self.indicator}"


class FileScanResult(models.Model):

    file_name = models.CharField(max_length=255)

    file_hash = models.CharField(
        max_length=64,
        unique=True
    )

    file_size = models.PositiveBigIntegerField()

    file_type = models.CharField(
        max_length=100,
        blank=True
    )

    scan_status = models.CharField(
        max_length=50,
        default="Hash Calculated"
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.file_name

class IndicatorOfCompromise(models.Model):

    IOC_TYPES = [
        ("IP", "IP Address"),
        ("URL", "URL"),
        ("DOMAIN", "Domain"),
        ("HASH", "File Hash (SHA-256)"),
    ]

    SEVERITY_LEVELS = [
        ("Critical", "Critical"),
        ("High", "High"),
        ("Medium", "Medium"),
        ("Low", "Low"),
    ]

    indicator_type = models.CharField(
        max_length=20,
        choices=IOC_TYPES
    )

    value = models.CharField(
        max_length=500,
        unique=True
    )

    description = models.TextField(
        blank=True
    )

    severity = models.CharField(
        max_length=20,
        choices=SEVERITY_LEVELS,
        default="Medium"
    )

    source = models.CharField(
        max_length=200,
        blank=True
    )

    is_active = models.BooleanField(
        default=True
    )

    created_at = models.DateTimeField(
        auto_now_add=True
    )

    def __str__(self):
        return f"{self.indicator_type}: {self.value}"
