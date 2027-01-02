"""Explicit opt-in Django app for synchronous maintenance state."""

from django.apps import AppConfig


class MaintenanceConfig(AppConfig):
    name = "django_cryptic_fields.maintenance"
    label = "dcf_maintenance"
    verbose_name = "DCF maintenance"
