"""Opt-in Django app for the durable PostgreSQL maintenance ledger."""

from django.apps import AppConfig


class MaintenanceConfig(AppConfig):
    name = "django_cryptic_fields.maintenance"
    label = "dcf_maintenance"
    verbose_name = "DCF maintenance"
