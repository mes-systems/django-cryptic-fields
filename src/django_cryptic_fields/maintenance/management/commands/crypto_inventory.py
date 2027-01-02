"""Inspect explicit field scopes in a bounded authenticated read-only inventory."""

import json
import re
from dataclasses import asdict
from typing import Any

from django.core.management.base import BaseCommand, CommandError

from ...inventory import InventoryLimits, InventoryScope, scan_inventory
from .crypto_rewrap import _duration, _positive_number


def _max_rows(value: object) -> int:
    if type(value) is int:
        return value
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,6}", value):
        return int(value)
    raise CommandError("Expected an inventory row budget between 1 and 1000000.")


def _scope(value: object) -> InventoryScope:
    if type(value) is str and value.count(".") == 2:
        label, name = value.rsplit(".", 1)
        return InventoryScope(label, name)
    raise CommandError("Use --scope app_label.ModelName.field_name.")


class Command(BaseCommand):
    help = "Authenticate DCF values in explicit PostgreSQL scopes without writing or retiring keys."
    requires_system_checks = ()

    def add_arguments(self, parser):
        parser.add_argument("--database", required=True, help="One explicit PostgreSQL alias.")
        parser.add_argument(
            "--scope", action="append", help="Repeat app_label.ModelName.field_name."
        )
        parser.add_argument("--batch-size", default=100, help="IDs per batch (1–1000).")
        parser.add_argument("--max-rows", default=5_000, help="Global row budget (1–1000000).")
        parser.add_argument(
            "--rate-limit", default=20, help="Global row starts per second (1–100)."
        )
        parser.add_argument("--max-duration", default="5m", help="Cooperative budget, at most 1h.")

    def handle(self, *args: Any, **options: Any) -> None:
        try:
            values = options["scope"]
            if type(values) not in (list, tuple) or not 1 <= len(values) <= 64:
                raise CommandError("Supply 1–64 explicit inventory scopes.")
            report = scan_inventory(
                options["database"],
                tuple(_scope(value) for value in values),
                limits=InventoryLimits(
                    batch_size=_positive_number(options["batch_size"]),
                    max_rows=_max_rows(options["max_rows"]),
                    rate_limit=_positive_number(options["rate_limit"]),
                    max_duration=_duration(options["max_duration"]),
                ),
            )
        except CommandError:
            raise
        except Exception:  # noqa: BLE001 - command errors must not expose DB/provider data
            raise CommandError(
                "Inventory could not establish a safe PostgreSQL snapshot or field configuration."
            ) from None
        self.stdout.write(json.dumps(asdict(report), sort_keys=True))
        self.stdout.flush()
        if not report.complete or report.unreadable_rows:
            raise CommandError("Inventory incomplete or unreadable; inspect the aggregate report.")
