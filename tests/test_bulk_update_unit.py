"""Literal and pre-database contracts without shared model state or PostgreSQL."""

import asyncio
import unittest
from datetime import datetime, time, timedelta, timezone, tzinfo
from typing import Any, cast
from unittest.mock import patch
from zoneinfo import ZoneInfo

from django.db import models

from django_cryptic_fields import abulk_update_encrypted, bulk_update_encrypted
from django_cryptic_fields import bulk_update as helpers


class BulkUpdateBoundaryTests(unittest.TestCase):
    def test_bad_arguments_refuse_before_iterating_or_routing(self):
        def inaccessible():
            raise AssertionError("must not inspect objects")
            yield  # pragma: no cover

        bad_query = cast(Any, None)
        with patch.object(helpers.router, "db_for_write", side_effect=AssertionError("no routing")):
            for size in (False, 0, -1, 1.0):
                with self.subTest(size=size), self.assertRaises(ValueError):
                    bulk_update_encrypted(
                        bad_query, inaccessible(), ["body"], batch_size=cast(Any, size)
                    )
            with self.assertRaises(TypeError):
                bulk_update_encrypted(bad_query, inaccessible(), ["body"])
            with self.assertRaises(TypeError):
                asyncio.run(abulk_update_encrypted(bad_query, inaccessible(), ["body"]))

    def test_plain_json_snapshot_is_independent_and_bounded(self):
        value = {"x": ["original"]}
        frozen, size = helpers._plain_literal(models.JSONField(), value, 4096)
        value["x"][0] = "mutated"
        self.assertEqual(frozen, {"x": ["original"]})
        self.assertGreater(size, 0)
        with self.assertRaises(ValueError):
            helpers._plain_literal(models.JSONField(), frozen, size - 1)

    def test_plain_validation_errors_do_not_include_rejected_values(self):
        literal = "private marker for test"
        with self.assertRaises(ValueError) as caught:
            helpers._plain_literal(models.IntegerField(), literal, 4096)
        self.assertNotIn(literal, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)
        with self.assertRaises(TypeError):
            helpers._plain_literal(models.IntegerField(), models.F("another_field"), 4096)
        with self.assertRaises(ValueError):
            helpers._plain_literal(models.IntegerField(), None, 4096)

    def test_datetime_literals_require_immutable_timezone(self):
        class CustomTimezone(tzinfo):
            def utcoffset(self, dt):
                raise AssertionError("Validation must not consult custom offsets.")

            def dst(self, dt):
                raise AssertionError("Validation must not consult custom offsets.")

            def tzname(self, dt):
                return "custom"

        for field, literal in (
            (models.DateTimeField(), datetime(2026, 1, 1, tzinfo=CustomTimezone())),
            (models.TimeField(), time(12, tzinfo=CustomTimezone())),
        ):
            with self.subTest(field=field), self.assertRaises(TypeError):
                helpers._plain_literal(field, literal, 4096)
        for zone in (None, timezone.utc, timezone(timedelta(hours=3)), ZoneInfo("UTC")):
            with self.subTest(zone=zone):
                self.assertTrue(helpers._immutable_literal(datetime(2026, 1, 1, tzinfo=zone)))
                self.assertTrue(helpers._immutable_literal(time(12, tzinfo=zone)))
