"""Preserve upstream PostgreSQL behavior except for the opt-in DCF compilers."""

from django.db.backends.postgresql.base import DatabaseWrapper as PostgreSQLDatabaseWrapper
from django.db.backends.postgresql.operations import (
    DatabaseOperations as PostgreSQLDatabaseOperations,
)


class DatabaseOperations(PostgreSQLDatabaseOperations):
    compiler_module = "django_cryptic_fields.db.backends.postgresql.compiler"


class DatabaseWrapper(PostgreSQLDatabaseWrapper):
    ops_class = DatabaseOperations
