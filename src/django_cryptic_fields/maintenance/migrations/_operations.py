"""Stable migration operations needed to protect persisted executor ownership."""

from django.db import migrations
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.operations.base import Operation


class AddExecutorField(Operation):
    """Keep the ownership guard coupled to column removal on the owning model.

    Wrap rather than subclass AddField: a squashed migration must not fold
    away the guard with CreateModel or subsequent field operations.
    """

    reduces_to_sql = False  # A generated SQL script cannot preserve the Python rollback guard.

    def __init__(self, model_name, name, field):
        self.add_field = migrations.AddField(model_name, name, field)

    def state_forwards(self, app_label, state):
        self.add_field.state_forwards(app_label, state)

    def database_forwards(self, app_label, schema_editor, from_state, to_state):
        self.add_field.database_forwards(app_label, schema_editor, from_state, to_state)

    def database_backwards(self, app_label, schema_editor, from_state, to_state):
        plans = from_state.apps.get_model(app_label, self.add_field.model_name)
        connection = schema_editor.connection
        if not self.allow_migrate_model(connection.alias, plans):
            return
        if connection.vendor == "postgresql":
            # Hold through migration commit so insertion cannot race the guard.
            table = schema_editor.quote_name(plans._meta.db_table)
            schema_editor.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
        if plans.objects.using(connection.alias).exclude(executor="celery").exists():
            raise IrreversibleError(
                "Cannot remove persisted executor ownership from Django Tasks jobs."
            )
        schema_editor.remove_field(plans, plans._meta.get_field(self.add_field.name))

    def describe(self):
        return self.add_field.describe()
