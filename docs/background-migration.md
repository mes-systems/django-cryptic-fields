# Run logical-route migration in the background

Use the opt-in PostgreSQL maintenance app from the [logical-route migration
runbook](migration.md), including its backup, scope, route activation and database
prerequisites. Choose one supported executor; installing DCF starts neither
workers nor schedules. Use one canonical alias per physical database, and keep
the same schema, resolver, routes and dedicated physical queue on producers and
workers. Run the example commands from the consuming Django project directory.

## Configure a Celery worker

Install
`django-cryptic-fields[celery]` on a supported Python (from this checkout,
`python -m pip install '.[celery]'`). The extra uses stable
[Celery 5.7](https://docs.celeryq.dev/en/stable/history/whatsnew-5.7.html) on
Python 3.10–3.14. Python 3.15 does not install this extra's Celery dependency
and cannot register these tasks, even if Celery is installed separately. The
base package and synchronous runner still support Python 3.15. If a Vault
policy requires a TLS/runtime capability unavailable to your Celery workers,
use the synchronous runner or a separately configured Django Tasks worker on
a compatible runtime; do not lower the policy.

Configure a trusted private
RabbitMQ (py-amqp) or Redis broker and a queue not consumed by ordinary application
workers. For Redis, install a compatible Redis client (for example via
`celery[redis]>=5.7,<5.8`); the generic DCF extra does not choose a broker.
Restrict broker publish/consume permissions to the intended services. Use
authenticated transport and accept only JSON on the dedicated worker. DCF
declares the configured queue with its existing options, then publishes
directly to its actual name (RabbitMQ's default exchange, not an app-wide
catch-all or shared exchange binding). Broker permissions must allow this
route. A queue alias is not accepted. If Celery's automatic queue creation
is disabled, list the dedicated queue in the app's `task_queues` explicitly. Do not
put this queue on a shared or publicly writable broker. The library produces
only the identifiers described in [capacity and failure semantics](#capacity-and-failure-semantics); it cannot sanitize arbitrary messages
that other publishers inject before Celery calls the task.

In Django settings, after picking a dedicated alias/queue:

```python
DCF_MIGRATION_CELERY_APP = "project.celery.app"  # dotted Celery instance, not a module
DCF_MIGRATION_CELERY_DATABASE = "default"
DCF_MIGRATION_CELERY_QUEUE = "crypto_maintenance"
CELERY_ACCEPT_CONTENT = ["json"]
```

In that Celery application's setup, explicitly register the batch task after configuring
the app. This neither starts workers nor changes global Celery settings:

```python
from django_cryptic_fields.maintenance.celery import register_migration_tasks

register_migration_tasks(app)
```

Use Celery protocol 2 with eager execution off, and start a dedicated **prefork**
worker to enforce the task limits. Registration and publishing refuse an
app that accepts additional serialization formats:

```shell
python manage.py migrate dcf_maintenance --database default
celery -A project.celery:app worker --pool=prefork --concurrency=1 \
  --prefetch-multiplier=1 --queues=crypto_maintenance
```

The worker acknowledges late and does not request broker requeue on child death.
Broker redelivery remains possible. The task `django_cryptic_fields.migration.batch`
is internal; do not publish it directly.

After configuring one executor, follow [schedule and control a job](#schedule-and-control-a-job).

## Configure a Django Tasks worker

[Django Tasks](https://docs.djangoproject.com/en/6.1/topics/tasks/) defines
how to enqueue tasks, not how to run a production worker. DCF supports this
executor with stable Django 6.0/6.1 on Linux CPython 3.12–3.15, PostgreSQL and
[django-ox 1.10.0](https://pypi.org/project/django-ox/1.10.0/) (no Redis or
RabbitMQ). Install the `django-cryptic-fields[django-tasks]` extra alongside
a supported Django version. The extra does not upgrade Django 5.2 or
configure a worker. The backport, Immediate/Dummy backends and unqualified
third-party backends are not supported for this executor.

Use one canonical PostgreSQL alias for the target rows, DCF ledger and
`OxTask` writes. Keep a stable schema and the same alias, resolver, route and
queue settings across dispatchers and workers. If you use a database router,
its unconditional write decision for the `django_ox.OxTask` model must be this
alias; do not send these task rows to a replica or change the route at runtime.
Configure finite PostgreSQL connection, lock and statement deadlines for this
maintenance connection and finite provider I/O timeouts. The publisher uses
your database connection limits; it supplies no separate network watchdog.

Add `"django_ox"` to `INSTALLED_APPS` alongside the opt-in DCF maintenance app.
Add the dedicated alias to your project's existing `TASKS` without replacing
the application's default backend. If defining `TASKS` for the first time,
also include Django's default ImmediateBackend or your ordinary backend as
the `default` entry (the maintenance task never uses it):

```python
DCF_MIGRATION_TASKS_DATABASE = "default"
DCF_MIGRATION_TASKS_BACKEND = "dcf_rewrap"
DCF_MIGRATION_TASKS_QUEUE = "crypto_maintenance"

TASKS["dcf_rewrap"] = {
    "BACKEND": "django_ox.backend.OxBackend",
    "QUEUES": ["crypto_maintenance"],
    "OPTIONS": {"MAX_ATTEMPTS": 1, "TASK_TIMEOUT": 70, "TASK_TIMEOUT_GRACE": 20},
}
```

That physical queue name must be reserved across the whole Ox task table.
Ox workers claim by queue name, not by backend alias; ordinary workers must
not select this queue or use an all-queues wildcard, even if their settings
are in another process. The DCF backend accepts no schedules, custom worker
or per-queue timeout overrides. DCF isolates **claims** to the dedicated
queue; Ox's reaper also processes expired task leases for other queues in
the same task table. If this shared cleanup is not acceptable, only use
this executor where its task table has no ordinary tasks. Queue rows and publisher
credentials must be writable only by trusted application services.

Before enabling Django Tasks, stop and drain every background dispatcher and
worker predating executor-aware ledger code on this database. Apply the schema changes and deploy executor-aware
code to both transports. Existing plans keep their original Celery owner and
publication/checkpoint state. An executor choice is fixed for the job UUID;
no settings change, resume or retry can hand a job over to another executor.
Downgrading the ledger with Django Tasks plans present is refused, rather than
silently converting them to Celery. Use Django's `migrate` command, not a
generated/raw SQL script, for this guarded migration. Do not run old
background code against an executor-aware ledger. A transport switch requires an explicitly scoped new job after
stopping and draining the old one; do not reset its plan or checkpoints.

```shell
python manage.py migrate dcf_maintenance --database default
python manage.py migrate django_ox --database default
python manage.py ox_worker --database default --backend dcf_rewrap \
  --queues crypto_maintenance --concurrency 1
```

Run that worker under a process supervisor that restarts a failed/recycled
process. Use that dedicated worker configuration exactly; do not override
its timeout or recycle grace through an alternate launcher. Each Ox row
permits one attempt. The worker's cooperative timeout is 70 s with a 20 s
hard recycle grace, less than the DCF lease of 120 s. A
cooperative interruption inside the migration can pause the job with a
sanitized error; inspect the ledger and resume it after resolving the cause.
A process loss or watchdog recycle with an unfinished durable claim is
reconciled after expiration. Never use the Ox task result as proof that a
row migrated.
Monitor and prune finished Ox rows under normal retention; ready rows from
unknown publications can remain until consumed, but their generations are fenced.

## Schedule and control a job

First follow the [dry-run and scope approval](migration.md#inspect-and-run-a-job).
Use your recorded fresh UUID (`JOB_ID`), and replace the example database alias,
model, field and route tokens with the authorized scope. These commands use Celery
by default; for Django Tasks add `--executor django-tasks` to every
`crypto_rewrap_enqueue` invocation, including resume and reconciliation:

```shell
python manage.py crypto_rewrap_enqueue --database default \
  --model contacts.Contact --field email --job-id "$JOB_ID" \
  --from-key aes_256_gcm:contact-old:1 --to-key aes_256_gcm:contact-new:2 \
  --batch-size 100 --rate-limit 20 --max-in-flight 2 --max-duration 60s
```

Scheduling commits the job and immutable limits before publishing. The JSON
job report is flushed first. A second JSON line reports reserved, published
and publication-uncertain counts for the reconciliation pass, not guaranteed
broker receipt or completed migrations. Reusing the same UUID with the same
scope and limits is idempotent. Inspect and control it without a working
broker using the synchronous command. Inspect status:

```shell
python manage.py crypto_rewrap --database default --job-id "$JOB_ID" --status
```

Choose `--pause` or `--cancel` in place of `--status` to fence or cancel the job.
To resume a paused job after resolving the error, use:

```shell
python manage.py crypto_rewrap_enqueue --database default --job-id "$JOB_ID" --resume
```

Resolve the durable error or outage before resuming. Use the background
resume command, not the standalone execution path, to preserve the limits
and fencing of a scheduled job. An in-flight provider call may still
complete after pause/cancel but the old holder cannot write afterward.

## Reconcile independently of task delivery

Configure the operator's scheduler to reconcile about every 15–30 seconds,
independently of any task completion. A timer that runs the one-shot command
doesn't queue reconciliation messages while the dedicated worker is absent:

```shell
python manage.py crypto_rewrap_enqueue --database default --reconcile
```

Use an external timer (for example systemd) instead of a Beat task on the
broker. Scheduled wakeups otherwise accumulate when the worker is down,
outside the durable slot limit. Keep one external timer per executor; if both own runnable jobs, both timers
must run. Earlier due work reserves its place in the shared first-in-first-out
admission window even when one timer is down. Concurrent reconciliation is
safe under the same DB fence; a faster timer cannot bypass older work.

## Capacity and failure semantics

Backpressure is shared across executors and jobs on one database; the strictest
active limits apply. The limit covers pending, processing and due-retry logical
batches, not physical messages or Ox task-table rows.

| Limit | Value |
| --- | --- |
| Outstanding logical batches | Default 2; 1–8 |
| Rows per batch | Default 100; 1–1000 |
| Cooperative duration per batch | Default/maximum 60 s |
| Paced row reservations per second | Default 20; 1–100 |
| Valid worker lease | One per physical database |

One outstanding batch per job shares these limits. Actual I/O still needs
finite deadlines; reservation pacing is not a hard calls-per-second limit.
This budget cannot coordinate different physical databases or unrelated
application/provider callers; if they share a provider quota, isolate their
profiles or allocate separate budgets. Standalone operator runs do not
compete with active background plans on the same maintenance DB; the
unleased row primitive and dry-run are not covered by this budget.

The message contains only the database alias, job UUID and an opaque delivery
UUID. No plaintext, row identifier, ciphertext, route/secret material or
task result is sent. Commit precedes publication; duplicate/late delivery
cannot take another checkpoint. A broker-side outcome can be uncertain, and
a process can die before or after a data commit. After a DB-clock cooldown
the reconciler replaces an unresolved delivery with a new UUID, with at
most five unresolved publishing attempts per logical batch. Cooldown starts
at 120 seconds and backs off to 480 seconds, each with up to 15 seconds of
jitter. Workers do not publish their own retries; incomplete committed claims recover
through reconciliation after expiry. An exhausted publication budget pauses with
`dispatch_exhausted` and stops admission of new logical batches on that
database. Already-outstanding batches can still reconcile within their own
budgets. This stops a broker outage from repeating indefinitely across a
large list of waiting jobs. Inspect the transport and durable status, then
explicitly resume or cancel each dispatch-exhausted job to reopen admission.
An error during a particular job's crypto work does not trip this circuit.
There is no exactly-once transport guarantee; stale physical messages can
remain until expiration or consumption. Bound broker retention
and queue length separately where available; monitor the dedicated queue and
the last durable progress, not the task result backend.
