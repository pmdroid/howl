CREATE TABLE IF NOT EXISTS channel_tasks (
    cursor INTEGER PRIMARY KEY REFERENCES inbox(id),
    task BLOB NOT NULL CHECK(length(task) = 32),
    kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 3),
    request BLOB CHECK(request IS NULL OR length(request) = 32)
) STRICT;
CREATE INDEX IF NOT EXISTS channel_tasks_thread ON channel_tasks(task, kind, cursor);
CREATE INDEX IF NOT EXISTS channel_tasks_request ON channel_tasks(request) WHERE request IS NOT NULL;
