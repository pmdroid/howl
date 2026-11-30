CREATE TABLE channel_tasks_v2 (
    cursor INTEGER NOT NULL REFERENCES inbox(id),
    task BLOB NOT NULL CHECK(length(task) = 32),
    kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 3),
    request BLOB CHECK(request IS NULL OR length(request) = 32),
    PRIMARY KEY (cursor, task)
) STRICT;
INSERT INTO channel_tasks_v2 SELECT cursor, task, kind, request FROM channel_tasks;
DROP TABLE channel_tasks;
ALTER TABLE channel_tasks_v2 RENAME TO channel_tasks;
CREATE INDEX channel_tasks_thread ON channel_tasks(task, kind, cursor);
CREATE INDEX channel_tasks_request ON channel_tasks(request) WHERE request IS NOT NULL;
CREATE TABLE IF NOT EXISTS channel_task_plans (
    cursor INTEGER PRIMARY KEY REFERENCES inbox(id),
    nonce TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS channel_task_plans_nonce ON channel_task_plans(nonce);
PRAGMA user_version = 2;
