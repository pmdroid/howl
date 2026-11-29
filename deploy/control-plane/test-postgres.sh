set -euo pipefail

fixture=$(docker run --detach --rm --publish 127.0.0.1::5432 \
    --env POSTGRES_PASSWORD=howl-test-only postgres:17-alpine)
trap 'docker stop "$fixture" >/dev/null' EXIT

for attempt in {1..30}; do
    if docker exec "$fixture" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

docker exec -i "$fixture" psql --set ON_ERROR_STOP=1 -U postgres -d postgres <<'SQL'
CREATE ROLE howl_control_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'howl-test-only';
CREATE ROLE howl_control_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD 'howl-test-only';
CREATE DATABASE howl OWNER howl_control_owner;
CREATE DATABASE howl_mailbox_test;
CREATE DATABASE howl_mailbox_api_test;
REVOKE CONNECT, TEMPORARY ON DATABASE howl FROM PUBLIC;
GRANT CONNECT ON DATABASE howl TO howl_control_runtime;
SQL

address=$(docker port "$fixture" 5432)
[[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]
export HOWL_TEST_CONTROL_DATABASE_OWNER="postgresql://howl_control_owner:howl-test-only@$address/howl"
export HOWL_TEST_CONTROL_DATABASE_RUNTIME="postgresql://howl_control_runtime:howl-test-only@$address/howl"
export HOWL_MAILBOX_TEST_DATABASE_URL="postgresql://postgres:howl-test-only@$address/howl_mailbox_test"
export HOWL_MAILBOX_API_DATABASE_URL="postgresql://postgres:howl-test-only@$address/howl_mailbox_api_test"

cargo build --locked -p howl --bin howl
target=$(cargo metadata --locked --no-deps --format-version 1 | jq -r .target_directory)
export HOWL_TEST_CONTROL_CLI="$target/debug/howl"
cargo test --locked -p howl-control-plane --all-targets -- --include-ignored --test-threads=1
