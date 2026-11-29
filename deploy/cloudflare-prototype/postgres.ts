import { Client } from "pg";
import type { Database, Result, Statement } from "./database.ts";

function queryText(sql: string) {
  let parameter = 0;
  return sql.replace(/'(?:[^']|'')*'|\?/g, (token) => (token === "?" ? `$${++parameter}` : token));
}

function integer(value: string) {
  const number = Number(value);
  if (!Number.isSafeInteger(number)) throw new Error("Postgres integer exceeds the safe range");
  return number;
}

class PostgresStatement implements Statement {
  constructor(
    readonly database: PostgresDatabase,
    readonly sql: string,
    readonly values: unknown[] = [],
  ) {}

  bind(...values: unknown[]) {
    return new PostgresStatement(this.database, this.sql, values);
  }

  async first<T = Record<string, unknown>>(column?: string): Promise<T | null> {
    const { results } = await this.run<Record<string, unknown>>();
    const row = results[0];
    return ((column === undefined ? row : row?.[column]) as T | undefined) ?? null;
  }

  run<T = Record<string, unknown>>(): Promise<Result<T>> {
    return this.database.execute<T>(this);
  }

  all<T = Record<string, unknown>>(): Promise<Result<T>> {
    return this.run<T>();
  }
}

export class PostgresDatabase implements Database {
  readonly #client: Client;
  #connection?: Promise<Client>;

  constructor(connectionString: string) {
    this.#client = new Client({ connectionString, connectionTimeoutMillis: 5000 });
  }

  prepare(sql: string) {
    return new PostgresStatement(this, queryText(sql));
  }

  async #connect() {
    this.#connection ??= this.#client.connect();
    await this.#connection;
  }

  async #query<T>(statement: PostgresStatement): Promise<Result<T>> {
    const values = statement.values.map((value) =>
      value instanceof ArrayBuffer ? new Uint8Array(value) : value,
    );
    const result = await this.#client.query(statement.sql, values);
    for (const field of result.fields) {
      if (field.dataTypeID !== 20) continue;
      for (const row of result.rows) {
        if (row[field.name] !== null) row[field.name] = integer(row[field.name]);
      }
    }
    return { results: result.rows as T[], meta: { changes: result.rowCount ?? 0 } };
  }

  async #transaction<T>(statements: PostgresStatement[]): Promise<Result<T>[]> {
    await this.#connect();
    for (let attempt = 0; ; attempt++) {
      await this.#client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
      try {
        const results = [];
        for (const statement of statements) results.push(await this.#query<T>(statement));
        await this.#client.query("COMMIT");
        return results;
      } catch (error) {
        await this.#client.query("ROLLBACK");
        if (
          attempt === 3 ||
          !(error instanceof Error && "code" in error && error.code === "40001")
        ) {
          throw error;
        }
      }
    }
  }

  async execute<T>(statement: PostgresStatement): Promise<Result<T>> {
    await this.#connect();
    return this.#query<T>(statement);
  }

  batch<T = unknown>(statements: Statement[]): Promise<Result<T>[]> {
    return this.#transaction<T>(
      statements.map((statement) => {
        if (!(statement instanceof PostgresStatement) || statement.database !== this) {
          throw new Error("Statement belongs to another database");
        }
        return statement;
      }),
    );
  }

  async close() {
    if (this.#connection) await this.#client.end();
  }
}
