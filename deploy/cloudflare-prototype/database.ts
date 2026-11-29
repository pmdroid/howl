export type Result<T> = { results: T[]; meta: { changes: number } };

export interface Statement {
  bind(...values: unknown[]): Statement;
  first<T = Record<string, unknown>>(column?: string): Promise<T | null>;
  run<T = Record<string, unknown>>(): Promise<Result<T>>;
  all<T = Record<string, unknown>>(): Promise<Result<T>>;
}

export interface Database {
  prepare(sql: string): Statement;
  batch<T = unknown>(statements: Statement[]): Promise<Result<T>[]>;
}
