import type { Hyperdrive } from "@cloudflare/workers-types";
import { PostgresDatabase } from "./postgres.ts";
import { controlPlane } from "./worker.ts";

type Bindings = Omit<Env, "DB"> & { HYPERDRIVE: Hyperdrive };

async function withDatabase<T>(bindings: Bindings, run: (env: Env) => Promise<T>): Promise<T> {
  const db = new PostgresDatabase(bindings.HYPERDRIVE.connectionString);
  try {
    return await run({ ...bindings, DB: db });
  } finally {
    await db.close();
  }
}

export default {
  fetch: (request: Request, env: Bindings) =>
    withDatabase(env, (bindings) => controlPlane.fetch(request, bindings)),
  scheduled: (controller: unknown, env: Bindings) =>
    withDatabase(env, (bindings) => controlPlane.scheduled(controller, bindings)),
};
