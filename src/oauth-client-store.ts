import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import fs from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";

export const CLIENT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_CLIENTS = 1000;

export function validRedirectUri(value: string): boolean {
  if (value.length === 0 || value.length > 2048) return false;
  try {
    const url = new URL(value);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "::1");
  } catch {
    return false;
  }
}

const clientSchema = z.strictObject({
  client_id: z.string().min(1),
  redirect_uris: z.array(z.string().refine(validRedirectUri)).min(1).max(10),
  client_name: z.string().max(100).optional(),
  issued_at: z.int().nonnegative(), // OAuth issuance time in seconds
  expires_at: z.int().positive() // absolute Date.now() timestamp in milliseconds
}).refine(client => Math.floor((client.expires_at - CLIENT_TTL_MS) / 1000) === client.issued_at);
type RegisteredClient = z.infer<typeof clientSchema>;
const registry = z.array(clientSchema).max(MAX_CLIENTS);

async function readSnapshot(path: string): Promise<string | undefined> {
  let file;
  try {
    file = await fs.open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw new Error("Cannot open OAuth client registry");
  }
  try {
    const info = await file.stat();
    if (!info.isFile() || info.nlink !== 1 || info.uid !== process.geteuid?.() || (info.mode & 0o7777) !== 0o600) {
      throw new Error("Expected a private, owner-only OAuth client registry (0600)");
    }
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

async function atomicReplace(path: string, data: string) {
  const temp = path + "." + randomUUID() + ".tmp";
  const file = await fs.open(temp, "wx", 0o600);
  try {
    try {
      await file.writeFile(data);
      await file.sync();
    } finally {
      await file.close();
    }
    await fs.rename(temp, path);
  } catch (error) {
    await fs.unlink(temp).catch(() => console.warn("OAuth registry temporary file cleanup failed"));
    throw error;
  }
}

async function syncDirectory(path: string) {
  const dir = await fs.open(dirname(path), "r");
  try {
    await dir.sync();
  } finally {
    await dir.close();
  }
}

/** Single-process registry. All mutations share one queue, including expiration. */
export class OAuthClientStore {
  private static readonly active = new Set<string>();
  private closed = false;
  private paused = false;
  private clients = new Map<string, RegisteredClient>();
  private pending = Promise.resolve();

  private constructor(private path: string, private snapshot: string | undefined) {}

  static async open(dataDir: string) {
    const path = join(await fs.realpath(dataDir), "oauth-clients.json");
    if (this.active.has(path)) throw new Error("OAuth client registry already open");
    this.active.add(path);
    try {
      const snapshot = await readSnapshot(path);
      const store = new OAuthClientStore(path, snapshot);
      if (snapshot !== undefined) {
        try {
          for (const client of registry.parse(JSON.parse(snapshot))) {
            if (store.clients.has(client.client_id)) throw new Error("Duplicate client");
            store.clients.set(client.client_id, client);
          }
        } catch {
          throw new Error("Invalid OAuth client registry. Original file left intact.");
        }
        await store.prune();
      }
      return store;
    } catch (error) {
      this.active.delete(path);
      throw error;
    }
  }

  async close() {
    if (this.closed) return this.pending;
    this.closed = true;
    await this.pending;
    OAuthClientStore.active.delete(this.path);
  }

  private async confirmSnapshot(expected: string | undefined) {
    try {
      if ((await readSnapshot(this.path)) === expected) return;
    } catch {
      // Do not log paths, parser excerpts or registration data.
    }
    this.paused = true;
    console.error("OAuth registry state unconfirmed. Writes paused until verified restart.");
    throw new Error("OAuth registry state unconfirmed");
  }

  accepts(id: string, uri: string): boolean {
    const client = this.clients.get(id);
    return !!client && client.expires_at > Date.now() && client.redirect_uris.includes(uri);
  }

  register(client: RegisteredClient) {
    return this.update(clientSchema.parse(client));
  }

  prune() {
    return this.update();
  }

  private update(add?: RegisteredClient) {
    if (this.closed) return Promise.reject(new Error("OAuth registry closed"));
    const result = this.pending.then(async () => {
      if (this.paused) throw new Error("OAuth registry writes paused");
      const now = Date.now();
      const next = new Map(this.clients);
      for (const [id, client] of next) {
        if (client.expires_at <= now) next.delete(id);
      }
      if (add) {
        if (next.size >= MAX_CLIENTS) return false;
        if (next.has(add.client_id)) throw new Error("Duplicate OAuth client");
        next.set(add.client_id, add);
      } else if (next.size === this.clients.size) {
        return true;
      }

      await this.confirmSnapshot(this.snapshot);
      const data = JSON.stringify([...next.values()]);
      await atomicReplace(this.path, data);
      // rename committed the visible file. Never roll back to the old snapshot.
      this.snapshot = data;
      this.clients = next;
      try {
        await syncDirectory(this.path);
      } catch {
        await this.confirmSnapshot(data);
        // Contents match, but durability is uncertain. Do not acknowledge success.
        throw new Error("OAuth registry replaced but directory sync or close failed");
      }
      return true;
    });
    this.pending = result.then(() => {}, () => {});
    return result;
  }
}
