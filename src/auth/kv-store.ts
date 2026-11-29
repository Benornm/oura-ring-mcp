/**
 * Minimal async key-value store for OAuth state persistence.
 *
 * The MCP OAuth provider keeps its runtime state in memory for speed, but
 * mirrors the durable collections (registered clients, refresh tokens, and
 * the owner's Oura tokens) into a store so they survive process restarts —
 * essential on free hosting tiers that spin down when idle (e.g. Render).
 *
 * Backends:
 * - MemoryKeyValueStore: default; state is lost on restart (local dev).
 * - UpstashKeyValueStore: Upstash Redis over its REST API (free tier),
 *   enabled by setting UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN.
 */

export interface KeyValueStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

export class MemoryKeyValueStore implements KeyValueStore {
  private map = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.map.get(key) ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    this.map.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }
}

export class UpstashKeyValueStore implements KeyValueStore {
  constructor(
    private readonly url: string,
    private readonly token: string
  ) {}

  private async command(command: string[]): Promise<unknown> {
    const response = await fetch(this.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(command),
    });
    if (!response.ok) {
      throw new Error(`Upstash request failed: HTTP ${response.status}`);
    }
    const data = (await response.json()) as {
      result?: unknown;
      error?: string;
    };
    if (data.error) {
      throw new Error(`Upstash error: ${data.error}`);
    }
    return data.result;
  }

  async get(key: string): Promise<string | null> {
    const result = await this.command(["GET", key]);
    return typeof result === "string" ? result : null;
  }

  async set(key: string, value: string): Promise<void> {
    await this.command(["SET", key, value]);
  }

  async delete(key: string): Promise<void> {
    await this.command(["DEL", key]);
  }
}

/**
 * Build the store implied by the environment: Upstash when its REST
 * credentials are configured, in-memory otherwise.
 */
export function createStoreFromEnv(): KeyValueStore {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  if (url && token) {
    console.error("OAuth state persistence: Upstash Redis");
    return new UpstashKeyValueStore(url, token);
  }
  console.error(
    "OAuth state persistence: in-memory (set UPSTASH_REDIS_REST_URL and " +
      "UPSTASH_REDIS_REST_TOKEN to persist across restarts)"
  );
  return new MemoryKeyValueStore();
}
