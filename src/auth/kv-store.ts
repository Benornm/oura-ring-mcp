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
 * - EncryptedKeyValueStore: AES-256-GCM encryption at rest, wrapped around
 *   either backend when MCP_STORE_ENCRYPTION_KEY is set, so tokens are
 *   never stored in Redis (or anywhere else) as plaintext.
 */
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
} from "node:crypto";
import { fetchWithRetry } from "../utils/net.js";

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
    // One retry with a generous timeout: right after a Render free-tier
    // spin-down/cold-start, the first outbound request can hit a brief
    // DNS or connection hiccup even though Upstash itself is fine. Kept
    // short (vs. Oura's 15s) since hydrate() reads 3 keys in parallel at
    // startup, and the worst case before the server starts listening is
    // what matters for how long a cold-start request has to wait.
    const response = await fetchWithRetry(
      this.url,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(command),
      },
      { timeoutMs: 5_000, retries: 1 }
    );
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

// ─────────────────────────────────────────────────────────────
// Encryption at rest (AES-256-GCM)
// ─────────────────────────────────────────────────────────────

const ENCRYPTED_PREFIX = "v1:";

/**
 * Thrown for a value that was readable but isn't valid encrypted data for
 * this store (missing prefix, malformed format, or a failed auth-tag
 * check) — as opposed to a network/transport failure reading it at all.
 * Callers (see hydrate()) treat this as data to skip, not a reason to
 * abort startup: unlike a transient network failure, restarting doesn't
 * fix corrupt data, so treating the two the same risks a crash-restart
 * loop over data that will never read any differently.
 */
export class CorruptValueError extends Error {}

/**
 * Decorator that encrypts every value before it reaches the wrapped store
 * and decrypts on read. Stored format: v1:<iv>:<authTag>:<ciphertext>
 * (base64). Values without the prefix are returned as-is, so data written
 * before encryption was enabled stays readable.
 */
export class EncryptedKeyValueStore implements KeyValueStore {
  constructor(
    private readonly inner: KeyValueStore,
    private readonly key: Buffer
  ) {
    if (key.length !== 32) {
      throw new Error("Encryption key must be exactly 32 bytes (AES-256)");
    }
  }

  async get(key: string): Promise<string | null> {
    // Network/transport errors from the inner store propagate unwrapped
    // (CorruptValueError is specifically about the VALUE, once we have
    // one) — see the class doc above for why that distinction matters.
    const stored = await this.inner.get(key);
    if (stored === null) {
      return null;
    }
    try {
      if (!stored.startsWith(ENCRYPTED_PREFIX)) {
        // Once encryption is enabled, a value without the prefix is either
        // pre-encryption leftover state or was written by someone who can
        // reach the backing store directly (e.g. with a leaked Upstash
        // token) but not the encryption key. Accepting it as plaintext
        // would let that attacker inject or downgrade state; fail closed.
        throw new Error("value has no v1: prefix");
      }
      const [ivB64, tagB64, dataB64] = stored
        .slice(ENCRYPTED_PREFIX.length)
        .split(":");
      const decipher = createDecipheriv(
        "aes-256-gcm",
        this.key,
        Buffer.from(ivB64, "base64"),
        { authTagLength: 16 }
      );
      decipher.setAAD(Buffer.from(key, "utf8"));
      decipher.setAuthTag(Buffer.from(tagB64, "base64"));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(dataB64, "base64")),
        decipher.final(),
      ]);
      return plain.toString("utf8");
    } catch (error) {
      throw new CorruptValueError(
        `Refusing to use the stored value for "${key}": not valid encrypted ` +
          `data for this key/encryption key (${error instanceof Error ? error.message : error}). ` +
          "Clear it or restore it from an encrypted backup."
      );
    }
  }

  async set(key: string, value: string): Promise<void> {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv, {
      authTagLength: 16,
    });
    cipher.setAAD(Buffer.from(key, "utf8"));
    const data = Buffer.concat([
      cipher.update(value, "utf8"),
      cipher.final(),
    ]);
    const tag = cipher.getAuthTag();
    const stored =
      ENCRYPTED_PREFIX +
      [iv, tag, data].map((b) => b.toString("base64")).join(":");
    await this.inner.set(key, stored);
  }

  async delete(key: string): Promise<void> {
    await this.inner.delete(key);
  }
}

function parseEncryptionKey(raw: string): Buffer {
  const key = Buffer.from(raw, "base64");
  if (key.length !== 32) {
    throw new Error(
      "MCP_STORE_ENCRYPTION_KEY must be a base64-encoded 32-byte key. " +
        "Generate one with: openssl rand -base64 32"
    );
  }
  return key;
}

/**
 * Build the store implied by the environment: Upstash when its REST
 * credentials are configured, in-memory otherwise. When
 * MCP_STORE_ENCRYPTION_KEY is set, values are encrypted at rest.
 *
 * In production there is no silent fallback: an owner's Oura refresh token
 * and any registered clients' secrets are health-adjacent credentials, so
 * production always requires both durable (Upstash) storage and encryption
 * at rest. Misconfiguration fails startup instead of quietly running
 * memory-only or unencrypted.
 */
export function createStoreFromEnv(): KeyValueStore {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  const encryptionKey = process.env.MCP_STORE_ENCRYPTION_KEY;
  const isProduction = process.env.NODE_ENV === "production";

  if (isProduction && !(url && token)) {
    throw new Error(
      "UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are required " +
        "when NODE_ENV=production: OAuth state must survive restarts, not " +
        "fall back to in-memory storage."
    );
  }
  if (isProduction && !encryptionKey) {
    throw new Error(
      "MCP_STORE_ENCRYPTION_KEY is required when NODE_ENV=production: " +
        "stored tokens must be encrypted at rest, not fall back to " +
        "plaintext. Generate one with: openssl rand -base64 32"
    );
  }

  let store: KeyValueStore;
  if (url && token) {
    console.error("OAuth state persistence: Upstash Redis");
    store = new UpstashKeyValueStore(url, token);
  } else {
    console.error(
      "OAuth state persistence: in-memory (set UPSTASH_REDIS_REST_URL and " +
        "UPSTASH_REDIS_REST_TOKEN to persist across restarts)"
    );
    store = new MemoryKeyValueStore();
  }

  if (encryptionKey) {
    console.error("OAuth state encryption at rest: AES-256-GCM");
    store = new EncryptedKeyValueStore(store, parseEncryptionKey(encryptionKey));
  }
  return store;
}
