/**
 * Tests for the OAuth state key-value store: plain backends, AES-256-GCM
 * encryption at rest, and the production-mandatory wiring in
 * createStoreFromEnv.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { randomBytes } from "node:crypto";
import {
  MemoryKeyValueStore,
  EncryptedKeyValueStore,
  CorruptValueError,
  createStoreFromEnv,
  type KeyValueStore,
} from "./kv-store.js";

vi.spyOn(console, "error").mockImplementation(() => {});

describe("MemoryKeyValueStore", () => {
  it("should get/set/delete values", async () => {
    const store = new MemoryKeyValueStore();
    expect(await store.get("k")).toBeNull();
    await store.set("k", "v");
    expect(await store.get("k")).toBe("v");
    await store.delete("k");
    expect(await store.get("k")).toBeNull();
  });
});

describe("EncryptedKeyValueStore", () => {
  const key = randomBytes(32);

  it("should round-trip a value through encryption", async () => {
    const store = new EncryptedKeyValueStore(new MemoryKeyValueStore(), key);
    await store.set("oauth:clients", JSON.stringify({ hello: "world" }));
    const value = await store.get("oauth:clients");
    expect(value).toBe(JSON.stringify({ hello: "world" }));
  });

  it("should store ciphertext, not plaintext, in the inner store", async () => {
    const inner = new MemoryKeyValueStore();
    const store = new EncryptedKeyValueStore(inner, key);
    await store.set("oura:tokens", "super-secret-refresh-token");
    const raw = await inner.get("oura:tokens");
    expect(raw).not.toContain("super-secret-refresh-token");
    expect(raw).toMatch(/^v1:/);
  });

  it("should reject a key that isn't exactly 32 bytes", () => {
    expect(
      () => new EncryptedKeyValueStore(new MemoryKeyValueStore(), randomBytes(16))
    ).toThrow("Encryption key must be exactly 32 bytes");
  });

  // ── S3: no silent plaintext fallback ──

  it("should refuse to read a value that wasn't written by this store", async () => {
    const inner = new MemoryKeyValueStore();
    await inner.set("oauth:clients", JSON.stringify([{ attacker: true }]));
    const store = new EncryptedKeyValueStore(inner, key);

    await expect(store.get("oauth:clients")).rejects.toThrow(
      /Refusing to use the stored value/
    );
  });

  it("should return null for a key that was never set", async () => {
    const store = new EncryptedKeyValueStore(new MemoryKeyValueStore(), key);
    expect(await store.get("missing")).toBeNull();
  });

  // ── callers (hydrate) need to tell "corrupt value" apart from
  // "couldn't reach the store at all" ──

  it("should throw CorruptValueError specifically for bad/undecryptable data", async () => {
    const inner = new MemoryKeyValueStore();
    await inner.set("k", "not-even-close-to-v1-format");
    const store = new EncryptedKeyValueStore(inner, key);

    await expect(store.get("k")).rejects.toBeInstanceOf(CorruptValueError);
  });

  it("should propagate a network/transport failure from the inner store unwrapped (not as CorruptValueError)", async () => {
    class FailingInnerStore implements KeyValueStore {
      async get(): Promise<string | null> {
        throw new TypeError("fetch failed");
      }
      async set(): Promise<void> {}
      async delete(): Promise<void> {}
    }
    const store = new EncryptedKeyValueStore(new FailingInnerStore(), key);

    const error = await store.get("k").catch((e) => e);
    expect(error).not.toBeInstanceOf(CorruptValueError);
    expect(error.message).toBe("fetch failed");
  });

  // ── AAD binds ciphertext to its key name ──

  it("should fail to decrypt if the ciphertext is moved to a different key", async () => {
    const inner = new MemoryKeyValueStore();
    const store = new EncryptedKeyValueStore(inner, key);
    await store.set("oauth:clients", "clients-payload");

    const stolen = await inner.get("oauth:clients");
    await inner.set("oura:tokens", stolen!);

    await expect(store.get("oura:tokens")).rejects.toThrow();
  });

  it("should fail to decrypt with a tampered ciphertext (auth tag check)", async () => {
    const inner = new MemoryKeyValueStore();
    const store = new EncryptedKeyValueStore(inner, key);
    await store.set("k", "original-value");

    const stored = (await inner.get("k"))!;
    const tampered = stored.slice(0, -4) + "AAAA";
    await inner.set("k", tampered);

    await expect(store.get("k")).rejects.toThrow();
  });
});

describe("createStoreFromEnv", () => {
  const ORIGINAL_ENV = { ...process.env };

  beforeEach(() => {
    delete process.env.NODE_ENV;
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    delete process.env.MCP_STORE_ENCRYPTION_KEY;
  });

  afterEach(() => {
    process.env = { ...ORIGINAL_ENV };
  });

  it("should default to an in-memory, unencrypted store outside production", () => {
    expect(() => createStoreFromEnv()).not.toThrow();
  });

  // ── S3 / production-mandatory persistence + encryption ──

  it("should refuse to start in production without Upstash credentials", () => {
    process.env.NODE_ENV = "production";
    process.env.MCP_STORE_ENCRYPTION_KEY = randomBytes(32).toString("base64");
    expect(() => createStoreFromEnv()).toThrow(
      /UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN are required/
    );
  });

  it("should refuse to start in production without an encryption key", () => {
    process.env.NODE_ENV = "production";
    process.env.UPSTASH_REDIS_REST_URL = "https://example.upstash.io";
    process.env.UPSTASH_REDIS_REST_TOKEN = "token";
    expect(() => createStoreFromEnv()).toThrow(
      /MCP_STORE_ENCRYPTION_KEY is required/
    );
  });

  it("should start in production when Upstash and encryption are both configured", () => {
    process.env.NODE_ENV = "production";
    process.env.UPSTASH_REDIS_REST_URL = "https://example.upstash.io";
    process.env.UPSTASH_REDIS_REST_TOKEN = "token";
    process.env.MCP_STORE_ENCRYPTION_KEY = randomBytes(32).toString("base64");
    expect(() => createStoreFromEnv()).not.toThrow();
  });
});
