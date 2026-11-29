import { describe, it, expect, vi, beforeEach } from "vitest";
import { fetchWithRetry, safeEqual } from "./net.js";

/** Shaped like a real Node fetch pre-connect failure (TypeError with a system-error cause). */
function preConnectError(code: string): TypeError {
  const error = new TypeError("fetch failed");
  (error as unknown as { cause: { code: string } }).cause = { code };
  return error;
}

describe("fetchWithRetry", () => {
  const mockFetch = vi.fn();

  beforeEach(() => {
    mockFetch.mockReset();
    vi.stubGlobal("fetch", mockFetch);
  });

  it("should return the response on the first successful attempt", async () => {
    const response = { ok: true } as Response;
    mockFetch.mockResolvedValueOnce(response);

    const result = await fetchWithRetry("https://example.com", {});

    expect(result).toBe(response);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("should retry once on a pre-connect failure (e.g. DNS) and succeed", async () => {
    const response = { ok: true } as Response;
    mockFetch
      .mockRejectedValueOnce(preConnectError("ENOTFOUND"))
      .mockResolvedValueOnce(response);

    const result = await fetchWithRetry(
      "https://example.com",
      {},
      { retries: 1, timeoutMs: 1000 }
    );

    expect(result).toBe(response);
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });

  it("should give up and throw after exhausting retries", async () => {
    mockFetch.mockRejectedValue(preConnectError("ECONNREFUSED"));

    await expect(
      fetchWithRetry("https://example.com", {}, { retries: 1, timeoutMs: 1000 })
    ).rejects.toThrow("fetch failed");
    expect(mockFetch).toHaveBeenCalledTimes(2);
  });

  it("should not retry at all when retries is 0", async () => {
    mockFetch.mockRejectedValue(preConnectError("ENOTFOUND"));

    await expect(
      fetchWithRetry("https://example.com", {}, { retries: 0, timeoutMs: 1000 })
    ).rejects.toThrow();
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("should not retry a resolved (even error) response — only pre-connect failures", async () => {
    const errorResponse = { ok: false, status: 400 } as Response;
    mockFetch.mockResolvedValueOnce(errorResponse);

    const result = await fetchWithRetry("https://example.com", {});

    expect(result).toBe(errorResponse);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  // ── N-a: a timeout/abort might mean the request already reached the
  // server (risky to retry a single-use token exchange), so it's never retried ──

  it("should not retry a timeout/abort error even with retries configured", async () => {
    const timeoutError = new DOMException("The operation was aborted", "TimeoutError");
    mockFetch.mockRejectedValue(timeoutError);

    await expect(
      fetchWithRetry("https://example.com", {}, { retries: 1, timeoutMs: 1000 })
    ).rejects.toThrow();
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("should not retry a plain error with no recognized system error code", async () => {
    mockFetch.mockRejectedValue(new TypeError("some other failure"));

    await expect(
      fetchWithRetry("https://example.com", {}, { retries: 1, timeoutMs: 1000 })
    ).rejects.toThrow();
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });
});

describe("safeEqual", () => {
  it("should return true for equal strings", () => {
    expect(safeEqual("secret-123", "secret-123")).toBe(true);
  });

  it("should return false for different strings of the same length", () => {
    expect(safeEqual("secret-123", "secret-456")).toBe(false);
  });

  it("should return false for strings of different lengths", () => {
    expect(safeEqual("short", "a-much-longer-string")).toBe(false);
  });

  it("should return false comparing against an empty string", () => {
    expect(safeEqual("", "nonempty")).toBe(false);
  });
});
