/**
 * Small network helpers shared by the OAuth provider and the Upstash
 * store: a bounded timeout + single retry for transient failures (DNS
 * hiccups, connection resets) that are common right after a Render
 * free-tier instance wakes from a cold start, and a constant-time string
 * comparison for secrets.
 */
import { timingSafeEqual } from "node:crypto";

/**
 * True only for a failure where the request never reached the server at
 * all — DNS or connection-refused, strictly before anything was sent.
 * Deliberately NOT true for a timeout/abort, or for ECONNRESET: a reset
 * can happen after the request body was already sent (e.g. a reused
 * keep-alive socket dropped mid-write), so treating it as "never
 * reached the server" isn't guaranteed — and retrying a single-use
 * refresh token or auth code on that assumption risks a duplicate side
 * effect instead of just wasted work.
 */
function isPreConnectFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name === "AbortError" || error.name === "TimeoutError") return false;
  const code = (error as { cause?: { code?: string } }).cause?.code;
  return code === "ENOTFOUND" || code === "ECONNREFUSED" || code === "EAI_AGAIN";
}

/**
 * fetch() with a timeout and a single retry, but only when the request
 * never reached the server (see isPreConnectFailure) — common right
 * after a Render free-tier instance wakes from a cold start (a brief DNS
 * hiccup even though the destination is otherwise fine). A timeout, or
 * any response that came back (even an error one, like a 4xx), is never
 * retried: retrying a 4xx is pointless, and retrying an already-sent
 * mutation (a token exchange) risks a duplicate side effect if the first
 * attempt actually reached the server before timing out.
 */
export async function fetchWithRetry(
  url: string,
  init: RequestInit,
  opts?: { timeoutMs?: number; retries?: number }
): Promise<Response> {
  const timeoutMs = opts?.timeoutMs ?? 15_000; // generous for a cold start
  const retries = opts?.retries ?? 1;

  let lastError: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    } catch (error) {
      lastError = error;
      if (attempt < retries && isPreConnectFailure(error)) {
        await new Promise((resolve) => setTimeout(resolve, 300 * (attempt + 1)));
        continue;
      }
      break;
    }
  }
  throw lastError;
}

/** Constant-time equality check for secrets (avoids a timing side-channel on `===`). */
export function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}
