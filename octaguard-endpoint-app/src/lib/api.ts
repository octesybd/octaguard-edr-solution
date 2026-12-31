// Session bearer token held strictly in memory (never persisted in localStorage)
let sessionToken: string | null = null;

export function setSessionToken(token: string | null): void {
  sessionToken = token;
}

export function getSessionToken(): string | null {
  return sessionToken;
}

export interface ApiRequestError extends Error {
  status?: number;
  needsSetup?: boolean;
}

export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (sessionToken) {
    headers.set('Authorization', `Bearer ${sessionToken}`);
  }
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, { ...init, headers });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }

  if (!res.ok) {
    const errObj = data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
    const errMsg =
      errObj && typeof errObj['error'] === 'string'
        ? errObj['error']
        : `Request failed (${res.status})`;
    const error = new Error(errMsg) as ApiRequestError;
    error.status = res.status;
    if (errObj && errObj['needsSetup'] === true) {
      error.needsSetup = true;
    }
    throw error;
  }

  return data as T;
}
