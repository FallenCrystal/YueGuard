export interface ApiErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
  };
  attempts_remaining?: number;
  retry_after_sec?: number;
  [key: string]: unknown;
}

export class YueGuardApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly attemptsRemaining?: number;
  readonly retryAfterSec?: number;
  readonly extra: Record<string, unknown>;
  readonly rawBody?: unknown;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    attemptsRemaining?: number;
    retryAfterSec?: number;
    extra?: Record<string, unknown>;
    rawBody?: unknown;
  }) {
    super(params.message);
    this.name = 'YueGuardApiError';
    this.status = params.status;
    this.code = params.code;
    this.attemptsRemaining = params.attemptsRemaining;
    this.retryAfterSec = params.retryAfterSec;
    this.extra = params.extra ?? {};
    this.rawBody = params.rawBody;
    Object.setPrototypeOf(this, YueGuardApiError.prototype);
  }
}

export function isYueGuardApiError(err: unknown): err is YueGuardApiError {
  return err instanceof YueGuardApiError;
}

function fallbackCodeFromStatus(status: number): string {
  switch (status) {
    case 400:
      return 'INVALID_REQUEST';
    case 401:
      return 'UNAUTHORIZED';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 405:
      return 'METHOD_NOT_ALLOWED';
    case 409:
      return 'CONFLICT';
    case 410:
      return 'GONE';
    case 429:
      return 'RATE_LIMITED';
    default:
      return status >= 500 ? 'INTERNAL_ERROR' : 'HTTP_ERROR';
  }
}

export async function parseApiErrorResponse(res: Response): Promise<YueGuardApiError> {
  let rawText = '';
  try {
    rawText = await res.text();
  } catch {
    rawText = '';
  }

  if (rawText) {
    try {
      const parsed: unknown = JSON.parse(rawText);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const body = parsed as ApiErrorEnvelope;
        const code =
          typeof body.error?.code === 'string' && body.error.code.length > 0
            ? body.error.code
            : fallbackCodeFromStatus(res.status);
        const message =
          typeof body.error?.message === 'string' && body.error.message.length > 0
            ? body.error.message
            : res.statusText || `HTTP ${res.status}`;
        const attemptsRemaining =
          typeof body.attempts_remaining === 'number' ? body.attempts_remaining : undefined;
        const retryAfterSec =
          typeof body.retry_after_sec === 'number' ? body.retry_after_sec : undefined;

        const extra: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(body)) {
          if (k !== 'error') {
            extra[k] = v;
          }
        }

        return new YueGuardApiError({
          status: res.status,
          code,
          message,
          attemptsRemaining,
          retryAfterSec,
          extra,
          rawBody: body,
        });
      }
    } catch {
      // Non-JSON response body (e.g., 502 Bad Gateway from proxy)
    }
  }

  const safeSnippet = rawText.trim().slice(0, 240);
  return new YueGuardApiError({
    status: res.status,
    code: rawText ? 'HTTP_ERROR' : fallbackCodeFromStatus(res.status),
    message: safeSnippet || res.statusText || `HTTP ${res.status}`,
    rawBody: rawText || undefined,
  });
}
