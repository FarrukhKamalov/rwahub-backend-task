import { API_BASE_URL } from '@/utils/apiBase';

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: string[];

  constructor(status: number, message: string, code?: string, details?: string[]) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

let getToken: () => string | null = () => null;
let onUnauthorized: () => void = () => {};

// authStore calls this, so we don't import the store here (circular import)
export function configureApiAuth(tokenGetter: () => string | null, unauthorizedHandler: () => void) {
  getToken = tokenGetter;
  onUnauthorized = unauthorizedHandler;
}

// fetch wrapper: adds the Bearer token and throws ApiError if the response is not ok
export async function apiFetch<T = any>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE_URL}${path}`, { ...init, headers });
  const data = await response.json().catch(() => null);

  if (!response.ok) {
    // we sent a token but got 401, so the token is not valid anymore
    if (response.status === 401 && token) {
      onUnauthorized();
    }
    throw new ApiError(
      response.status,
      data?.error || `Request failed (${response.status})`,
      data?.code,
      data?.details
    );
  }
  return data as T;
}
