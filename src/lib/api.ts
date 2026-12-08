const ACTIVE_TOKEN_STORAGE_KEY = 'dar_alquran_active_token_v1';

function readCookieToken(): string | null {
  try {
    const prefix = `${ACTIVE_TOKEN_STORAGE_KEY}=`;
    const parts = document.cookie.split(';');
    for (const part of parts) {
      const trimmed = part.trim();
      if (trimmed.startsWith(prefix)) {
        const val = decodeURIComponent(trimmed.slice(prefix.length));
        return val || null;
      }
    }
    return null;
  } catch {
    return null;
  }
}

function writeCookieToken(token: string | null): void {
  try {
    const secureFlag =
      typeof window !== 'undefined' && window.location.protocol === 'https:' ? '; Secure' : '';
    if (token) {
      document.cookie = `${ACTIVE_TOKEN_STORAGE_KEY}=${encodeURIComponent(
        token
      )}; Max-Age=2592000; Path=/; SameSite=Lax${secureFlag}`;
    } else {
      document.cookie = `${ACTIVE_TOKEN_STORAGE_KEY}=; Max-Age=0; Path=/; SameSite=Lax${secureFlag}`;
    }
  } catch {
    // Ignore cookie errors
  }
}

function readStoredToken(): string | null {
  try {
    const fromLs = localStorage.getItem(ACTIVE_TOKEN_STORAGE_KEY);
    if (fromLs) return fromLs;
  } catch {
    // Ignore storage errors
  }
  const fromCookie = readCookieToken();
  if (fromCookie) {
    try {
      localStorage.setItem(ACTIVE_TOKEN_STORAGE_KEY, fromCookie);
    } catch {
      // Ignore
    }
  }
  return fromCookie;
}

let activeToken: string | null = readStoredToken();
let activeImpersonationId: number | null = null;

export function setMemoryToken(token: string | null): void {
  activeToken = token;
  writeCookieToken(token);
  try {
    if (token) {
      localStorage.setItem(ACTIVE_TOKEN_STORAGE_KEY, token);
    } else {
      localStorage.removeItem(ACTIVE_TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

export function getMemoryToken(): string | null {
  return activeToken;
}

export function setImpersonationId(id: number | null): void {
  activeImpersonationId = id;
}

export function getImpersonationId(): number | null {
  return activeImpersonationId;
}

const DEVICE_STORAGE_KEY = 'dar_alquran_device_profile_v1';

export interface StoredDeviceCredentials {
  deviceProfileId: string;
  deviceSecret: string;
}

export function loadStoredDeviceCredentials(): StoredDeviceCredentials | null {
  try {
    const raw = localStorage.getItem(DEVICE_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as StoredDeviceCredentials;
    if (parsed.deviceProfileId && parsed.deviceSecret) return parsed;
    return null;
  } catch {
    return null;
  }
}

export function saveStoredDeviceCredentials(creds: StoredDeviceCredentials): void {
  try {
    localStorage.setItem(DEVICE_STORAGE_KEY, JSON.stringify(creds));
  } catch {
    // Ignore storage errors
  }
}

let onUnauthorizedCallback: ((message: string) => void) | null = null;
let onMaintenanceCallback: (() => void) | null = null;

export function setUnauthorizedHandler(cb: ((message: string) => void) | null): void {
  onUnauthorizedCallback = cb;
}

export function setMaintenanceHandler(cb: (() => void) | null): void {
  onMaintenanceCallback = cb;
}

const API_BASE = ((import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_API_BASE_URL || '').replace(/\/+$/, '');

export async function apiRequest<T = unknown>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  const sentToken = activeToken;
  if (sentToken) {
    headers.set('Authorization', `Bearer ${sentToken}`);
  }
  if (activeImpersonationId) {
    headers.set('X-Impersonate-Session', String(activeImpersonationId));
  }

  const targetUrl = path.startsWith('http') ? path : `${API_BASE}${path}`;
  const res = await fetch(targetUrl, {
    cache: 'no-store',
    ...options,
    headers,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = typeof data?.error === 'string' ? data.error : 'حدث خطأ أثناء الاتصال بالخادم.';
    if (res.status === 503 && data?.code === 'MAINTENANCE_MODE' && onMaintenanceCallback) {
      onMaintenanceCallback();
    }
    if (res.status === 401 && sentToken && !path.includes('/api/auth/') && !path.endsWith('/login')) {
      setMemoryToken(null);
      setImpersonationId(null);
      if (onUnauthorizedCallback) {
        onUnauthorizedCallback(msg);
      }
    }
    throw new Error(msg);
  }
  return data as T;
}

export function formatArabicDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    return new Intl.DateTimeFormat('ar-EG', {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function formatArabicDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  try {
    return new Intl.DateTimeFormat('ar-EG', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}
