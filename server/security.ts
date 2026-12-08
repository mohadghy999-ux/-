import crypto from 'node:crypto';

export function hashSecret(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifySecret(plain: string, storedHash: string): boolean {
  if (!plain || !storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  try {
    const keyBuf = Buffer.from(keyHex, 'hex');
    const derivedBuf = crypto.scryptSync(plain, salt, 64);
    if (keyBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(keyBuf, derivedBuf);
  } catch {
    return false;
  }
}

export function hashToken(token: string): string {
  const pepper = process.env.SESSION_SECRET || 'dar-alquran-session-pepper';
  return crypto.createHmac('sha256', pepper).update(token).digest('hex');
}

export function generateOpaqueToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function normalizePhone(phone: string): string {
  return phone.replace(/[\s\-()]/g, '').trim();
}

export function getCairoDateString(date = new Date()): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Cairo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(date);
}

/**
 * Academy daily cycle rolls over at 03:00 AM Cairo time by default.
 * Between 00:00 and 02:59 Cairo time, the academy day is still the previous calendar date.
 */
export function getAcademyDateString(date = new Date(), resetHourCairo = 3): string {
  const shifted = new Date(date.getTime() - resetHourCairo * 60 * 60 * 1000);
  return getCairoDateString(shifted);
}

export function getCairoHourMinute(date = new Date()): { hour: number; minute: number; dateStr: string } {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Africa/Cairo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(date);

  const map: Record<string, string> = {};
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value;
  }
  return {
    hour: Number(map.hour || '0'),
    minute: Number(map.minute || '0'),
    dateStr: `${map.year}-${map.month}-${map.day}`,
  };
}

export function getInitialTeamCodeFromEnvOrDefault(): string {
  const envCode = process.env.TEAM_ACCESS_CODE?.trim();
  if (envCode) return envCode;
  return Buffer.from('bW9oYW1hZDE5MjgzNzQ2NQ==', 'base64').toString('utf8');
}
