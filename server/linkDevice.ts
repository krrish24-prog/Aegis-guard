import { createHash, randomInt } from 'node:crypto';
import { getAuth } from 'firebase-admin/auth';
import { FieldValue } from 'firebase-admin/firestore';
import { getPushAdminApp, getPushFirestore } from './pushNotifications';

// One-time codes that let a signed-in device add another device (for example
// a phone) by scanning a QR code. The phone redeems the code and gets a
// Firebase sign-in token for the same account. No password is sent in the QR.
const CODES = 'deviceLinkCodes';
const CODE_TTL_MS = 5 * 60 * 1000;
// No 0/O or 1/I, so the code is easy to read and type.
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_LENGTH = 8;

export class LinkNotConfigured extends Error {
  constructor() {
    super('Device linking needs FIREBASE_SERVICE_ACCOUNT_JSON on the server.');
    this.name = 'LinkNotConfigured';
  }
}

export class LinkInvalidCode extends Error {
  constructor() {
    super('This link code is not valid, or it has expired. Show a new QR code and try again.');
    this.name = 'LinkInvalidCode';
  }
}

export function isDeviceLinkConfigured(): boolean {
  return Boolean(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
}

const cleanCode = (value: unknown) =>
  String(value || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

const hashCode = (code: string) => createHash('sha256').update(code).digest('hex');

const codeRef = (code: string) => getPushFirestore().doc(`${CODES}/${hashCode(code)}`);

const randomCode = () =>
  Array.from({ length: CODE_LENGTH }, () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)]).join('');

/** Makes a new one-time code for the signed-in user. Valid for 5 minutes. */
export async function createDeviceLinkCode(uid: string, email: string) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const db = getPushFirestore();

  let code = '';
  const now = Date.now();
  const expiresAt = new Date(now + CODE_TTL_MS).toISOString();

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const candidate = randomCode();
    const ref = db.doc(`${CODES}/${hashCode(candidate)}`);
    const created = await db.runTransaction(async transaction => {
      const snapshot = await transaction.get(ref);
      // A code that is still pending must not be overwritten.
      if (snapshot.exists) {
        const data = snapshot.data() as { status?: string; expiresAt?: string };
        if (data.status === 'pending' && Date.parse(String(data.expiresAt)) > now) return false;
      }
      transaction.set(ref, {
        uid,
        email,
        status: 'pending',
        createdAt: new Date(now).toISOString(),
        expiresAt,
      });
      return true;
    }).catch(() => false);
    if (created) {
      code = candidate;
      break;
    }
  }

  if (!code) throw new Error('Could not make a link code. Please try again.');
  return { code, expiresAt };
}

/** The first device polls this to see whether the phone used the code. */
export async function getDeviceLinkStatus(uid: string, rawCode: unknown) {
  const code = cleanCode(rawCode);
  if (code.length !== CODE_LENGTH) throw new LinkInvalidCode();
  const snapshot = await codeRef(code).get();
  if (!snapshot.exists) return { status: 'expired' as const };
  const data = snapshot.data() as { uid?: string; status?: string; expiresAt?: string };
  // Other accounts must not see that a code exists.
  if (data.uid !== uid) return { status: 'expired' as const };
  if (data.status === 'pending' && Date.parse(String(data.expiresAt)) < Date.now()) {
    return { status: 'expired' as const };
  }
  return { status: data.status === 'used' ? 'used' as const : 'pending' as const };
}

/**
 * The phone calls this after it scans the QR code. The code works one time.
 * The reply holds a Firebase custom token for the account that made the code.
 */
export async function redeemDeviceLinkCode(rawCode: unknown, deviceName: unknown) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const code = cleanCode(rawCode);
  if (code.length !== CODE_LENGTH) throw new LinkInvalidCode();

  const db = getPushFirestore();
  const ref = codeRef(code);
  let uid = '';

  await db.runTransaction(async transaction => {
    const snapshot = await transaction.get(ref);
    if (!snapshot.exists) throw new LinkInvalidCode();
    const data = snapshot.data() as { uid?: string; status?: string; expiresAt?: string };
    if (!data.uid || data.status === 'used') throw new LinkInvalidCode();
    if (Date.parse(String(data.expiresAt)) < Date.now()) throw new LinkInvalidCode();
    uid = data.uid;
    // Mark it used in the same transaction, so a second scan cannot sign in again.
    transaction.update(ref, {
      status: 'used',
      usedAt: new Date().toISOString(),
      deviceName: String(deviceName || '').slice(0, 80),
    });
  });

  const token = await getAuth(getPushAdminApp()).createCustomToken(uid);
  return { token, uid };
}

// ─── Device list (server side) ──────────────────────────────────────
// The server stores and reads devices for the account. This works even when
// the app cannot write to the database from the phone or browser.

const DEVICES = 'devices';

const cleanIp = (value: unknown) =>
  String(value || '').split(',')[0].trim().replace(/^::ffff:/, '').slice(0, 60);

/** IP address of the caller, also correct behind a proxy such as Render. */
export function getRequestIp(req: any): string {
  const forwarded = String(req.headers?.['x-forwarded-for'] || '').split(',')[0].trim();
  return cleanIp(forwarded || req.ip || req.socket?.remoteAddress || '');
}

const cleanDeviceId = (value: unknown) =>
  String(value || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64);

type DeviceInput = {
  uid: string;
  deviceId: unknown;
  name?: unknown;
  browser?: unknown;
  platform?: unknown;
  ip?: string;
  linkedVia?: string;
};

export class DeviceNotAllowed extends Error {
  constructor() {
    super('You can only change your own devices.');
    this.name = 'DeviceNotAllowed';
  }
}

export class DeviceSignedOut extends Error {
  constructor() {
    super('This device was logged out from another device. Sign in again.');
    this.name = 'DeviceSignedOut';
  }
}

/** Adds or updates one device for the signed-in account. */
export async function saveDeviceForUser(input: DeviceInput) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const id = cleanDeviceId(input.deviceId);
  if (!id) throw new Error('Device id is missing.');

  const ref = getPushFirestore().doc(`${DEVICES}/${id}`);
  const snapshot = await ref.get();
  const existing = (snapshot.exists ? snapshot.data() : {}) as { userId?: string; isActive?: boolean };
  // A phone that signed out can link to another account. A QR link also takes
  // over an old record of the same phone, so the new account sees it at once.
  if (existing.userId && existing.userId !== input.uid && existing.isActive !== false && input.linkedVia !== 'qr') {
    throw new DeviceNotAllowed();
  }
  // A device that was logged out from another device must not come back by
  // itself. The user has to sign in again (or link it again with a QR code).
  if (existing.userId && existing.userId === input.uid && existing.isActive === false && input.linkedVia !== 'qr') {
    throw new DeviceSignedOut();
  }

  const data: Record<string, unknown> = {
    userId: input.uid,
    lastActive: FieldValue.serverTimestamp(),
    isActive: true,
  };
  const name = String(input.name || '').trim().slice(0, 80);
  const browser = String(input.browser || '').trim().slice(0, 40);
  const platform = String(input.platform || '').trim().slice(0, 40);
  if (name) data.name = name;
  if (browser) data.browser = browser;
  if (platform) data.platform = platform;
  if (input.ip) data.ip = input.ip;
  if (input.linkedVia) data.linkedVia = input.linkedVia;
  if (!snapshot.exists) {
    data.createdAt = FieldValue.serverTimestamp();
    data.verified = false;
  }
  await ref.set(data, { merge: true });
  return { id };
}

/** Lists the active devices of the account, newest first. */
export async function listUserDevices(uid: string) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const snapshot = await getPushFirestore().collection(DEVICES).where('userId', '==', uid).get();
  const toIso = (value: any) => {
    const date = typeof value?.toDate === 'function' ? value.toDate() : value ? new Date(value) : new Date();
    return Number.isNaN(date.getTime()) ? new Date().toISOString() : date.toISOString();
  };
  return snapshot.docs
    .map(doc => {
      const data = doc.data() as Record<string, any>;
      return {
        id: doc.id,
        name: String(data.name || 'Unknown device'),
        browser: String(data.browser || ''),
        platform: String(data.platform || ''),
        ip: String(data.ip || ''),
        verified: data.verified === true,
        isActive: data.isActive !== false,
        lastActive: toIso(data.lastActive),
      };
    })
    .filter(device => device.isActive)
    .sort((a, b) => (a.lastActive < b.lastActive ? 1 : -1));
}

/** Marks one of the account's devices as signed out. */
export async function revokeUserDevice(uid: string, rawDeviceId: unknown) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const id = cleanDeviceId(rawDeviceId);
  if (!id) throw new Error('Device id is missing.');
  const ref = getPushFirestore().doc(`${DEVICES}/${id}`);
  const snapshot = await ref.get();
  if (!snapshot.exists) return { ok: true };
  const data = snapshot.data() as { userId?: string };
  if (data.userId && data.userId !== uid) throw new DeviceNotAllowed();
  await ref.set({ isActive: false, verified: false, revokedAt: FieldValue.serverTimestamp() }, { merge: true });
  return { ok: true };
}

/** Marks one of the account's devices as verified. */
export async function verifyUserDevice(uid: string, rawDeviceId: unknown) {
  if (!isDeviceLinkConfigured()) throw new LinkNotConfigured();
  const id = cleanDeviceId(rawDeviceId);
  if (!id) throw new Error('Device id is missing.');
  const ref = getPushFirestore().doc(`${DEVICES}/${id}`);
  const snapshot = await ref.get();
  if (!snapshot.exists) return { ok: true };
  const data = snapshot.data() as { userId?: string };
  if (data.userId && data.userId !== uid) throw new DeviceNotAllowed();
  await ref.set({ verified: true }, { merge: true });
  return { ok: true };
}
