import { createHash, randomInt } from 'node:crypto';
import { getAuth } from 'firebase-admin/auth';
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
