import { createHash, randomBytes } from 'node:crypto';
import { getAuth } from 'firebase-admin/auth';
import type { DocumentReference } from 'firebase-admin/firestore';
import { getPushAdminApp, getPushDatabase, getPushFirestore } from './pushNotifications';

// Message copies live in these two subcollections of every chat.
const MESSAGE_COLLECTIONS = ['messages', 'private_messages'];

// A confirmation link works for this long after we send it.
const TOKEN_LIFETIME_MS = 30 * 60 * 1000;
// Do not send a second link to the same address within this time.
const RESEND_GAP_MS = 60 * 1000;

const TOKENS = 'accountDeletionTokens';
const THROTTLE = 'accountDeletionThrottle';

export interface AccountDeletionSummary {
  deletedAccount: boolean;
  deletedProfiles: number;
  deletedMessages: number;
  updatedChats: number;
  deletedChats: number;
  warnings: string[];
}

export class AccountDeletionNotConfigured extends Error {
  constructor() {
    super('Account deletion needs FIREBASE_SERVICE_ACCOUNT_JSON and RESEND_API_KEY on the server.');
    this.name = 'AccountDeletionNotConfigured';
  }
}

export class AccountDeletionInvalidToken extends Error {
  constructor() {
    super('This link is not valid, or it has expired. Request a new link.');
    this.name = 'AccountDeletionInvalidToken';
  }
}

export function isAccountDeletionConfigured(): boolean {
  return Boolean(
    process.env.FIREBASE_SERVICE_ACCOUNT_JSON &&
      process.env.RESEND_API_KEY &&
      deletionEmailFrom(),
  );
}

function deletionEmailFrom(): string {
  return process.env.DELETION_EMAIL_FROM || 'Aegis Guard <no-reply@aegisguard.app>';
}

const hash = (value: string) => createHash('sha256').update(value).digest('hex');

const profilePaths = (uid: string, email: string) => {
  const paths = new Set<string>([`users_public/${uid}`, `users/${uid}`]);
  for (const identifier of [email, email.toLowerCase()]) {
    if (!identifier) continue;
    paths.add(`users_public/${identifier}`);
    paths.add(`users/${identifier}`);
  }
  return [...paths];
};

async function deleteProfile(path: string): Promise<boolean> {
  const db = getPushFirestore();
  const ref = db.doc(path);
  const snapshot = await ref.get();
  if (!snapshot.exists) return false;
  // recursiveDelete removes the document and every subcollection under it.
  await db.recursiveDelete(ref);
  return true;
}

async function deleteMessagesOf(
  chatRef: DocumentReference,
  senderIds: string[],
  summary: AccountDeletionSummary,
) {
  for (const collectionName of MESSAGE_COLLECTIONS) {
    const snapshot = await chatRef
      .collection(collectionName)
      .where('senderId', 'in', senderIds)
      .get()
      .catch(() => null);
    if (!snapshot || snapshot.empty) continue;
    let batch = getPushFirestore().batch();
    let pending = 0;
    for (const message of snapshot.docs) {
      batch.delete(message.ref);
      pending += 1;
      summary.deletedMessages += 1;
      if (pending === 400) {
        await batch.commit();
        batch = getPushFirestore().batch();
        pending = 0;
      }
    }
    if (pending) await batch.commit();
  }
}

async function deleteCallSessions(uid: string, summary: AccountDeletionSummary) {
  const database = getPushDatabase();
  for (const field of ['callerId', 'calleeId']) {
    try {
      const snapshot = await database
        .ref('callSessions')
        .orderByChild(field)
        .equalTo(uid)
        .get();
      if (!snapshot.exists()) continue;
      const updates: Record<string, null> = {};
      snapshot.forEach(child => {
        updates[`callSessions/${child.key}`] = null;
      });
      if (Object.keys(updates).length) await database.ref().update(updates);
    } catch (error: any) {
      // A missing index must not stop the deletion of the account itself.
      summary.warnings.push(`call sessions (${field}): ${error?.message || String(error)}`);
    }
  }
}

/**
 * Deletes one account and the data that belongs to it.
 * Shared chat records stay for the other people, but this user is removed from them.
 */
export async function deleteAccountByEmail(rawEmail: string): Promise<AccountDeletionSummary> {
  if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new AccountDeletionNotConfigured();

  const email = rawEmail.trim().toLowerCase();
  const db = getPushFirestore();
  const auth = getAuth(getPushAdminApp());
  const summary: AccountDeletionSummary = {
    deletedAccount: false,
    deletedProfiles: 0,
    deletedMessages: 0,
    updatedChats: 0,
    deletedChats: 0,
    warnings: [],
  };

  let uid = '';
  try {
    const record = await auth.getUserByEmail(email);
    uid = record.uid;
  } catch (error: any) {
    const code = String(error?.code || '');
    if (!code.includes('user-not-found')) throw error;
    // No sign-in record. Still remove any leftover profile that uses this email.
    for (const path of profilePaths(email, email)) {
      if (await deleteProfile(path).catch(() => false)) summary.deletedProfiles += 1;
    }
    await logRequest(email);
    return summary;
  }

  const identifiers = [uid, email];

  for (const path of profilePaths(uid, email)) {
    if (await deleteProfile(path).catch(() => false)) summary.deletedProfiles += 1;
  }

  try {
    const chats = await db
      .collection('conversations')
      .where('participants', 'array-contains-any', identifiers)
      .get();

    for (const chat of chats.docs) {
      await deleteMessagesOf(chat.ref, identifiers, summary);
      const participants: unknown = chat.data().participants;
      const remaining = Array.isArray(participants)
        ? participants.filter((value: unknown) => typeof value === 'string' && !identifiers.includes(value))
        : [];

      if (!remaining.length) {
        await db.recursiveDelete(chat.ref);
        summary.deletedChats += 1;
      } else {
        await chat.ref.update({ participants: remaining });
        summary.updatedChats += 1;
      }
    }
  } catch (error: any) {
    summary.warnings.push(`chats: ${error?.message || String(error)}`);
  }

  try {
    await getPushDatabase().ref(`pushTokens/${uid}`).remove();
  } catch (error: any) {
    summary.warnings.push(`push tokens: ${error?.message || String(error)}`);
  }

  await deleteCallSessions(uid, summary);

  try {
    await auth.deleteUser(uid);
    summary.deletedAccount = true;
  } catch (error: any) {
    summary.warnings.push(`sign-in record: ${error?.message || String(error)}`);
  }

  await logRequest(email);
  return summary;
}

/**
 * Sends a confirmation link to the account email. Nothing is deleted here.
 *
 * The reply is the same for an address that has an account and one that does
 * not, so this endpoint cannot be used to find out who has an account.
 */
export async function requestAccountDeletion(rawEmail: string, baseUrl: string): Promise<void> {
  if (!isAccountDeletionConfigured()) throw new AccountDeletionNotConfigured();

  const email = rawEmail.trim().toLowerCase();
  const auth = getAuth(getPushAdminApp());

  let accountExists = true;
  try {
    await auth.getUserByEmail(email);
  } catch (error: any) {
    const code = String(error?.code || '');
    if (!code.includes('user-not-found')) throw error;
    accountExists = false;
  }
  if (!accountExists) {
    // Tell the caller nothing. Do not send mail to an address we do not know.
    console.log(`Account deletion link asked for an unknown address (${email.slice(0, 3)}***)`);
    return;
  }

  const emailHash = hash(email);
  const db = getPushFirestore();

  // Do not let one address get a flood of links.
  const throttleRef = db.doc(`${THROTTLE}/${emailHash}`);
  const throttle = await throttleRef.get().catch(() => null);
  const lastSentAt = throttle?.exists ? Number(throttle.data()?.lastSentAt) || 0 : 0;
  if (Date.now() - lastSentAt < RESEND_GAP_MS) {
    console.log(`Account deletion link skipped: a link was sent a moment ago (${email.slice(0, 3)}***)`);
    return;
  }
  await throttleRef.set({ lastSentAt: Date.now() }).catch(() => undefined);

  const token = randomBytes(32).toString('hex');
  const tokenHash = hash(token);
  const now = Date.now();
  await db.doc(`${TOKENS}/${tokenHash}`).set({
    email,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + TOKEN_LIFETIME_MS).toISOString(),
    used: false,
  });

  const link = `${baseUrl.replace(/\/+$/, '')}/account-deletion.html?token=${token}`;
  await sendDeletionEmail(email, link);
  console.log(`Account deletion link sent (${email.slice(0, 3)}***)`);
}

/**
 * Deletes the account only when the emailed link is opened and confirmed.
 */
export async function confirmAccountDeletion(token: string): Promise<AccountDeletionSummary> {
  if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON) throw new AccountDeletionNotConfigured();

  const trimmed = String(token || '').trim();
  if (!/^[a-f0-9]{64}$/.test(trimmed)) throw new AccountDeletionInvalidToken();

  const db = getPushFirestore();
  const tokenRef = db.doc(`${TOKENS}/${hash(trimmed)}`);

  let email = '';
  await db.runTransaction(async transaction => {
    const snapshot = await transaction.get(tokenRef);
    if (!snapshot.exists) throw new AccountDeletionInvalidToken();
    const data = snapshot.data() as { email?: string; expiresAt?: string; used?: boolean };
    if (!data.email || data.used) throw new AccountDeletionInvalidToken();
    if (Date.parse(String(data.expiresAt)) < Date.now()) throw new AccountDeletionInvalidToken();
    email = String(data.email);
    // Mark it used in the same transaction, so a second tap cannot delete twice.
    transaction.update(tokenRef, { used: true, usedAt: new Date().toISOString() });
  });

  return deleteAccountByEmail(email);
}

async function sendDeletionEmail(email: string, link: string): Promise<void> {
  const apiKey = process.env.RESEND_API_KEY;
  if (!apiKey) throw new AccountDeletionNotConfigured();

  const body = {
    from: deletionEmailFrom(),
    to: [email],
    subject: 'Confirm the deletion of your Aegis Guard account',
    text:
      `Open this link to delete your Aegis Guard account:\n\n${link}\n\n` +
      'The link works for 30 minutes and can be used one time.\n' +
      'If you did not ask to delete your account, ignore this email. Your account stays as it is.',
    html:
      `<div style="font-family:Arial,sans-serif;line-height:1.6;color:#18181b">` +
      `<h2 style="color:#065f46">Delete your Aegis Guard account</h2>` +
      `<p>Open the link below to delete your account and your data.</p>` +
      `<p><a href="${link}" style="display:inline-block;padding:12px 20px;background:#b91c1c;color:#fff;border-radius:10px;text-decoration:none;font-weight:700">Confirm account deletion</a></p>` +
      `<p style="color:#52525b;font-size:14px">The link works for 30 minutes and can be used one time.</p>` +
      `<p style="color:#52525b;font-size:14px">If you did not ask to delete your account, ignore this email. Your account stays as it is.</p>` +
      `</div>`,
  };

  const response = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => '');
    throw new Error(`Email service rejected the message: ${response.status} ${detail.slice(0, 200)}`);
  }
}

async function logRequest(email: string) {
  // Never store the address itself in the request log.
  const emailHash = createHash('sha256').update(email).digest('hex');
  await getPushFirestore()
    .collection('accountDeletionRequests')
    .add({ emailHash, source: 'web', at: new Date().toISOString() })
    .catch(() => undefined);
}
