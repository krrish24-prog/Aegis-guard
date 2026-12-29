import { createHash } from 'node:crypto';
import { getAuth } from 'firebase-admin/auth';
import type { DocumentReference } from 'firebase-admin/firestore';
import { getPushAdminApp, getPushDatabase, getPushFirestore } from './pushNotifications';

// Message copies live in these two subcollections of every chat.
const MESSAGE_COLLECTIONS = ['messages', 'private_messages'];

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
    super('Account deletion needs FIREBASE_SERVICE_ACCOUNT_JSON on the server.');
    this.name = 'AccountDeletionNotConfigured';
  }
}

export function isAccountDeletionConfigured(): boolean {
  return Boolean(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
}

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
  if (!isAccountDeletionConfigured()) throw new AccountDeletionNotConfigured();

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

async function logRequest(email: string) {
  // Never store the address itself in the request log.
  const emailHash = createHash('sha256').update(email).digest('hex');
  await getPushFirestore()
    .collection('accountDeletionRequests')
    .add({ emailHash, source: 'web', at: new Date().toISOString() })
    .catch(() => undefined);
}
