import { cert, getApps, initializeApp, type App } from 'firebase-admin/app';
import { getDatabase } from 'firebase-admin/database';
import { getFirestore } from 'firebase-admin/firestore';
import { getMessaging } from 'firebase-admin/messaging';
import { createHash } from 'node:crypto';

let pushAdminApp: App | null = null;

export function getPushAdminApp(): App {
  if (pushAdminApp) return pushAdminApp;
  const serviceAccountJson = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!serviceAccountJson) throw new Error('Push notifications need FIREBASE_SERVICE_ACCOUNT_JSON on the server.');
  const serviceAccount = JSON.parse(serviceAccountJson);
  const existing = getApps().find(candidate => candidate.name === 'aegis-push');
  pushAdminApp = existing || initializeApp({
    credential: cert(serviceAccount),
    projectId: serviceAccount.project_id,
    databaseURL: process.env.VITE_FIREBASE_DATABASE_URL,
  }, 'aegis-push');
  return pushAdminApp;
}

export function getPushDatabase() {
  return getDatabase(getPushAdminApp());
}

export function getPushFirestore() {
  return getFirestore(getPushAdminApp(), process.env.FIRESTORE_DATABASE_ID || 'ai-studio-c34dfe88-d78f-410a-9620-5f5e105bf24b');
}

export async function sendPushToUsers(
  userIds: string[],
  data: Record<string, string>,
  ttlSeconds = 60,
): Promise<number> {
  const uniqueUserIds = Array.from(new Set(userIds.filter(Boolean)));
  if (!uniqueUserIds.length) return 0;
  const database = getPushDatabase();
  const tokenGroups = await Promise.all(uniqueUserIds.map(async userId => {
    const snapshot = await database.ref(`pushTokens/${userId}`).get();
    if (!snapshot.exists()) return [] as string[];
    return Object.values(snapshot.val() as Record<string, { token?: string }>)
      .map(entry => entry.token)
      .filter((token): token is string => typeof token === 'string' && token.length > 0);
  }));
  const tokens = Array.from(new Set(tokenGroups.flat()));
  if (!tokens.length) return 0;

  const messaging = getMessaging(getPushAdminApp());
  let successCount = 0;
  for (let offset = 0; offset < tokens.length; offset += 500) {
    const batch = tokens.slice(offset, offset + 500);
    const result = await messaging.sendEachForMulticast({
      tokens: batch,
      data,
      webpush: { headers: { TTL: String(ttlSeconds), Urgency: data.kind === 'call' ? 'high' : 'normal' } },
    });
    successCount += result.successCount;
    const staleTokenKeys = result.responses.flatMap((response, index) => {
      const code = response.error?.code || '';
      return !response.success && (code.includes('registration-token-not-registered') || code.includes('invalid-registration-token'))
        ? [batch[index]]
        : [];
    });
    if (staleTokenKeys.length) {
      const remove = staleTokenKeys.map(token => createHash('sha256').update(token).digest('hex'));
      const updates: Record<string, null> = {};
      uniqueUserIds.forEach(userId => remove.forEach(key => { updates[`pushTokens/${userId}/${key}`] = null; }));
      await database.ref().update(updates).catch(() => undefined);
    }
  }
  return successCount;
}
