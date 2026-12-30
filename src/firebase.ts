import { initializeApp } from 'firebase/app';
import { getDatabase, type Database } from 'firebase/database';
import { 
  getAuth, 
  signOut, 
  onAuthStateChanged, 
  User as FirebaseUser
} from 'firebase/auth';
import { 
  getFirestore, 
  collection, 
  doc, 
  setDoc, 
  getDoc, 
  query, 
  where, 
  onSnapshot, 
  addDoc, 
  serverTimestamp, 
  orderBy, 
  limit,
  Timestamp,
  updateDoc,
  getDocFromServer,
  initializeFirestore,
  enableIndexedDbPersistence
} from 'firebase/firestore';
import firebaseConfigRaw from '../firebase-applet-config.json';

// Provide a fallback empty config to prevent hard crashes if json is empty
const firebaseConfig = {
  projectId: firebaseConfigRaw.projectId || 'demo-project',
  appId: firebaseConfigRaw.appId || '1:1234567890:web:abcdef',
  apiKey: firebaseConfigRaw.apiKey || 'fake-api-key',
  authDomain: firebaseConfigRaw.authDomain || 'demo.firebaseapp.com',
  firestoreDatabaseId: firebaseConfigRaw.firestoreDatabaseId || '',
  storageBucket: firebaseConfigRaw.storageBucket || 'demo.appspot.com',
  messagingSenderId: firebaseConfigRaw.messagingSenderId || '123456789',
  measurementId: firebaseConfigRaw.measurementId || '',
  databaseURL: (firebaseConfigRaw as typeof firebaseConfigRaw & { databaseURL?: string }).databaseURL
    || import.meta.env.VITE_FIREBASE_DATABASE_URL
    || '',
};

const app = initializeApp(firebaseConfig);
export { app };
export const auth = getAuth(app);

// Use the existing AI Studio Firestore database so free-tier projects do not need to create `(default)`.
// Auto-detect keeps the normal stream open and only falls back to long polling
// when the network needs it. Forced long polling can stall after the phone
// sleeps, which left the chat list empty until a full reload.
export const db = initializeFirestore(app, {
  experimentalAutoDetectLongPolling: true,
}, firebaseConfig.firestoreDatabaseId || undefined);

// Keep a copy of the data on the device, so the chat list still shows its last
// state while the network is slow or the tab wakes from sleep.
if (typeof window !== 'undefined') {
  enableIndexedDbPersistence(db).catch((error) => {
    console.warn('Local Firestore cache is not active:', error?.code || error);
  });
}

// Realtime Database is optional until its instance URL is configured in the
// Firebase console and supplied as VITE_FIREBASE_DATABASE_URL.
export const rtdb: Database | null = firebaseConfig.databaseURL
  ? getDatabase(app, firebaseConfig.databaseURL)
  : null;


export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId: string | undefined;
    email: string | null | undefined;
    emailVerified: boolean | undefined;
    isAnonymous: boolean | undefined;
    tenantId: string | null | undefined;
    providerInfo: {
      providerId: string;
      displayName: string | null;
      email: string | null;
      photoUrl: string | null;
    }[];
  }
}

export function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null) {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo: auth.currentUser?.providerData.map(provider => ({
        providerId: provider.providerId,
        displayName: provider.displayName,
        email: provider.email,
        photoUrl: provider.photoURL
      })) || []
    },
    operationType,
    path
  }
  console.error('Firestore Error: ', JSON.stringify(errInfo));
}

/**
 * Turns a Firestore SDK error into something a user can act on. The free plan
 * reports "Quota exceeded." for both reads and writes, which used to be shown
 * as if the security rules were wrong.
 */
export function describeFirestoreError(error: unknown): string {
  const err = error as { code?: string; message?: string } | null;
  const code = err?.code || '';
  const message = err?.message || (error instanceof Error ? error.message : String(error));

  if (code === 'resource-exhausted' || /quota/i.test(message)) {
    return 'Firestore daily quota reached. The free plan allows 50,000 reads and 20,000 writes per day per project. It resets at midnight Pacific time (about 1:30 PM India time). Media files are stored in Backblaze B2, so only small records count; upgrading the Firebase project to the Blaze plan removes the daily cap.';
  }
  if (code === 'permission-denied') {
    return 'Firestore denied this request. Deploy the latest security rules with "firebase deploy --only firestore:rules", then try again.';
  }
  if (code === 'unavailable') {
    return 'Could not reach Firestore. Check the internet connection and try again.';
  }
  if (code === 'failed-precondition') {
    return 'Firestore needs an index for this query. Deploy firestore.indexes.json or wait for the index build to finish.';
  }
  return message;
}
