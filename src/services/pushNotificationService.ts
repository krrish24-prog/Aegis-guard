import { getMessaging, getToken, isSupported } from 'firebase/messaging';
import { ref, set } from 'firebase/database';
import { app, auth, rtdb } from '../firebase';
import { authenticatedFetch } from './apiClient';

const vapidKey = import.meta.env.VITE_FIREBASE_VAPID_KEY as string | undefined;

async function tokenKey(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), value => value.toString(16).padStart(2, '0')).join('');
}

export async function registerForPushNotifications(userId: string): Promise<boolean> {
  if (!rtdb) throw new Error('Realtime Database is not configured.');
  if (!vapidKey) throw new Error('VITE_FIREBASE_VAPID_KEY is not configured.');
  if (!('Notification' in window) || !('serviceWorker' in navigator) || !(await isSupported())) {
    throw new Error('Push notifications are not supported in this browser.');
  }

  const permission = Notification.permission === 'granted'
    ? 'granted'
    : await Notification.requestPermission();
  if (permission !== 'granted') throw new Error('Allow notifications in your browser to receive alerts.');

  const registration = await navigator.serviceWorker.register('/firebase-messaging-sw.js');
  const token = await getToken(getMessaging(app), { vapidKey, serviceWorkerRegistration: registration });
  if (!token) throw new Error('The browser did not provide a push token.');

  await set(ref(rtdb, `pushTokens/${userId}/${await tokenKey(token)}`), {
    token,
    updatedAt: Date.now(),
    userAgent: navigator.userAgent.slice(0, 250),
  });
  return true;
}

export async function sendPushNotification(payload: {
  kind: 'message' | 'call';
  chatId?: string;
  recipientIds?: string[];
  callId?: string;
}): Promise<void> {
  if (!auth.currentUser) return;
  const response = await authenticatedFetch('/api/push/send', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const result = await response.json().catch(() => ({}));
    throw new Error(result.error || 'Push notification could not be sent.');
  }
}
