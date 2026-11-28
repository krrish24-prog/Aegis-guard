/* Firebase Cloud Messaging worker for notifications received while Aegis is closed. */
importScripts('https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js');
importScripts('https://www.gstatic.com/firebasejs/10.14.1/firebase-messaging-compat.js');

firebase.initializeApp({
  apiKey: 'AIzaSyAygc4yrvASMOh09w_4LjtQ_aWe5GCouAU',
  authDomain: 'gen-lang-client-0815104287.firebaseapp.com',
  projectId: 'gen-lang-client-0815104287',
  storageBucket: 'gen-lang-client-0815104287.firebasestorage.app',
  messagingSenderId: '579934004324',
  appId: '1:579934004324:web:9422ac792b282fc3d7eb71',
});

firebase.messaging().onBackgroundMessage(payload => {
  const data = payload.data || {};
  const isCall = data.kind === 'call';
  const title = data.title || (isCall ? 'Incoming Aegis call' : 'New Aegis message');
  const options = {
    body: data.body || (isCall ? 'Tap to open and answer the call.' : 'You have a new message.'),
    icon: '/icons/icon-192.png',
    badge: '/icons/icon-192.png',
    tag: isCall ? `aegis-call-${data.callId || 'incoming'}` : `aegis-message-${data.chatId || 'new'}`,
    renotify: isCall,
    data: { url: data.url || '/', kind: data.kind || 'message' },
  };
  return self.registration.showNotification(title, options);
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || '/', self.location.origin).href;
  event.waitUntil((async () => {
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const existing = windows.find(client => new URL(client.url).origin === self.location.origin);
    if (existing) {
      await existing.focus();
      if (existing.navigate) await existing.navigate(target);
      return;
    }
    await self.clients.openWindow(target);
  })());
});
