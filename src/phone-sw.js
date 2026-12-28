// Notifications for your phone's Zetlyn page: a push carries no content, so this shows one fixed line
// and opens the page when tapped (Zetlyn's MILESTONE.md M0 0.5).
self.addEventListener('push', e => {
  e.waitUntil(self.registration.showNotification('Zetlyn', { body: 'Something is waiting', tag: 'zetlyn', renotify: true }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(clients.matchAll({ type: 'window' }).then(list => list.length ? list[0].focus() : clients.openWindow('/m/')));
});
