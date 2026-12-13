/* Retired. The site no longer installs as an app. Browsers that registered the old
   service worker fetch this file on their next visit: it clears every cache,
   unregisters itself and reloads open tabs so they get the live site. */
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) await caches.delete(k);
    await self.registration.unregister();
    for (const c of await self.clients.matchAll({ type: 'window' })) c.navigate(c.url);
  })());
});
