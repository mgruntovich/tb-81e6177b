(function () {
  'use strict';
  const form = document.getElementById('gate-form');
  const input = document.getElementById('password');
  const button = document.getElementById('submit');
  const statusEl = document.getElementById('status');
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  function b64(s) { const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
  function setStatus(text, cls) { statusEl.textContent = text; statusEl.className = 'status' + (cls ? ' ' + cls : ''); }
  async function unlock(password) {
    const manifestRes = await fetch('./manifest.json', { cache: 'no-store' });
    if (!manifestRes.ok) throw new Error('manifest');
    const manifest = await manifestRes.json();
    const material = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(manifest.salt), iterations: manifest.iterations, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
    const verifierRes = await fetch('./verifier.bin', { cache: 'no-store' });
    if (!verifierRes.ok) throw new Error('verifier');
    const blob = new Uint8Array(await verifierRes.arrayBuffer());
    // Проверка пароля: неверный ключ не расшифрует verifier и не будет отправлен service worker.
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: enc.encode('TechBotsPagesVerifier') }, key, blob.slice(12));
    const reg = await navigator.serviceWorker.register('./sw.js', { scope: './' });
    await navigator.serviceWorker.ready;
    const active = reg.active;
    if (!active) throw new Error('sw');
    const rawKey = await crypto.subtle.exportKey('raw', key);
    await new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      const timer = setTimeout(() => reject(new Error('timeout')), 5000);
      channel.port1.onmessage = (ev) => { clearTimeout(timer); if (ev.data && ev.data.ok) resolve(); else reject(new Error('unlock')); };
      active.postMessage({ type: 'unlock', key: rawKey }, [rawKey, channel.port2]);
    });
    return true;
  }
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const password = input.value;
    if (!password) { setStatus('Введите пароль.', 'bad'); return; }
    if (!('serviceWorker' in navigator) || !crypto.subtle) { setStatus('Браузер не поддерживает защищённый запуск. Откройте ссылку в актуальном Chrome, Edge или Firefox.', 'bad'); return; }
    button.disabled = true;
    setStatus('Проверяем пароль…');
    try {
      await unlock(password);
      setStatus('Пароль верный. Загружаем игру…', 'ok');
      window.location.replace('./app/index.html');
    } catch (e) {
      setStatus('Неверный пароль. Проверьте раскладку и регистр.', 'bad');
      input.select();
      button.disabled = false;
    }
  });
})();