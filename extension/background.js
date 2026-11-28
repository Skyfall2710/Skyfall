// Skyfall browser extension — context-menu bridge to the local API.
//
// The extension talks only to http://127.0.0.1:8000. Host permissions for
// that origin are declared in manifest.json.

'use strict';

const API_URL = 'http://127.0.0.1:8000/api/investigate';
const MENU_ID = 'skyfall-investigate';
const api = globalThis.browser || globalThis.chrome;

function setBadge(text, title, color) {
  try {
    if (api.action && api.action.setBadgeText) {
      api.action.setBadgeText({ text: String(text || '') });
    }
    if (api.action && api.action.setBadgeBackgroundColor && color) {
      api.action.setBadgeBackgroundColor({ color });
    }
    if (api.action && api.action.setTitle && title) {
      api.action.setTitle({ title: String(title).slice(0, 200) });
    }
  } catch (error) {
    console.warn('[Skyfall] badge update failed', error);
  }
}

function createContextMenu() {
  if (!api || !api.contextMenus) return;

  const create = () => {
    try {
      api.contextMenus.create({
        id: MENU_ID,
        title: 'Investigate with Skyfall',
        contexts: ['selection'],
      });
    } catch (error) {
      console.warn('[Skyfall] context menu creation failed', error);
    }
  };

  // Firefox returns a Promise from browser.*; Chrome uses callbacks.
  if (typeof globalThis.browser !== 'undefined') {
    Promise.resolve(api.contextMenus.removeAll()).then(create).catch(create);
  } else {
    api.contextMenus.removeAll(create);
  }
}

async function investigateSelection(text) {
  const value = String(text || '').trim();
  if (!value) return;

  setBadge('…', 'Skyfall: investigating…', '#1f6feb');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 240000);

  try {
    const response = await fetch(API_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        input_type: 'username',
        value: value.slice(0, 200),
        language: 'ru',
        use_ai: true,
        use_dorks: false,
      }),
      signal: controller.signal,
    });

    let data = {};
    try {
      data = await response.json();
    } catch (error) {
      data = {};
    }

    if (!response.ok) {
      throw new Error(data.detail || `HTTP ${response.status}`);
    }
    if (data.error) {
      throw new Error(data.error);
    }

    const summary = (
      data.analysis && (data.analysis.summary || data.analysis.thinking)
    ) || 'Готово';
    setBadge('✓', `Skyfall: ${summary}`, '#238636');
  } catch (error) {
    const message = error && error.name === 'AbortError'
      ? 'превышено время ожидания'
      : (error && error.message) || 'неизвестная ошибка';
    setBadge('!', `Skyfall: ${message}`, '#da3633');
    console.error('[Skyfall] investigation failed', error);
  } finally {
    clearTimeout(timer);
  }
}

if (api) {
  api.runtime.onInstalled.addListener(createContextMenu);
  api.runtime.onStartup.addListener(createContextMenu);
  api.contextMenus.onClicked.addListener((info) => {
    if (info.menuItemId === MENU_ID) {
      investigateSelection(info.selectionText);
    }
  });
}
