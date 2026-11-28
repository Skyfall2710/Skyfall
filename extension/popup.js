// Skyfall popup — submits one investigation and renders a short summary.

'use strict';

const API_URL = 'http://127.0.0.1:8000/api/investigate';
const form = document.getElementById('investigate-form');
const typeInput = document.getElementById('input-type');
const valueInput = document.getElementById('value');
const submitBtn = document.getElementById('submit-btn');
const submitLabel = document.getElementById('submit-label');
const statusEl = document.getElementById('status');
const resultEl = document.getElementById('result');
const summaryEl = document.getElementById('summary');
const metaEl = document.getElementById('meta');

function setStatus(text, kind = '') {
  const value = String(text || '').trim();
  statusEl.textContent = value;
  statusEl.className = `status ${kind} ${value ? '' : 'hidden'}`.trim();
}

function setLoading(loading) {
  submitBtn.disabled = loading;
  submitLabel.textContent = loading ? 'Запуск…' : 'Запустить';
}

function renderMeta(data) {
  metaEl.replaceChildren();
  const rows = [
    ['Тип', data.input_type || '—'],
    ['Режим', data.mode || (data.ai_used ? 'ai' : 'raw')],
    ['Отчёт', data.report_path || '—'],
  ];
  for (const [label, value] of rows) {
    const row = document.createElement('div');
    row.className = 'meta-row';
    const key = document.createElement('span');
    key.className = 'meta-row__key';
    key.textContent = label;
    const val = document.createElement('span');
    val.className = 'meta-row__value';
    val.textContent = String(value);
    row.append(key, val);
    metaEl.appendChild(row);
  }
}

function renderResult(data) {
  const analysis = (data && typeof data.analysis === 'object' && data.analysis) || {};
  const summary = analysis.summary || analysis.thinking || '';
  const error = data && data.error ? String(data.error) : '';

  resultEl.classList.remove('hidden');
  summaryEl.textContent = summary || error || 'Сводка не сформирована.';
  summaryEl.classList.toggle('result__summary--error', !summary && Boolean(error));
  renderMeta(data || {});
}

async function investigate(event) {
  event.preventDefault();

  const value = valueInput.value.trim();
  if (!value) {
    setStatus('Введите значение.', 'status--error');
    valueInput.focus();
    return;
  }

  setLoading(true);
  setStatus('Запрос отправлен. Ожидаем Skyfall…', 'status--pending');
  resultEl.classList.add('hidden');

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 240000);

  try {
    const response = await fetch(API_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        input_type: typeInput.value,
        value,
        language: 'ru',
        use_ai: true,
        use_dorks: false,
      }),
      signal: controller.signal,
    });

    let data = {};
    try {
      data = await response.json();
    } catch (parseError) {
      data = {};
    }

    if (!response.ok) {
      const detail = data.detail
        ? (typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail))
        : `HTTP ${response.status}`;
      throw new Error(detail);
    }

    renderResult(data);
    if (data.error) {
      setStatus(`Ошибка: ${data.error}`, 'status--error');
    } else {
      setStatus('Готово. Сводка ниже.', 'status--ok');
    }
  } catch (error) {
    const message = error && error.name === 'AbortError'
      ? 'Превышено время ожидания ответа.'
      : (error && error.message) || 'Неизвестная ошибка.';
    setStatus(message, 'status--error');
  } finally {
    clearTimeout(timer);
    setLoading(false);
  }
}

form.addEventListener('submit', investigate);

// Keep the popup compact and focus the input immediately.
setTimeout(() => valueInput.focus(), 0);
