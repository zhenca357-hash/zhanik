'use strict';
const U = (() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  /* ---------- Безопасный вывод (защита от XSS) ---------- */
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ESC[c]);

  /* ---------- Форматирование ---------- */
  const pad = (n) => String(n).padStart(2, '0');
  const nf = new Intl.NumberFormat('ru-RU');
  const money = (n) => `${nf.format(Math.round(n || 0))} ₸`;
  const num = (n) => nf.format(Math.round(n || 0));
  const fmtDate = (ts) => { const d = new Date(ts); return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`; };
  const fmtShortDate = (ts) => { const d = new Date(ts); return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}`; };
  const fmtTime = (ts) => { const d = new Date(ts); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
  const fmtDateTime = (ts) => `${fmtDate(ts)} ${fmtTime(ts)}`;
  const fmtDuration = (ms) => {
    const t = Math.max(0, Math.floor(ms / 1000));
    return `${pad(Math.floor(t / 3600))}:${pad(Math.floor((t % 3600) / 60))}:${pad(t % 60)}`;
  };
  const plural = (n, forms) => {
    const a = Math.abs(n) % 100; const b = a % 10;
    if (a > 10 && a < 20) return forms[2];
    if (b > 1 && b < 5) return forms[1];
    if (b === 1) return forms[0];
    return forms[2];
  };
  const hoursLabel = (h) => `${h} ${plural(h, ['час', 'часа', 'часов'])}`;
  const relDay = (ts) => {
    const d0 = startOfDay(ts); const t0 = startOfDay();
    if (d0 === t0) return 'Сегодня';
    if (d0 === t0 + 86400000) return 'Завтра';
    if (d0 === t0 - 86400000) return 'Вчера';
    return fmtDate(ts);
  };
  const startOfDay = (ts = Date.now()) => { const d = new Date(ts); d.setHours(0, 0, 0, 0); return d.getTime(); };
  const toDateInput = (ts) => { const d = new Date(ts); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`; };
  const fromInputs = (date, time = '00:00') => {
    const [y, m, d] = String(date).split('-').map(Number);
    const [hh, mm] = String(time).split(':').map(Number);
    return new Date(y, (m || 1) - 1, d || 1, hh || 0, mm || 0).getTime();
  };
  const uid = (p = 'id') => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  const initials = (name) => String(name || '?').trim().split(/\s+/).slice(0, 2).map((w) => w[0]).join('').toUpperCase();
  const avatarInner = (u) => (u && u.avatar ? `<img src="${esc(u.avatar)}" alt="">` : esc(initials(u && u.name)));
  const avatar = (u, cls = '') => `<span class="avatar ${cls}">${avatarInner(u)}</span>`;
  const debounce = (fn, ms = 250) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };

  /* ---------- Хэширование паролей (демо: cyrb53 ×2, на сервере — bcrypt/argon2) ---------- */
  function cyrb53(str, seed = 0) {
    let h1 = 0xdeadbeef ^ seed; let h2 = 0x41c6ce57 ^ seed;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507);
    h1 ^= Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507);
    h2 ^= Math.imul(h1 ^ (h1 >>> 13), 3266489909);
    return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
  }
  const hash = (s) => cyrb53(String(s), 17) + cyrb53(String(s), 91);

  /* ---------- Файлы ---------- */
  function download(filename, content, mime = 'text/plain') {
    const blob = new Blob([content], { type: `${mime};charset=utf-8` });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }
  const toCSV = (rows) => '﻿' + rows.map((r) => r.map((c) => `"${String(c ?? '').replace(/"/g, '""')}"`).join(';')).join('\r\n');

  /* ---------- Уведомления (toast) ---------- */
  let toastBox = null;
  function toast(message, type = 'info', timeout = 3800) {
    if (!toastBox) {
      toastBox = document.createElement('div');
      toastBox.className = 'toasts';
      toastBox.setAttribute('aria-live', 'polite');
      document.body.appendChild(toastBox);
    }
    const icons = { success: '✓', error: '✕', warning: '!', info: 'i' };
    const el = document.createElement('div');
    el.className = `toast toast--${type}`;
    el.setAttribute('role', type === 'error' ? 'alert' : 'status');
    el.innerHTML = `<span class="toast__icon">${icons[type] || 'i'}</span><span class="toast__text"></span>`;
    el.querySelector('.toast__text').textContent = message;
    toastBox.appendChild(el);
    const hide = () => { el.classList.add('hide'); setTimeout(() => el.remove(), 300); };
    el.addEventListener('click', hide);
    setTimeout(hide, timeout);
  }

  /* ---------- Модальные окна ---------- */
  const stack = [];
  let modalId = 0;
  function modal({ title = '', body = '', wide = false, onClose } = {}) {
    const id = `modal_t_${++modalId}`;
    const backdrop = document.createElement('div');
    backdrop.className = 'modal-backdrop';
    backdrop.innerHTML = `
      <div class="modal ${wide ? 'modal--wide' : ''}" role="dialog" aria-modal="true" aria-labelledby="${id}">
        <div class="modal__head"><h3 id="${id}">${esc(title)}</h3>
          <button type="button" class="modal__close" aria-label="Закрыть">&times;</button></div>
        <div class="modal__body"></div>
      </div>`;
    const bodyEl = backdrop.querySelector('.modal__body');
    if (typeof body === 'string') bodyEl.innerHTML = body; else bodyEl.appendChild(body);
    const prevFocus = document.activeElement;
    const api = {
      el: backdrop,
      body: bodyEl,
      $: (s) => bodyEl.querySelector(s),
      $$: (s) => Array.from(bodyEl.querySelectorAll(s)),
      setTitle: (t) => { backdrop.querySelector(`#${id}`).textContent = t; },
      close,
    };
    function close() {
      if (!backdrop.isConnected) return;
      backdrop.classList.add('is-closing');
      setTimeout(() => backdrop.remove(), 160);
      const i = stack.indexOf(api);
      if (i >= 0) stack.splice(i, 1);
      if (!stack.length) document.body.classList.remove('no-scroll');
      if (onClose) onClose();
      if (prevFocus && prevFocus.focus) prevFocus.focus();
    }
    backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop) close(); });
    backdrop.querySelector('.modal__close').addEventListener('click', close);
    bodyEl.addEventListener('click', (e) => { if (e.target.closest('[data-close]')) close(); });
    document.body.appendChild(backdrop);
    document.body.classList.add('no-scroll');
    stack.push(api);
    setTimeout(() => {
      const f = bodyEl.querySelector('input:not([type=hidden]):not([disabled]):not([type=checkbox]):not([type=radio]), select, textarea');
      if (f) f.focus();
    }, 60);
    return api;
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && stack.length) stack[stack.length - 1].close();
  });
  function confirmDialog(message, { title = 'Подтверждение', okText = 'Подтвердить', danger = false } = {}) {
    return new Promise((resolve) => {
      let answered = false;
      const m = modal({
        title,
        body: `<p class="confirm-text">${esc(message)}</p>
          <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button>
          <button type="button" class="btn ${danger ? 'btn--danger-solid' : 'btn--primary'}" data-ok>${esc(okText)}</button></div>`,
        onClose: () => { if (!answered) resolve(false); },
      });
      m.$('[data-ok]').addEventListener('click', () => { answered = true; m.close(); resolve(true); });
    });
  }

  /* ---------- Валидация ---------- */
  const V = {
    required: (v) => String(v ?? '').trim().length > 0,
    login: (v) => /^[a-zA-Z0-9_]{3,20}$/.test(v),
    email: (v) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(String(v).trim()),
    phone: (v) => /^\+7 \(\d{3}\) \d{3}-\d{2}-\d{2}$/.test(v),
    password: (v) => String(v).length >= 6 && /[a-zA-Zа-яА-ЯёЁ]/.test(v) && /\d/.test(v),
    name: (v) => /^[a-zA-Zа-яА-ЯёЁ][a-zA-Zа-яА-ЯёЁ\s.-]{1,39}$/.test(String(v).trim()),
  };
  function setError(input, msg) {
    const field = input.closest('.field');
    input.classList.toggle('is-invalid', !!msg);
    input.setAttribute('aria-invalid', msg ? 'true' : 'false');
    if (field) {
      let err = field.querySelector('.field__error');
      if (!err) { err = document.createElement('div'); err.className = 'field__error'; field.appendChild(err); }
      err.textContent = msg || '';
    }
    return !msg;
  }
  function clearErrors(form) { $$('.is-invalid', form).forEach((i) => setError(i, '')); }
  function passwordStrength(p) {
    let s = 0;
    if (p.length >= 6) s++;
    if (p.length >= 10) s++;
    if (/[A-ZА-ЯЁ]/.test(p) && /[a-zа-яё]/.test(p)) s++;
    if (/\d/.test(p) && /[^\w\s]/.test(p)) s++;
    return Math.min(s, 4);
  }
  function phoneMask(input) {
    const format = (raw) => {
      let d = raw.replace(/\D/g, '');
      if (d.startsWith('8')) d = `7${d.slice(1)}`;
      if (!d.startsWith('7')) d = `7${d}`;
      d = d.slice(0, 11);
      let r = '+7';
      if (d.length > 1) r += ` (${d.slice(1, 4)}`;
      if (d.length > 4) r += `) ${d.slice(4, 7)}`;
      if (d.length > 7) r += `-${d.slice(7, 9)}`;
      if (d.length > 9) r += `-${d.slice(9, 11)}`;
      return r;
    };
    input.setAttribute('inputmode', 'tel');
    input.setAttribute('placeholder', input.getAttribute('placeholder') || '+7 (___) ___-__-__');
    input.addEventListener('input', () => { input.value = input.value.replace(/\D/g, '').length ? format(input.value) : ''; });
    input.addEventListener('focus', () => { if (!input.value) input.value = '+7 ('; });
    input.addEventListener('blur', () => { if (input.value.replace(/\D/g, '').length <= 1) input.value = ''; });
  }

  /* ---------- Живые таймеры: [data-countdown="ts"], [data-progress="start:end"] ---------- */
  function updateTimers(root = document) {
    const now = Date.now();
    $$('[data-countdown]', root).forEach((el) => { el.textContent = fmtDuration(Number(el.dataset.countdown) - now); });
    $$('[data-progress]', root).forEach((el) => {
      const [s, e] = el.dataset.progress.split(':').map(Number);
      const p = Math.min(100, Math.max(0, ((now - s) / (e - s)) * 100));
      el.style.width = `${p}%`;
    });
  }

  /* ---------- Пагинация ---------- */
  function paginate(list, page, perPage = 10) {
    const pages = Math.max(1, Math.ceil(list.length / perPage));
    const p = Math.min(Math.max(1, page), pages);
    return { items: list.slice((p - 1) * perPage, p * perPage), page: p, pages, total: list.length };
  }
  function pagerHtml({ page, pages, total }) {
    if (pages <= 1) return `<div class="pager"><span class="muted">Всего: ${total}</span></div>`;
    let btns = '';
    for (let i = 1; i <= pages; i++) {
      if (i === 1 || i === pages || Math.abs(i - page) <= 1) btns += `<button type="button" class="pager__btn ${i === page ? 'is-active' : ''}" data-page="${i}">${i}</button>`;
      else if (Math.abs(i - page) === 2) btns += '<span class="pager__dots">…</span>';
    }
    return `<div class="pager"><span class="muted">Всего: ${total}</span><div class="pager__btns">
      <button type="button" class="pager__btn" data-page="${page - 1}" ${page === 1 ? 'disabled' : ''} aria-label="Назад">‹</button>${btns}
      <button type="button" class="pager__btn" data-page="${page + 1}" ${page === pages ? 'disabled' : ''} aria-label="Вперёд">›</button></div></div>`;
  }

  return {
    $, $$, esc, pad, money, num, fmtDate, fmtShortDate, fmtTime, fmtDateTime, fmtDuration, plural, hoursLabel, relDay,
    startOfDay, toDateInput, fromInputs, uid, initials, avatar, avatarInner, debounce, hash, download, toCSV, toast, modal,
    confirm: confirmDialog, V, setError, clearErrors, passwordStrength, phoneMask, updateTimers, paginate, pagerHtml,
  };
})();


/**
 * NEXUS Control — слой данных и бизнес-логика.
 * Эмулирует серверную часть клубной системы поверх localStorage:
 * клиенты, ПК, сеансы, бронирования, бар, финансы, смены, журнал.
 * Изменения синхронизируются между вкладками через событие storage.
 */
const DB = (() => {
  const KEY = 'nexus_db_v1';
  const AUTH_KEY = 'nexus_auth';
  const FAIL_KEY = 'nexus_login_fail';
  const VERSION = 5;
  const MIN = 60000; const HOUR = 60 * MIN; const DAY = 24 * HOUR;
  const BONUS_RATE = 0.05;
  const MAX_ACTIVE_BOOKINGS = 3;
  const MAX_FAILS = 5;

  const LEVELS = [
    { name: 'Bronze', min: 0, discount: 0, color: '#d08a4f' },
    { name: 'Silver', min: 15000, discount: 5, color: '#c3cad8' },
    { name: 'Gold', min: 50000, discount: 10, color: '#ffc83d' },
    { name: 'Platinum', min: 120000, discount: 15, color: '#7fe7ff' },
  ];
  const TX_TYPES = {
    topup: 'Пополнение', promo: 'Промокод', session: 'Игровой сеанс', booking: 'Бронирование',
    shop: 'Бар', refund: 'Возврат', bonus: 'Обмен бонусов', correction: 'Корректировка',
  };
  const METHODS = {
    cash: 'Наличные', card: 'Банковская карта', kaspi: 'Kaspi QR', halyk: 'Halyk Bank', terminal: 'Терминал',
    balance: 'С баланса', promo: 'Промо', bonus: 'Бонусы', admin: 'Администратор',
  };
  const REVENUE_TYPES = ['session', 'booking', 'shop', 'refund'];
  const BOOKING_STATUS = {
    upcoming: ['Ожидает', 'info'], active: ['Идёт сеанс', 'success'], done: ['Завершена', 'muted'],
    cancelled: ['Отменена', 'danger'], missed: ['Неявка', 'warning'],
  };

  let data = null;
  const listeners = new Set();
  const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
  const pick = (arr) => arr[Math.floor(Math.random() * arr.length)];

  /* =====================================================================
   *  Начальные (демо) данные
   * ===================================================================== */
  function makeUser({ id, login, name, phone, email = '', password, role = 'client', balance = 0, bonus = 0, totalSpent = 0, createdAt = Date.now() }) {
    const salt = Math.random().toString(36).slice(2, 12);
    return {
      id: id || U.uid('u'), login, name, phone, email, salt, passHash: U.hash(`${salt}:${password}`), role,
      balance, bonus, totalSpent, blocked: false, createdAt, lastLogin: null, promoUsed: [],
      notify: { email: true, sms: true, promo: false }, note: '',
    };
  }

  function priceFor(zone, hours, night, levelDiscount = 0) {
    const base = night ? zone.nightPrice : zone.price * hours;
    const pkg = night ? 0 : hours >= 5 ? 15 : hours >= 3 ? 10 : 0;
    const pct = Math.min(pkg + levelDiscount, 30);
    const discount = Math.round((base * pct) / 100);
    return { base, pkg, lvl: levelDiscount, pct, discount, total: base - discount, hours: night ? 10 : hours };
  }

  function levelOf(user) {
    const spent = (user && user.totalSpent) || 0;
    let idx = 0;
    LEVELS.forEach((l, i) => { if (spent >= l.min) idx = i; });
    const cur = LEVELS[idx]; const next = LEVELS[idx + 1] || null;
    const progress = next ? Math.round(((spent - cur.min) / (next.min - cur.min)) * 100) : 100;
    return { ...cur, index: idx, next, progress, toNext: next ? next.min - spent : 0 };
  }

  function seed() {
    const now = Date.now();
    const today0 = U.startOfDay(now);
    const zones = [
      { id: 'std', name: 'Standard', price: 700, nightPrice: 3000, color: '#5b8cff', icon: '🖥️',
        desc: 'Просторный общий зал для соло-игры и игры с друзьями. Идеален для CS2, Dota 2, Valorant.',
        specs: ['Intel Core i5-13400F', 'GeForce RTX 4060 8 ГБ', '16 ГБ DDR5', 'Монитор 24" 165 Гц', 'Logitech G102 + HyperX Alloy', 'Гарнитура HyperX Cloud II'] },
      { id: 'vip', name: 'VIP', price: 1100, nightPrice: 4500, color: '#a855f7', icon: '👑',
        desc: 'Отдельный зал с приглушённым светом, креслами DXRacer и топовой периферией.',
        specs: ['Intel Core i7-14700KF', 'GeForce RTX 4070 Super 12 ГБ', '32 ГБ DDR5', 'Монитор 27" QHD 240 Гц', 'Logitech G Pro X Superlight', 'Кресло DXRacer Master'] },
      { id: 'boot', name: 'Bootcamp 5×5', price: 1500, nightPrice: 6000, color: '#f59e0b', icon: '🏆',
        desc: 'Изолированная комната на 5 мест для команд, тренировок и турнирных матчей.',
        specs: ['Intel Core i7-14700K', 'GeForce RTX 4080 Super 16 ГБ', '32 ГБ DDR5', 'ZOWIE XL2566K 360 Гц', 'Клавиатура Wooting 60HE', 'Отдельный кондиционер'] },
      { id: 'ps5', name: 'PS5 Lounge', price: 2000, nightPrice: 8000, color: '#10b981', icon: '🎮',
        desc: 'Уютный лаунж с диваном, 65" 4K-телевизором и PlayStation 5 для компании до 4 человек.',
        specs: ['PlayStation 5 Slim', 'TV 65" 4K 120 Гц', '4 геймпада DualSense', 'EA FC 25, MK1, GT7, Tekken 8', 'Диван на 4 человека', 'Звук Dolby Atmos'] },
    ];
    const zoneMap = Object.fromEntries(zones.map((z) => [z.id, z]));

    const pcs = [];
    let n = 1;
    [['std', 16], ['vip', 10], ['boot', 5], ['ps5', 2]].forEach(([zoneId, count]) => {
      for (let i = 0; i < count; i++) { pcs.push({ id: `pc${n}`, num: n, zoneId, status: 'ok', sessionId: null, note: '' }); n++; }
    });
    pcs[5].status = 'maintenance'; pcs[5].note = 'Замена блока питания';
    pcs[23].status = 'maintenance'; pcs[23].note = 'Не работает гарнитура';

    const users = [
      makeUser({ id: 'u_admin', login: 'admin', name: 'Жаник', phone: '+7 (700) 000-00-01', email: 'admin@nexus.kz', password: 'admin123', role: 'admin', createdAt: now - 120 * DAY }),
      makeUser({ id: 'u_gamer', login: 'gamer', name: 'Алихан Серикбаев', phone: '+7 (701) 234-56-78', email: 'gamer@example.com', password: 'gamer123', balance: 4250, bonus: 1700, totalSpent: 37250, createdAt: now - 95 * DAY }),
    ];
    ['Айдос Нурланов', 'Дана Сейткали', 'Ерлан Жумабеков', 'Айгерим Касымова', 'Нурсултан Абенов', 'Мадина Ахметова',
      'Арман Тулегенов', 'Камила Омарова', 'Данияр Исмаилов', 'Асель Бекова', 'Тимур Ахмедов', 'Санжар Каримов',
      'Алия Мусина', 'Ержан Сапаров'].forEach((name, i) => {
      users.push(makeUser({
        login: `player${i + 1}`, name, phone: `+7 (7${pick(['01', '02', '05', '07', '08', '47', '71', '75', '77', '78'])}) ${rnd(100, 999)}-${rnd(10, 99)}-${rnd(10, 99)}`,
        email: `player${i + 1}@example.com`, password: 'client123', balance: rnd(0, 24) * 250, bonus: rnd(0, 50) * 50,
        totalSpent: rnd(4, 320) * 500, createdAt: now - (i < 3 ? rnd(1, 6) : rnd(10, 200)) * DAY,
      }));
    });
    users[users.length - 1].blocked = true;
    users[users.length - 1].note = 'Нарушение правил клуба (25.11)';

    const products = [
      { id: 'p1', name: 'Red Bull 0.25 л', category: 'Напитки', price: 900, stock: 46, emoji: '🥫' },
      { id: 'p2', name: 'Coca-Cola 0.5 л', category: 'Напитки', price: 500, stock: 58, emoji: '🥤' },
      { id: 'p3', name: 'Вода Asu 0.5 л', category: 'Напитки', price: 300, stock: 70, emoji: '💧' },
      { id: 'p4', name: 'Burn 0.45 л', category: 'Напитки', price: 700, stock: 7, emoji: '⚡' },
      { id: 'p5', name: 'Латте', category: 'Напитки', price: 1200, stock: 99, emoji: '☕' },
      { id: 'p6', name: "Чипсы Lay's", category: 'Снеки', price: 700, stock: 34, emoji: '🍟' },
      { id: 'p7', name: 'Snickers', category: 'Снеки', price: 450, stock: 41, emoji: '🍫' },
      { id: 'p8', name: 'Шоколад «Рахат»', category: 'Снеки', price: 450, stock: 5, emoji: '🍬' },
      { id: 'p9', name: 'Пицца Пепперони (кусок)', category: 'Еда', price: 1300, stock: 24, emoji: '🍕' },
      { id: 'p10', name: 'Хот-дог', category: 'Еда', price: 900, stock: 30, emoji: '🌭' },
      { id: 'p11', name: 'Самса с говядиной', category: 'Еда', price: 600, stock: 40, emoji: '🥟' },
      { id: 'p12', name: 'Аренда геймпада', category: 'Услуги', price: 500, stock: 999, emoji: '🕹️' },
    ];

    const sessions = []; const transactions = []; const bookings = []; const orders = []; const logs = [];
    const clients = users.filter((u) => u.role === 'client' && !u.blocked);
    const working = pcs.filter((p) => p.status === 'ok');
    const tx = (o) => transactions.push({ id: U.uid('t'), userId: null, method: 'cash', bonus: 0, actor: 'Система', ...o });
    const W = [3, 2, 1, 1, 0, 0, 0, 0, 0, 1, 1, 2, 3, 3, 4, 5, 6, 7, 8, 9, 10, 9, 7, 5];
    const wsum = W.reduce((a, b) => a + b, 0);
    const weightedHour = () => { let r = Math.random() * wsum; for (let h = 0; h < 24; h++) { r -= W[h]; if (r < 0) return h; } return 20; };

    // История за 14 дней + сегодня
    for (let d = 14; d >= 0; d--) {
      const day0 = today0 - d * DAY;
      const dow = new Date(day0).getDay();
      const weekend = dow === 0 || dow === 5 || dow === 6;
      const count = rnd(24, 36) + (weekend ? rnd(8, 14) : 0);
      for (let i = 0; i < count; i++) {
        const hours = pick([1, 1, 2, 2, 2, 3, 3, 3, 4, 5]);
        const start = day0 + weightedHour() * HOUR + rnd(0, 3) * 15 * MIN;
        const end = start + hours * HOUR;
        if (end > now - 5 * MIN) continue;
        const pc = pick(working); const z = zoneMap[pc.zoneId];
        const u = Math.random() < 0.3 ? null : pick(clients);
        const price = priceFor(z, hours, false, u ? levelOf(u).discount : 0).total;
        const method = u ? 'balance' : pick(['cash', 'cash', 'terminal']);
        sessions.push({ id: U.uid('s'), pcId: pc.id, pcNum: pc.num, zoneId: z.id, userId: u ? u.id : null, clientName: u ? u.name : 'Гость', start, end, hours, price, method, status: 'done', bookingId: null });
        tx({ userId: u ? u.id : null, type: 'session', amount: -price, method, desc: `Сеанс ПК #${pc.num} · ${z.name} · ${U.hoursLabel(hours)}`, date: start });
        if (Math.random() < 0.45) {
          const p = pick(products.slice(0, 11)); const q = rnd(1, 2);
          tx({ userId: u ? u.id : null, type: 'shop', amount: -p.price * q, method, desc: `Бар: ${p.name} × ${q}`, date: Math.min(start + rnd(10, 90) * MIN, now - MIN) });
        }
        if (u && Math.random() < 0.25) {
          tx({ userId: u.id, type: 'topup', amount: pick([1000, 2000, 2000, 5000, 5000, 10000]), method: pick(['card', 'kaspi', 'cash', 'kaspi']), desc: 'Пополнение баланса', date: start - rnd(5, 40) * MIN });
        }
      }
    }

    // Активные сеансы прямо сейчас
    const gamer = users[1];
    const gamerPc = pcs.find((p) => p.num === 19);
    const shuffled = working.filter((p) => p !== gamerPc).sort(() => Math.random() - 0.5);
    const busy = [gamerPc, ...shuffled.slice(0, 13)];
    const used = new Set([gamer.id]);
    const active = [];
    busy.forEach((pc, i) => {
      const z = zoneMap[pc.zoneId];
      let u = null;
      if (i === 0) u = gamer;
      else if (Math.random() < 0.7) u = clients.find((c) => !used.has(c.id)) || null;
      if (u) used.add(u.id);
      const hours = i === 0 ? 3 : pick([1, 2, 2, 3, 3, 4, 5]);
      const start = i === 0 ? now - 85 * MIN : now - rnd(5, hours * 60 - 12) * MIN;
      const end = start + hours * HOUR;
      const price = priceFor(z, hours, false, u ? levelOf(u).discount : 0).total;
      const method = u ? 'balance' : pick(['cash', 'terminal']);
      const s = { id: U.uid('s'), pcId: pc.id, pcNum: pc.num, zoneId: z.id, userId: u ? u.id : null, clientName: u ? u.name : pick(['Гость', 'Гость (Ерасыл)', 'Гость (Диас)']), start, end, hours, price, method, status: 'active', bookingId: null };
      sessions.push(s); active.push(s);
      pc.sessionId = s.id;
      tx({ userId: s.userId, type: 'session', amount: -price, method, desc: `Сеанс ПК #${pc.num} · ${z.name} · ${U.hoursLabel(hours)}`, date: start, actor: 'Жаник' });
    });

    // Бронирования
    const free = working.filter((p) => !p.sessionId && p.num !== 20);
    const q15 = (ms) => Math.ceil(ms / (15 * MIN)) * 15 * MIN;
    const mkBooking = (u, pc, start, hours, status = 'upcoming') => {
      const z = zoneMap[pc.zoneId];
      const price = priceFor(z, hours, false, levelOf(u).discount).total;
      const created = Math.min(start - rnd(2, 48) * HOUR, now - 10 * MIN);
      const b = { id: U.uid('b'), userId: u.id, clientName: u.name, pcId: pc.id, pcNum: pc.num, zoneId: pc.zoneId, start, end: start + hours * HOUR, hours, night: false, price, status, createdAt: created, createdBy: 'client', refund: 0 };
      bookings.push(b);
      tx({ userId: u.id, type: 'booking', amount: -price, method: 'balance', desc: `Бронь ПК #${pc.num} на ${U.fmtDateTime(start)}`, date: created, actor: u.name });
      return b;
    };
    mkBooking(clients[2], free[0], q15(now + 35 * MIN), 2);
    mkBooking(clients[3], free[3], q15(now + 50 * MIN), 3);
    mkBooking(clients[4], free[7], q15(now + 3 * HOUR), 2);
    mkBooking(clients[5], free[1], today0 + DAY + 17 * HOUR, 4);
    mkBooking(clients[6], free[9], today0 + DAY + 21 * HOUR, 2);
    mkBooking(gamer, pcs.find((p) => p.num === 20), today0 + DAY + 19 * HOUR, 3);
    mkBooking(gamer, pcs.find((p) => p.num === 18), today0 - 3 * DAY + 18 * HOUR, 3, 'done');
    const cancelled = mkBooking(gamer, pcs.find((p) => p.num === 2), today0 - 6 * DAY + 20 * HOUR, 2, 'cancelled');
    cancelled.refund = cancelled.price;
    tx({ userId: gamer.id, type: 'refund', amount: cancelled.price, method: 'balance', desc: `Возврат за бронь ПК #${cancelled.pcNum}`, date: cancelled.createdAt + HOUR, actor: gamer.name });

    // Заказы в бар от гостей за ПК
    let orderSeq = 1040;
    active.filter((s) => s.userId && s.userId !== gamer.id).slice(0, 2).forEach((s, i) => {
      const items = i === 0
        ? [{ productId: 'p1', name: products[0].name, price: products[0].price, qty: 2 }, { productId: 'p6', name: products[5].name, price: products[5].price, qty: 1 }]
        : [{ productId: 'p9', name: products[8].name, price: products[8].price, qty: 1 }, { productId: 'p2', name: products[1].name, price: products[1].price, qty: 1 }];
      const total = items.reduce((a, it) => a + it.price * it.qty, 0);
      const date = now - rnd(2, 9) * MIN;
      orders.push({ id: U.uid('o'), num: ++orderSeq, userId: s.userId, clientName: s.clientName, pcNum: s.pcNum, items, total, status: 'new', method: 'balance', date });
      tx({ userId: s.userId, type: 'shop', amount: -total, method: 'balance', desc: `Заказ бара №${orderSeq}`, date, actor: s.clientName });
    });

    logs.push(
      { id: U.uid('l'), date: now - 6 * HOUR, actor: 'Жаник', action: 'Открыта смена. Касса на начало: 30 000 ₸' },
      { id: U.uid('l'), date: now - 5 * HOUR, actor: 'Жаник', action: 'ПК #6 переведён на обслуживание: Замена блока питания' },
      { id: U.uid('l'), date: now - 2 * HOUR, actor: 'Жаник', action: 'Склад: поступление «Red Bull 0.25 л» +24 шт.' },
      { id: U.uid('l'), date: now - 85 * MIN, actor: 'Жаник', action: 'Запущен сеанс ПК #19 для Алихан Серикбаев (3 часа)' },
    );

    transactions.sort((a, b) => a.date - b.date);
    return {
      version: VERSION,
      createdAt: now,
      settings: {
        clubName: 'NEXUS', address: 'Астана, ул. Туркестан, 14', phone: '+7 (708) 835-34-41',
        email: 'hello@nexus.kz', hours: 'Круглосуточно, без выходных', metro: 'Левый берег · рядом с ТРЦ «Хан Шатыр»',
      },
      zones, pcs, users, sessions, bookings, products, orders, orderSeq, transactions,
      logs: logs.reverse(),
      messages: [
        { id: U.uid('m'), name: 'Гульнара', phone: '+7 (747) 555-12-34', text: 'Здравствуйте! Можно ли провести день рождения сына в bootcamp-комнате в субботу? Нас будет 5 человек.', date: now - 3 * HOUR, read: false },
        { id: U.uid('m'), name: 'Руслан', phone: '+7 (775) 777-88-99', text: 'Есть ли у вас корпоративные тарифы для команд? Интересует аренда на турнир.', date: now - 26 * HOUR, read: true },
      ],
      promos: [
        { id: U.uid('pr'), code: 'WELCOME', type: 'fixed', value: 500, minAmount: 1500, once: true, active: true },
        { id: U.uid('pr'), code: 'NEXUS20', type: 'percent', value: 20, minAmount: 5000, once: true, active: true },
        { id: U.uid('pr'), code: 'NIGHT10', type: 'percent', value: 10, minAmount: 3000, once: false, active: true },
      ],
      shift: { open: true, openedAt: now - 6 * HOUR, openedBy: 'Жаник', cashStart: 30000 },
      shifts: [],
    };
  }

  /* =====================================================================
   *  Хранилище
   * ===================================================================== */
  function load() {
    try { data = JSON.parse(localStorage.getItem(KEY)); } catch (e) { data = null; }
    if (!data || data.version !== VERSION) { data = seed(); save(); }
    return data;
  }
  function save() {
    try { localStorage.setItem(KEY, JSON.stringify(data)); } catch (e) {
      U.toast('Не удалось сохранить данные: хранилище браузера переполнено', 'error');
    }
  }
  function init() { if (!data) load(); tick(); return data; }
  function get() { return data; }
  function onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }
  window.addEventListener('storage', (e) => {
    if (e.key === KEY && e.newValue) {
      try { data = JSON.parse(e.newValue); listeners.forEach((fn) => fn()); } catch (err) { /* ignore */ }
    }
    if (e.key === AUTH_KEY) listeners.forEach((fn) => fn('auth'));
  });

  /* =====================================================================
   *  Справочники и выборки
   * ===================================================================== */
  const getZone = (id) => data.zones.find((z) => z.id === id);
  const getPc = (id) => data.pcs.find((p) => p.id === id);
  const getUser = (id) => data.users.find((u) => u.id === id);
  const getProduct = (id) => data.products.find((p) => p.id === id);
  const getBooking = (id) => data.bookings.find((b) => b.id === id);
  const getSession = (id) => data.sessions.find((s) => s.id === id);
  const sessionOf = (pc) => (pc && pc.sessionId ? getSession(pc.sessionId) : null);
  const clients = () => data.users.filter((u) => u.role === 'client' && !u.deleted);
  const findClient = (q) => {
    const s = String(q || '').trim().toLowerCase();
    if (!s) return null;
    return clients().find((u) => u.login.toLowerCase() === s || u.phone === q.trim() || u.email.toLowerCase() === s)
      || clients().find((u) => u.name.toLowerCase() === s) || null;
  };
  const activeSessionOfUser = (userId) => data.sessions.find((s) => s.status === 'active' && s.userId === userId) || null;

  function pcState(pc, now = Date.now()) {
    if (pc.status === 'maintenance') return { status: 'maintenance', label: 'Обслуживание' };
    const session = sessionOf(pc);
    if (session) return { status: 'busy', label: 'Занят', session };
    const booking = data.bookings
      .filter((b) => b.pcId === pc.id && b.status === 'upcoming' && b.end > now)
      .sort((a, b) => a.start - b.start)[0];
    if (booking && booking.start - now <= HOUR) return { status: 'reserved', label: 'Забронирован', booking };
    return { status: 'free', label: 'Свободен', nextBooking: booking || null };
  }

  function calcPrice({ zoneId, hours = 1, night = false, user = null }) {
    const z = getZone(zoneId);
    if (!z) return null;
    return priceFor(z, night ? 10 : hours, night, user ? levelOf(user).discount : 0);
  }

  function checkAvailability(pcId, start, end, { ignoreSessionId = null, ignoreBookingId = null } = {}) {
    const pc = getPc(pcId);
    if (!pc) return 'Компьютер не найден';
    if (pc.status === 'maintenance') return `ПК #${pc.num} находится на обслуживании`;
    const s = sessionOf(pc);
    if (s && s.id !== ignoreSessionId && start < s.end) return `ПК #${pc.num} занят до ${U.fmtTime(s.end)}`;
    const b = data.bookings.find((x) => x.pcId === pcId && x.id !== ignoreBookingId && x.status === 'upcoming' && start < x.end && end > x.start);
    if (b) return `ПК #${pc.num} забронирован ${U.relDay(b.start).toLowerCase()} с ${U.fmtTime(b.start)} до ${U.fmtTime(b.end)}`;
    return '';
  }

  /* =====================================================================
   *  Журнал, транзакции, деньги
   * ===================================================================== */
  function actorName() { const u = currentUser(); return u ? u.name : 'Система'; }
  function addLog(action, actor = actorName()) {
    data.logs.unshift({ id: U.uid('l'), date: Date.now(), actor, action });
    if (data.logs.length > 800) data.logs.length = 800;
  }
  function addTx(o) {
    const t = { id: U.uid('t'), userId: null, method: 'cash', bonus: 0, date: Date.now(), actor: actorName(), ...o };
    data.transactions.push(t);
    return t;
  }
  function charge(user, amount, type, desc) {
    if (user.blocked) throw new Error('Аккаунт клиента заблокирован');
    if (user.balance < amount) throw new Error(`Недостаточно средств: на балансе ${U.money(user.balance)}, требуется ${U.money(amount)}`);
    user.balance -= amount;
    user.totalSpent += amount;
    const bonus = Math.floor(amount * BONUS_RATE);
    user.bonus += bonus;
    return addTx({ userId: user.id, type, amount: -amount, method: 'balance', desc, bonus });
  }
  function refundUser(user, amount, desc) {
    user.balance += amount;
    user.totalSpent = Math.max(0, user.totalSpent - amount);
    user.bonus = Math.max(0, user.bonus - Math.floor(amount * BONUS_RATE));
    return addTx({ userId: user.id, type: 'refund', amount, method: 'balance', desc });
  }
  const revenueOf = (t) => (REVENUE_TYPES.includes(t.type) ? -t.amount : 0);

  /* =====================================================================
   *  Автоматика: окончание сеансов, старт по брони, неявки
   * ===================================================================== */
  function tick() {
    if (!data) return [];
    const now = Date.now();
    const events = [];
    data.pcs.forEach((pc) => {
      if (!pc.sessionId) return;
      const s = getSession(pc.sessionId);
      if (!s || s.end <= now) {
        if (s) {
          s.status = 'done';
          if (s.bookingId) { const b = getBooking(s.bookingId); if (b) b.status = 'done'; }
          events.push({ type: 'ended', pc, session: s });
        }
        pc.sessionId = null;
        addLog(`Сеанс на ПК #${pc.num} завершён по истечении времени`, 'Система');
      }
    });
    data.bookings.forEach((b) => {
      if (b.status === 'upcoming' && b.start <= now) {
        if (b.end <= now || now - b.start > 30 * MIN) {
          b.status = 'missed';
          addLog(`Бронь ПК #${b.pcNum} (${b.clientName}) — неявка, бронь снята`, 'Система');
          events.push({ type: 'missed', booking: b });
          return;
        }
        const pc = getPc(b.pcId);
        if (pc && !pc.sessionId && pc.status !== 'maintenance') {
          const s = { id: U.uid('s'), pcId: pc.id, pcNum: pc.num, zoneId: pc.zoneId, userId: b.userId, clientName: b.clientName, start: now, end: b.end, hours: b.hours, price: b.price, method: 'booking', status: 'active', bookingId: b.id };
          data.sessions.push(s);
          pc.sessionId = s.id;
          b.status = 'active';
          addLog(`Сеанс по брони запущен на ПК #${pc.num} для ${b.clientName}`, 'Система');
          events.push({ type: 'started', pc, session: s });
        }
      } else if (b.status === 'active' && b.end <= now) {
        b.status = 'done';
      }
    });
    if (events.length) save();
    return events;
  }

  /* =====================================================================
   *  Авторизация
   * ===================================================================== */
  function failState() {
    try { return JSON.parse(sessionStorage.getItem(FAIL_KEY)) || { count: 0, until: 0 }; } catch (e) { return { count: 0, until: 0 }; }
  }
  function login(identity, password, remember = false) {
    const fs = failState();
    if (fs.until > Date.now()) {
      throw new Error(`Слишком много попыток. Повторите через ${Math.ceil((fs.until - Date.now()) / 1000)} сек.`);
    }
    const id = String(identity || '').trim().toLowerCase();
    const u = data.users.find((x) => x.login.toLowerCase() === id || x.email.toLowerCase() === id || x.phone === String(identity).trim());
    if (!u || u.passHash !== U.hash(`${u.salt}:${password}`)) {
      fs.count += 1;
      if (fs.count >= MAX_FAILS) { fs.until = Date.now() + 60000; fs.count = 0; }
      sessionStorage.setItem(FAIL_KEY, JSON.stringify(fs));
      const left = MAX_FAILS - fs.count;
      throw new Error(fs.until > Date.now() ? 'Вход временно заблокирован на 60 секунд' : `Неверный логин или пароль. Осталось попыток: ${left}`);
    }
    if (u.blocked) throw new Error('Аккаунт заблокирован. Обратитесь к администратору клуба.');
    sessionStorage.removeItem(FAIL_KEY);
    const sess = { userId: u.id, exp: Date.now() + (remember ? 30 * DAY : 12 * HOUR) };
    localStorage.removeItem(AUTH_KEY); sessionStorage.removeItem(AUTH_KEY);
    (remember ? localStorage : sessionStorage).setItem(AUTH_KEY, JSON.stringify(sess));
    u.lastLogin = Date.now();
    addLog(`Вход в систему (${u.role === 'admin' ? 'администратор' : 'клиент'})`, u.name);
    save();
    return u;
  }
  function currentUser() {
    if (!data) load();
    let sess = null;
    try { sess = JSON.parse(sessionStorage.getItem(AUTH_KEY) || localStorage.getItem(AUTH_KEY)); } catch (e) { sess = null; }
    if (!sess || sess.exp < Date.now()) return null;
    const u = getUser(sess.userId);
    if (!u || u.blocked) return null;
    return u;
  }
  function logout() {
    const u = currentUser();
    if (u) { addLog('Выход из системы', u.name); save(); }
    localStorage.removeItem(AUTH_KEY); sessionStorage.removeItem(AUTH_KEY);
  }
  function guard(role) {
    const u = currentUser();
    if (!u) { sessionStorage.setItem('nexus_next', location.hash); location.hash = '#/login'; return null; }
    if (role && u.role !== role) { location.hash = u.role === 'admin' ? '#/admin' : '#/cabinet'; return null; }
    return u;
  }
  function assertUnique({ login: lg, phone, email }, exceptId = null) {
    const others = data.users.filter((u) => u.id !== exceptId);
    if (lg && others.some((u) => u.login.toLowerCase() === lg.toLowerCase())) throw new Error('Этот логин уже занят');
    if (phone && others.some((u) => u.phone === phone)) throw new Error('Этот номер телефона уже зарегистрирован');
    if (email && others.some((u) => u.email && u.email.toLowerCase() === email.toLowerCase())) throw new Error('Этот e-mail уже зарегистрирован');
  }
  function register({ login: lg, name, phone, email, password }) {
    assertUnique({ login: lg, phone, email });
    const u = makeUser({ login: lg, name: name.trim(), phone, email: email.trim(), password, bonus: 500 });
    data.users.push(u);
    addLog(`Регистрация нового клиента: ${u.name} (${u.login})`, u.name);
    save();
    return u;
  }
  function requestReset(identity) {
    const id = String(identity || '').trim().toLowerCase();
    const u = data.users.find((x) => x.login.toLowerCase() === id || x.phone === String(identity).trim() || x.email.toLowerCase() === id);
    if (!u) throw new Error('Пользователь с такими данными не найден');
    const code = String(rnd(1000, 9999));
    sessionStorage.setItem('nexus_reset', JSON.stringify({ userId: u.id, code, exp: Date.now() + 5 * MIN }));
    return { phone: u.phone, code };
  }
  function confirmReset(code, password) {
    let r = null;
    try { r = JSON.parse(sessionStorage.getItem('nexus_reset')); } catch (e) { r = null; }
    if (!r || r.exp < Date.now()) throw new Error('Код истёк, запросите новый');
    if (r.code !== String(code).trim()) throw new Error('Неверный код подтверждения');
    const u = getUser(r.userId);
    u.salt = Math.random().toString(36).slice(2, 12);
    u.passHash = U.hash(`${u.salt}:${password}`);
    sessionStorage.removeItem('nexus_reset');
    addLog('Пароль восстановлен через SMS-код', u.name);
    save();
    return u;
  }

  /* =====================================================================
   *  Профиль клиента
   * ===================================================================== */
  const PROFILE_LABELS = { name: 'имя', nick: 'никнейм', login: 'логин', phone: 'телефон', email: 'e-mail', birth: 'дата рождения', city: 'город', game: 'любимая игра', about: 'о себе' };
  function updateProfile(userId, p) {
    const u = getUser(userId);
    const next = {
      name: String(p.name ?? u.name).trim(), nick: String(p.nick ?? u.nick ?? '').trim(), login: String(p.login ?? u.login).trim(),
      phone: p.phone ?? u.phone, email: String(p.email ?? u.email).trim(), birth: p.birth ?? u.birth ?? '',
      city: p.city ?? u.city ?? '', game: String(p.game ?? u.game ?? '').trim(), about: String(p.about ?? u.about ?? '').trim().slice(0, 200),
    };
    if (!U.V.name(next.name)) throw new Error('Имя: 2–40 букв');
    if (!U.V.login(next.login)) throw new Error('Логин: 3–20 символов, латиница, цифры, _');
    if (!U.V.phone(next.phone)) throw new Error('Некорректный телефон');
    if (!U.V.email(next.email)) throw new Error('Некорректный e-mail');
    if (next.nick && !/^[\wа-яА-ЯёЁ.\-]{2,20}$/.test(next.nick)) throw new Error('Никнейм: 2–20 символов без пробелов');
    assertUnique({ login: next.login, phone: next.phone, email: next.email }, userId);
    const changed = Object.keys(next).filter((k) => (u[k] || '') !== next[k]);
    if (!changed.length) return [];
    Object.assign(u, next);
    data.sessions.forEach((s) => { if (s.userId === u.id && s.status === 'active') s.clientName = u.name; });
    data.bookings.forEach((b) => { if (b.userId === u.id && b.status === 'upcoming') b.clientName = u.name; });
    addLog(`Обновлён профиль: ${changed.map((k) => PROFILE_LABELS[k]).join(', ')}`, u.name);
    save();
    return changed;
  }
  function setAvatar(userId, dataUrl) {
    const u = getUser(userId);
    if (dataUrl && !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(dataUrl)) throw new Error('Неподдерживаемый формат изображения');
    if (dataUrl && dataUrl.length > 400000) throw new Error('Изображение слишком большое');
    u.avatar = dataUrl || null;
    addLog(dataUrl ? 'Загружено новое фото профиля' : 'Фото профиля удалено', u.name);
    save();
  }
  function deleteAccount(userId, password) {
    const u = getUser(userId);
    if (u.role !== 'client') throw new Error('Аккаунт администратора удалить нельзя');
    if (u.passHash !== U.hash(`${u.salt}:${password}`)) throw new Error('Неверный пароль');
    if (activeSessionOfUser(userId)) throw new Error('Сначала завершите текущий игровой сеанс');
    if (data.bookings.some((b) => b.userId === userId && b.status === 'upcoming')) throw new Error('Сначала отмените активные бронирования');
    const oldName = u.name;
    Object.assign(u, { deleted: true, blocked: true, name: 'Удалённый пользователь', nick: '', login: `deleted_${u.id.slice(-6)}`, phone: '', email: '', avatar: null, about: '', birth: '', city: '', game: '' });
    addLog(`Клиент ${oldName} удалил аккаунт`, oldName);
    save();
  }
  function changePassword(userId, oldPass, newPass) {
    const u = getUser(userId);
    if (u.passHash !== U.hash(`${u.salt}:${oldPass}`)) throw new Error('Текущий пароль указан неверно');
    if (oldPass === newPass) throw new Error('Новый пароль должен отличаться от текущего');
    u.salt = Math.random().toString(36).slice(2, 12);
    u.passHash = U.hash(`${u.salt}:${newPass}`);
    addLog('Изменён пароль', u.name);
    save();
  }
  function setNotify(userId, key, val) { const u = getUser(userId); u.notify[key] = !!val; save(); }

  /* =====================================================================
   *  Баланс, промокоды, бонусы
   * ===================================================================== */
  function checkPromo(user, code, amount) {
    const c = String(code || '').trim().toUpperCase();
    const p = data.promos.find((x) => x.code === c);
    if (!p || !p.active) throw new Error('Промокод не найден или не активен');
    if (p.once && user.promoUsed.includes(p.code)) throw new Error('Вы уже использовали этот промокод');
    if (amount < p.minAmount) throw new Error(`Промокод действует при пополнении от ${U.money(p.minAmount)}`);
    const bonus = p.type === 'percent' ? Math.round((amount * p.value) / 100) : p.value;
    return { promo: p, bonus };
  }
  function topUp(userId, amount, method, promoCode = '') {
    const u = getUser(userId);
    amount = Math.round(Number(amount));
    if (!u) throw new Error('Клиент не найден');
    if (!Number.isFinite(amount) || amount < 500 || amount > 200000) throw new Error('Сумма пополнения — от 500 до 200 000 ₸');
    let extra = 0; let promo = null;
    if (promoCode) { const r = checkPromo(u, promoCode, amount); extra = r.bonus; promo = r.promo; }
    u.balance += amount + extra;
    addTx({ userId: u.id, type: 'topup', amount, method, desc: `Пополнение баланса · ${METHODS[method] || method}` });
    if (promo) {
      if (promo.once) u.promoUsed.push(promo.code);
      addTx({ userId: u.id, type: 'promo', amount: extra, method: 'promo', desc: `Промокод ${promo.code}` });
    }
    addLog(`Пополнение баланса ${u.name}: ${U.money(amount)}${extra ? ` + ${U.money(extra)} по промокоду` : ''} (${METHODS[method] || method})`);
    save();
    return { amount, extra, balance: u.balance };
  }
  function convertBonus(userId, points) {
    const u = getUser(userId);
    points = Math.floor(Number(points));
    if (!points || points < 500) throw new Error('Минимум для обмена — 500 бонусов');
    if (points > u.bonus) throw new Error('Недостаточно бонусов');
    u.bonus -= points; u.balance += points;
    addTx({ userId: u.id, type: 'bonus', amount: points, method: 'bonus', desc: `Обмен ${points} бонусов на баланс` });
    addLog(`Обмен ${points} бонусов на баланс`, u.name);
    save();
  }
  function adjustBalance(userId, amount, reason) {
    const u = getUser(userId);
    amount = Math.round(Number(amount));
    if (!amount) throw new Error('Укажите сумму корректировки');
    if (u.balance + amount < 0) throw new Error('Баланс не может стать отрицательным');
    u.balance += amount;
    addTx({ userId: u.id, type: 'correction', amount, method: 'admin', desc: `Корректировка: ${reason || 'без комментария'}` });
    addLog(`Корректировка баланса ${u.name}: ${amount > 0 ? '+' : ''}${U.money(amount)} (${reason || '—'})`);
    save();
  }

  /* =====================================================================
   *  Бронирования
   * ===================================================================== */
  function createBooking({ userId, pcId, start, hours, night = false, byAdmin = false }) {
    const user = getUser(userId);
    const pc = getPc(pcId);
    if (!user) throw new Error('Выберите клиента');
    if (user.blocked) throw new Error('Аккаунт клиента заблокирован');
    if (!pc) throw new Error('Выберите компьютер');
    const now = Date.now();
    if (night) { const d = new Date(start); d.setHours(22, 0, 0, 0); start = d.getTime(); hours = 10; }
    hours = Number(hours);
    if (!Number.isInteger(hours) || hours < 1 || hours > 12) throw new Error('Длительность — от 1 до 12 часов');
    if (!Number.isFinite(start)) throw new Error('Укажите дату и время');
    if (start < now - 5 * MIN) throw new Error('Нельзя забронировать на прошедшее время');
    if (start > now + 14 * DAY) throw new Error('Бронирование доступно не более чем на 14 дней вперёд');
    const end = start + hours * HOUR;
    const err = checkAvailability(pcId, start, end);
    if (err) throw new Error(err);
    const mine = data.bookings.filter((b) => b.userId === userId && b.status === 'upcoming');
    if (mine.length >= MAX_ACTIVE_BOOKINGS) throw new Error(`Не более ${MAX_ACTIVE_BOOKINGS} активных броней одновременно`);
    if (mine.some((b) => start < b.end && end > b.start)) throw new Error('У вас уже есть бронь на это время');
    const price = calcPrice({ zoneId: pc.zoneId, hours, night, user });
    charge(user, price.total, 'booking', `Бронь ПК #${pc.num} на ${U.fmtDateTime(start)}`);
    const b = { id: U.uid('b'), userId, clientName: user.name, pcId, pcNum: pc.num, zoneId: pc.zoneId, start, end, hours, night, price: price.total, status: 'upcoming', createdAt: now, createdBy: byAdmin ? 'admin' : 'client', refund: 0 };
    data.bookings.push(b);
    addLog(`Создана бронь ПК #${pc.num} на ${U.fmtDateTime(start)} (${U.hoursLabel(hours)}) для ${user.name}`);
    save();
    tick();
    return b;
  }
  function cancelBooking(id, { byAdmin = false } = {}) {
    const b = getBooking(id);
    if (!b || b.status !== 'upcoming') throw new Error('Эту бронь нельзя отменить');
    const user = getUser(b.userId);
    const full = byAdmin || b.start - Date.now() >= HOUR;
    const refund = full ? b.price : Math.round(b.price * 0.5);
    b.status = 'cancelled'; b.refund = refund;
    if (user && refund) refundUser(user, refund, `Возврат за бронь ПК #${b.pcNum}${full ? '' : ' (50%, менее часа до начала)'}`);
    addLog(`Отменена бронь ПК #${b.pcNum} (${b.clientName}). Возврат: ${U.money(refund)}`);
    save();
    return refund;
  }

  /* =====================================================================
   *  Сеансы (управление ПК)
   * ===================================================================== */
  function nightEnd(now = Date.now()) {
    const d = new Date(now);
    if (d.getHours() >= 8) d.setDate(d.getDate() + 1);
    d.setHours(8, 0, 0, 0);
    return d.getTime();
  }
  const nightAvailable = (now = Date.now()) => { const h = new Date(now).getHours(); return h >= 21 || h < 5; };

  function startSession({ pcId, userId = null, guestName = '', hours = 1, night = false, method = 'cash' }) {
    const pc = getPc(pcId);
    if (!pc) throw new Error('ПК не найден');
    if (pc.sessionId) throw new Error(`ПК #${pc.num} уже занят`);
    if (pc.status === 'maintenance') throw new Error(`ПК #${pc.num} на обслуживании`);
    const now = Date.now();
    let end;
    if (night) {
      if (!nightAvailable(now)) throw new Error('Ночной пакет доступен с 21:00 до 05:00');
      end = nightEnd(now);
    } else {
      hours = Number(hours);
      if (!Number.isInteger(hours) || hours < 1 || hours > 12) throw new Error('Длительность — от 1 до 12 часов');
      end = now + hours * HOUR;
    }
    const err = checkAvailability(pcId, now, end);
    if (err) throw new Error(err);
    let user = null;
    if (userId) {
      user = getUser(userId);
      if (!user) throw new Error('Клиент не найден');
      if (activeSessionOfUser(user.id)) throw new Error(`У клиента ${user.name} уже есть активный сеанс`);
    }
    const price = calcPrice({ zoneId: pc.zoneId, hours, night, user });
    const z = getZone(pc.zoneId);
    const desc = `Сеанс ПК #${pc.num} · ${z.name} · ${night ? 'Ночной пакет' : U.hoursLabel(hours)}`;
    if (user) charge(user, price.total, 'session', desc);
    else addTx({ type: 'session', amount: -price.total, method, desc });
    const s = {
      id: U.uid('s'), pcId, pcNum: pc.num, zoneId: pc.zoneId, userId: user ? user.id : null,
      clientName: user ? user.name : (guestName.trim() ? `Гость (${guestName.trim()})` : 'Гость'),
      start: now, end, hours: night ? Math.round((end - now) / HOUR) : hours, price: price.total,
      method: user ? 'balance' : method, status: 'active', bookingId: null, night,
    };
    data.sessions.push(s);
    pc.sessionId = s.id;
    addLog(`Запущен сеанс ПК #${pc.num} для ${s.clientName} (${night ? 'ночь' : U.hoursLabel(hours)}, ${U.money(price.total)})`);
    save();
    return s;
  }
  function extendSession(pcId, hours, method = 'cash') {
    const pc = getPc(pcId);
    const s = sessionOf(pc);
    if (!s) throw new Error('На этом ПК нет активного сеанса');
    hours = Number(hours);
    if (!Number.isInteger(hours) || hours < 1 || hours > 6) throw new Error('Продление — от 1 до 6 часов');
    const newEnd = s.end + hours * HOUR;
    const err = checkAvailability(pcId, s.end, newEnd, { ignoreSessionId: s.id });
    if (err) throw new Error(`Продление невозможно: ${err}`);
    const user = s.userId ? getUser(s.userId) : null;
    const price = calcPrice({ zoneId: pc.zoneId, hours, user });
    const desc = `Продление ПК #${pc.num} на ${U.hoursLabel(hours)}`;
    if (user) charge(user, price.total, 'session', desc);
    else addTx({ type: 'session', amount: -price.total, method, desc });
    s.end = newEnd; s.hours += hours; s.price += price.total;
    if (s.bookingId) { const b = getBooking(s.bookingId); if (b) b.end = newEnd; }
    addLog(`Сеанс ПК #${pc.num} (${s.clientName}) продлён на ${U.hoursLabel(hours)}`);
    save();
    return price.total;
  }
  function refundEstimate(s, now = Date.now()) {
    const left = s.end - now;
    if (left < 10 * MIN) return 0;
    return Math.floor(((s.price * left) / (s.end - s.start)) / 10) * 10;
  }
  function stopSession(pcId, { refund = true } = {}) {
    const pc = getPc(pcId);
    const s = sessionOf(pc);
    if (!s) throw new Error('На этом ПК нет активного сеанса');
    const now = Date.now();
    const amount = refund ? refundEstimate(s, now) : 0;
    if (amount > 0) {
      const user = s.userId ? getUser(s.userId) : null;
      if (user) refundUser(user, amount, `Возврат за неиспользованное время ПК #${pc.num}`);
      else addTx({ type: 'refund', amount, method: s.method === 'terminal' ? 'terminal' : 'cash', desc: `Возврат гостю за неиспользованное время ПК #${pc.num}` });
    }
    s.end = now; s.status = 'done'; s.stoppedEarly = true;
    if (s.bookingId) { const b = getBooking(s.bookingId); if (b) b.status = 'done'; }
    pc.sessionId = null;
    addLog(`Сеанс ПК #${pc.num} (${s.clientName}) завершён досрочно${amount ? `, возврат ${U.money(amount)}` : ''}`);
    save();
    return amount;
  }
  function moveSession(fromPcId, toPcId) {
    const from = getPc(fromPcId); const to = getPc(toPcId);
    const s = sessionOf(from);
    if (!s) throw new Error('Нет активного сеанса');
    if (!to || to.id === from.id) throw new Error('Выберите другой ПК');
    if (to.zoneId !== from.zoneId) throw new Error('Пересадка возможна только в пределах одной зоны');
    const err = checkAvailability(to.id, Date.now(), s.end);
    if (err) throw new Error(err);
    from.sessionId = null; to.sessionId = s.id;
    s.pcId = to.id; s.pcNum = to.num;
    addLog(`${s.clientName} пересажен с ПК #${from.num} на ПК #${to.num}`);
    save();
  }
  function setMaintenance(pcId, on, note = '') {
    const pc = getPc(pcId);
    if (on && pc.sessionId) throw new Error('Сначала завершите активный сеанс');
    pc.status = on ? 'maintenance' : 'ok';
    pc.note = on ? note : '';
    addLog(on ? `ПК #${pc.num} переведён на обслуживание: ${note || 'без комментария'}` : `ПК #${pc.num} возвращён в работу`);
    save();
  }
  function remoteCommand(pcId, cmd) {
    const pc = getPc(pcId);
    const names = { reboot: 'Перезагрузка', lock: 'Блокировка экрана', shutdown: 'Выключение', message: 'Сообщение' };
    addLog(`Удалённая команда «${names[cmd] || cmd}» отправлена на ПК #${pc.num}`);
    save();
  }

  /* =====================================================================
   *  Бар и склад
   * ===================================================================== */
  function createOrder({ userId = null, items, pcNum = null, method = 'balance', byAdmin = false }) {
    if (!items || !items.length) throw new Error('Корзина пуста');
    const lines = items.map(({ productId, qty }) => {
      const p = getProduct(productId);
      qty = Math.floor(Number(qty));
      if (!p) throw new Error('Товар не найден');
      if (!qty || qty < 1) throw new Error('Неверное количество');
      if (p.stock < qty) throw new Error(`«${p.name}»: в наличии только ${p.stock} шт.`);
      return { productId, name: p.name, price: p.price, qty };
    });
    const total = lines.reduce((a, l) => a + l.price * l.qty, 0);
    const user = userId ? getUser(userId) : null;
    const num = ++data.orderSeq;
    if (user && method === 'balance') charge(user, total, 'shop', `Заказ бара №${num}`);
    else addTx({ userId: user ? user.id : null, type: 'shop', amount: -total, method, desc: `Продажа бара №${num}` });
    lines.forEach((l) => { getProduct(l.productId).stock -= l.qty; });
    const o = { id: U.uid('o'), num, userId: user ? user.id : null, clientName: user ? user.name : 'Гость', pcNum, items: lines, total, status: byAdmin ? 'done' : 'new', method, date: Date.now() };
    data.orders.push(o);
    addLog(`${byAdmin ? 'Продажа' : 'Заказ'} бара №${num} на ${U.money(total)}${pcNum ? ` (к ПК #${pcNum})` : ''}`);
    save();
    return o;
  }
  function setOrderStatus(id, status) {
    const o = data.orders.find((x) => x.id === id);
    if (!o || o.status !== 'new') throw new Error('Заказ уже обработан');
    o.status = status;
    if (status === 'cancelled') {
      o.items.forEach((l) => { const p = getProduct(l.productId); if (p) p.stock += l.qty; });
      const user = o.userId ? getUser(o.userId) : null;
      if (user && o.method === 'balance') refundUser(user, o.total, `Возврат за отменённый заказ №${o.num}`);
      else addTx({ type: 'refund', amount: o.total, method: o.method, desc: `Возврат за заказ №${o.num}` });
    }
    addLog(`Заказ №${o.num} ${status === 'done' ? 'выдан' : 'отменён'}`);
    save();
  }
  function saveProduct(p) {
    if (!U.V.required(p.name)) throw new Error('Укажите название');
    if (!(p.price > 0)) throw new Error('Цена должна быть больше нуля');
    if (!(p.stock >= 0)) throw new Error('Остаток не может быть отрицательным');
    if (p.id) { Object.assign(getProduct(p.id), p); addLog(`Изменён товар «${p.name}»`); }
    else { p.id = U.uid('p'); data.products.push(p); addLog(`Добавлен товар «${p.name}»`); }
    save();
  }
  function deleteProduct(id) {
    const p = getProduct(id);
    data.products = data.products.filter((x) => x.id !== id);
    addLog(`Удалён товар «${p.name}»`);
    save();
  }
  function restock(id, qty) {
    const p = getProduct(id);
    qty = Math.floor(Number(qty));
    if (!qty || qty < 1) throw new Error('Укажите количество');
    p.stock += qty;
    addLog(`Склад: поступление «${p.name}» +${qty} шт.`);
    save();
  }

  /* =====================================================================
   *  Администрирование клиентов, тарифов, настроек
   * ===================================================================== */
  function adminCreateClient({ login: lg, name, phone, email, password }) {
    assertUnique({ login: lg, phone, email });
    const u = makeUser({ login: lg, name: name.trim(), phone, email: (email || '').trim(), password });
    data.users.push(u);
    addLog(`Администратор создал клиента ${u.name} (${u.login})`);
    save();
    return u;
  }
  function adminUpdateClient(id, { name, phone, email, note, nick = '', birth = '', city = '', game = '' }) {
    const u = getUser(id);
    assertUnique({ phone, email }, id);
    if (nick && !/^[\wа-яА-ЯёЁ.\-]{2,20}$/.test(nick.trim())) throw new Error('Никнейм: 2–20 символов без пробелов');
    Object.assign(u, { name: name.trim(), phone, email: (email || '').trim(), note: note || '', nick: nick.trim(), birth, city, game: game.trim() });
    addLog(`Изменены данные клиента ${u.name}`);
    save();
  }
  function setBlocked(id, blocked) {
    const u = getUser(id);
    if (blocked && activeSessionOfUser(id)) throw new Error('У клиента идёт сеанс — сначала завершите его');
    u.blocked = blocked;
    addLog(`Клиент ${u.name} ${blocked ? 'заблокирован' : 'разблокирован'}`);
    save();
  }
  function resetPassword(id) {
    const u = getUser(id);
    const temp = `nx${rnd(1000, 9999)}${String.fromCharCode(rnd(97, 122))}`;
    u.salt = Math.random().toString(36).slice(2, 12);
    u.passHash = U.hash(`${u.salt}:${temp}`);
    addLog(`Сброшен пароль клиента ${u.name}`);
    save();
    return temp;
  }
  function updateZone(id, { price, nightPrice, desc }) {
    const z = getZone(id);
    price = Math.round(Number(price)); nightPrice = Math.round(Number(nightPrice));
    if (!(price >= 10) || !(nightPrice >= 10)) throw new Error('Некорректная цена');
    Object.assign(z, { price, nightPrice, desc });
    addLog(`Изменён тариф зоны ${z.name}: ${price} ₸/ч, ночь ${nightPrice} ₸`);
    save();
  }
  function savePromo(p) {
    p.code = String(p.code || '').trim().toUpperCase();
    if (!/^[A-Z0-9]{3,16}$/.test(p.code)) throw new Error('Код: 3–16 латинских букв или цифр');
    if (!(p.value > 0)) throw new Error('Укажите размер бонуса');
    if (p.type === 'percent' && p.value > 100) throw new Error('Процент не может быть больше 100');
    if (data.promos.some((x) => x.code === p.code && x.id !== p.id)) throw new Error('Такой промокод уже существует');
    if (p.id) Object.assign(data.promos.find((x) => x.id === p.id), p);
    else { p.id = U.uid('pr'); data.promos.push(p); }
    addLog(`Сохранён промокод ${p.code}`);
    save();
  }
  function deletePromo(id) { data.promos = data.promos.filter((p) => p.id !== id); addLog('Удалён промокод'); save(); }
  function togglePromo(id) { const p = data.promos.find((x) => x.id === id); p.active = !p.active; addLog(`Промокод ${p.code} ${p.active ? 'включён' : 'выключен'}`); save(); }
  function updateSettings(s) { Object.assign(data.settings, s); addLog('Изменены настройки клуба'); save(); }
  function addMessage({ name, phone, text }) {
    data.messages.unshift({ id: U.uid('m'), name: name.trim(), phone, text: text.trim(), date: Date.now(), read: false });
    save();
  }
  function markMessage(id, read = true) { const m = data.messages.find((x) => x.id === id); if (m) { m.read = read; save(); } }
  function deleteMessage(id) { data.messages = data.messages.filter((x) => x.id !== id); save(); }
  function clearLogs() { data.logs = []; addLog('Журнал очищен'); save(); }

  /* =====================================================================
   *  Смены и отчёты
   * ===================================================================== */
  function report(from, to = Date.now()) {
    const list = data.transactions.filter((t) => t.date >= from && t.date < to);
    const r = {
      from, to, revenue: 0, count: list.length, byType: { session: 0, booking: 0, shop: 0, refund: 0 },
      topups: 0, promo: 0, byMethod: {}, cashIn: 0, cashOut: 0,
    };
    list.forEach((t) => {
      if (REVENUE_TYPES.includes(t.type)) { r.revenue += revenueOf(t); r.byType[t.type] += revenueOf(t); }
      if (t.type === 'topup') r.topups += t.amount;
      if (t.type === 'promo') r.promo += t.amount;
      const money = ['topup', 'session', 'shop', 'refund', 'booking'].includes(t.type) && t.method !== 'balance';
      if (money) {
        const v = t.type === 'topup' ? t.amount : revenueOf(t);
        r.byMethod[t.method] = (r.byMethod[t.method] || 0) + v;
        if (t.method === 'cash') { if (v >= 0) r.cashIn += v; else r.cashOut -= v; }
      }
    });
    return r;
  }
  function openShift(cashStart) {
    if (data.shift.open) throw new Error('Смена уже открыта');
    cashStart = Math.round(Number(cashStart));
    if (!(cashStart >= 0)) throw new Error('Укажите сумму в кассе');
    data.shift = { open: true, openedAt: Date.now(), openedBy: actorName(), cashStart };
    addLog(`Открыта смена. Касса на начало: ${U.money(cashStart)}`);
    save();
  }
  function closeShift(cashActual) {
    if (!data.shift.open) throw new Error('Смена не открыта');
    cashActual = Math.round(Number(cashActual));
    if (!(cashActual >= 0)) throw new Error('Укажите фактическую сумму в кассе');
    const r = report(data.shift.openedAt);
    const expected = data.shift.cashStart + r.cashIn - r.cashOut;
    const sh = { id: U.uid('sh'), ...data.shift, closedAt: Date.now(), closedBy: actorName(), revenue: r.revenue, topups: r.topups, expected, cashActual, diff: cashActual - expected };
    data.shifts.unshift(sh);
    data.shift = { open: false };
    addLog(`Закрыта смена. Выручка ${U.money(r.revenue)}, расхождение кассы ${U.money(sh.diff)}`);
    save();
    return sh;
  }

  /* =====================================================================
   *  Аналитика
   * ===================================================================== */
  const revenueBetween = (from, to) => data.transactions.reduce((a, t) => (t.date >= from && t.date < to ? a + revenueOf(t) : a), 0);
  function revenueByDay(days = 7) {
    const t0 = U.startOfDay(); const labels = []; const values = [];
    for (let i = days - 1; i >= 0; i--) {
      const from = t0 - i * DAY;
      labels.push(i === 0 ? 'Сегодня' : U.fmtShortDate(from));
      values.push(revenueBetween(from, from + DAY));
    }
    return { labels, values };
  }
  function loadByHour(days = 7) {
    const t0 = U.startOfDay(); const from = t0 - days * DAY;
    const buckets = Array(24).fill(0);
    data.sessions.forEach((s) => {
      const st = Math.max(s.start, from); const en = Math.min(s.end, t0);
      if (en <= st) return;
      const d = new Date(st); d.setMinutes(0, 0, 0);
      let t = d.getTime();
      while (t < en) {
        const next = t + HOUR;
        buckets[new Date(t).getHours()] += (Math.min(en, next) - Math.max(st, t)) / HOUR;
        t = next;
      }
    });
    const total = data.pcs.length * days;
    return { labels: buckets.map((_, h) => `${U.pad(h)}:00`), values: buckets.map((v) => Math.min(100, Math.round((v / total) * 100))) };
  }
  function zoneShare(days = 30) {
    const from = Date.now() - days * DAY;
    return data.zones.map((z) => ({
      label: z.name, color: z.color,
      value: data.sessions.filter((s) => s.zoneId === z.id && s.start >= from).reduce((a, s) => a + s.price, 0),
    }));
  }
  function kpis() {
    const now = Date.now(); const t0 = U.startOfDay(now);
    const busy = data.pcs.filter((p) => p.sessionId).length;
    const maint = data.pcs.filter((p) => p.status === 'maintenance').length;
    const todayRev = revenueBetween(t0, now + 1);
    const yRev = revenueBetween(t0 - DAY, now - DAY);
    const todaySessions = data.sessions.filter((s) => s.start >= t0).length;
    return {
      busy, maint, total: data.pcs.length, free: data.pcs.length - busy - maint,
      load: Math.round((busy / (data.pcs.length - maint || 1)) * 100),
      todayRev, yRev, delta: yRev ? Math.round(((todayRev - yRev) / yRev) * 100) : 0,
      todaySessions, avgCheck: todaySessions ? Math.round(todayRev / todaySessions) : 0,
      bookingsToday: data.bookings.filter((b) => ['upcoming', 'active'].includes(b.status) && b.start < t0 + DAY && b.end > now).length,
      newClients: clients().filter((u) => u.createdAt >= now - 7 * DAY).length,
      clients: clients().length,
      newOrders: data.orders.filter((o) => o.status === 'new').length,
      unread: data.messages.filter((m) => !m.read).length,
    };
  }

  /* =====================================================================
   *  Резервные копии
   * ===================================================================== */
  function exportJSON() { return JSON.stringify(data, null, 2); }
  function importJSON(text) {
    let obj;
    try { obj = JSON.parse(text); } catch (e) { throw new Error('Файл повреждён или не является JSON'); }
    const need = ['zones', 'pcs', 'users', 'sessions', 'bookings', 'products', 'transactions', 'settings'];
    if (!obj || obj.version !== VERSION || !need.every((k) => k in obj)) throw new Error('Файл не является резервной копией NEXUS этой версии');
    data = obj;
    addLog('Данные восстановлены из резервной копии');
    save();
  }
  function reset() { data = seed(); save(); }

  return {
    // константы
    MIN, HOUR, DAY, LEVELS, TX_TYPES, METHODS, BOOKING_STATUS, BONUS_RATE,
    // хранилище
    init, get, save, onChange, tick, reset, exportJSON, importJSON,
    // выборки
    getZone, getPc, getUser, getProduct, getBooking, getSession, sessionOf, clients, findClient, activeSessionOfUser,
    pcState, calcPrice, checkAvailability, levelOf, revenueOf, refundEstimate, nightAvailable, nightEnd,
    // авторизация и профиль
    login, logout, currentUser, guard, register, requestReset, confirmReset, updateProfile, changePassword, setNotify, setAvatar, deleteAccount,
    // деньги
    checkPromo, topUp, convertBonus, adjustBalance,
    // бронирования и сеансы
    createBooking, cancelBooking, startSession, extendSession, stopSession, moveSession, setMaintenance, remoteCommand,
    // бар
    createOrder, setOrderStatus, saveProduct, deleteProduct, restock,
    // администрирование
    adminCreateClient, adminUpdateClient, setBlocked, resetPassword, updateZone, savePromo, deletePromo, togglePromo,
    updateSettings, addMessage, markMessage, deleteMessage, clearLogs, addLog,
    // смены и аналитика
    report, openShift, closeShift, revenueByDay, loadByHour, zoneShare, kpis,
  };
})();


/**
 * NEXUS Control — лёгкая библиотека графиков на Canvas (без зависимостей).
 * Столбчатая диаграмма, линейный график, кольцевая диаграмма + всплывающие подсказки.
 */
const Charts = (() => {
  const MUTED = '#8a91a6';
  const GRID = 'rgba(255,255,255,0.06)';
  let tip = null;

  function setup(canvas) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(rect.width, 50); const h = Math.max(rect.height, 50);
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    ctx.font = '12px Inter, "Segoe UI", system-ui, sans-serif';
    return { ctx, w, h };
  }
  function niceMax(v) {
    if (v <= 0) return 1;
    const p = 10 ** Math.floor(Math.log10(v)); const n = v / p;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
  }
  function roundRect(ctx, x, y, w, h, r) {
    r = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y); ctx.quadraticCurveTo(x + w, y, x + w, y + r);
    ctx.lineTo(x + w, y + h); ctx.lineTo(x, y + h);
    ctx.lineTo(x, y + r); ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
  }
  function grid(ctx, w, h, pad, max, format) {
    ctx.strokeStyle = GRID; ctx.fillStyle = MUTED; ctx.lineWidth = 1;
    ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + ((h - pad.t - pad.b) * i) / 4;
      ctx.beginPath(); ctx.moveTo(pad.l, Math.round(y) + 0.5); ctx.lineTo(w - pad.r, Math.round(y) + 0.5); ctx.stroke();
      ctx.fillText(format(max - (max * i) / 4), pad.l - 8, y);
    }
  }
  function attachTooltip(canvas, points, format) {
    canvas._points = points;
    canvas._format = format;
    if (canvas._tipBound) return;
    canvas._tipBound = true;
    canvas.addEventListener('mousemove', (e) => {
      const rect = canvas.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const p = (canvas._points || []).find((pt) => x >= pt.x0 && x <= pt.x1);
      if (!p) { hideTip(); return; }
      if (!tip) { tip = document.createElement('div'); tip.className = 'chart-tip'; document.body.appendChild(tip); }
      tip.innerHTML = `<b>${U.esc(p.label)}</b><br>${U.esc(canvas._format(p.value))}`;
      tip.style.display = 'block';
      tip.style.left = `${e.clientX + 14}px`;
      tip.style.top = `${e.clientY - 10}px`;
    });
    canvas.addEventListener('mouseleave', hideTip);
  }
  function hideTip() { if (tip) tip.style.display = 'none'; }

  function bar(canvas, labels, values, { color = '#7c5cff', format = String } = {}) {
    const { ctx, w, h } = setup(canvas);
    const pad = { l: 64, r: 12, t: 14, b: 28 };
    const max = niceMax(Math.max(...values, 0) * 1.1);
    grid(ctx, w, h, pad, max, format);
    const cw = (w - pad.l - pad.r) / values.length;
    const bw = Math.min(38, cw * 0.62);
    const points = [];
    values.forEach((v, i) => {
      const x = pad.l + cw * i + (cw - bw) / 2;
      const bh = Math.max(2, ((h - pad.t - pad.b) * v) / max);
      const y = h - pad.b - bh;
      const g = ctx.createLinearGradient(0, y, 0, h - pad.b);
      g.addColorStop(0, color); g.addColorStop(1, `${color}30`);
      ctx.fillStyle = g;
      roundRect(ctx, x, y, bw, bh, 6); ctx.fill();
      ctx.fillStyle = i === values.length - 1 ? '#e7e9f0' : MUTED;
      ctx.textAlign = 'center'; ctx.textBaseline = 'alphabetic';
      ctx.fillText(labels[i], x + bw / 2, h - pad.b + 18);
      points.push({ x0: pad.l + cw * i, x1: pad.l + cw * (i + 1), label: labels[i], value: v });
    });
    attachTooltip(canvas, points, format);
  }

  function line(canvas, labels, values, { color = '#00e0b8', format = String, labelEvery = 3, max: fixedMax } = {}) {
    const { ctx, w, h } = setup(canvas);
    const pad = { l: 48, r: 12, t: 14, b: 28 };
    const max = fixedMax || niceMax(Math.max(...values, 0) * 1.1);
    grid(ctx, w, h, pad, max, format);
    const step = (w - pad.l - pad.r) / Math.max(1, values.length - 1);
    const pts = values.map((v, i) => [pad.l + step * i, h - pad.b - ((h - pad.t - pad.b) * v) / max]);
    // заливка
    const g = ctx.createLinearGradient(0, pad.t, 0, h - pad.b);
    g.addColorStop(0, `${color}55`); g.addColorStop(1, `${color}00`);
    ctx.beginPath();
    ctx.moveTo(pts[0][0], h - pad.b);
    pts.forEach(([x, y], i) => {
      if (i === 0) ctx.lineTo(x, y);
      else { const [px, py] = pts[i - 1]; const cx = (px + x) / 2; ctx.bezierCurveTo(cx, py, cx, y, x, y); }
    });
    ctx.lineTo(pts[pts.length - 1][0], h - pad.b); ctx.closePath();
    ctx.fillStyle = g; ctx.fill();
    // линия
    ctx.beginPath();
    pts.forEach(([x, y], i) => {
      if (i === 0) ctx.moveTo(x, y);
      else { const [px, py] = pts[i - 1]; const cx = (px + x) / 2; ctx.bezierCurveTo(cx, py, cx, y, x, y); }
    });
    ctx.strokeStyle = color; ctx.lineWidth = 2.5; ctx.stroke();
    // подписи
    ctx.fillStyle = MUTED; ctx.textAlign = 'center'; ctx.textBaseline = 'alphabetic';
    labels.forEach((l, i) => { if (i % labelEvery === 0) ctx.fillText(l, pts[i][0], h - pad.b + 18); });
    const points = pts.map(([x], i) => ({ x0: x - step / 2, x1: x + step / 2, label: labels[i], value: values[i] }));
    attachTooltip(canvas, points, format);
  }

  function donut(canvas, items, { centerTop = '', centerBottom = '' } = {}) {
    const { ctx, w, h } = setup(canvas);
    const total = items.reduce((a, i) => a + i.value, 0) || 1;
    const r = Math.min(w, h) / 2 - 6; const cx = w / 2; const cy = h / 2;
    let a = -Math.PI / 2;
    items.forEach((it) => {
      const ang = (it.value / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, r, a + 0.02, a + ang - 0.02);
      ctx.arc(cx, cy, r * 0.68, a + ang - 0.02, a + 0.02, true);
      ctx.closePath();
      ctx.fillStyle = it.color; ctx.fill();
      a += ang;
    });
    ctx.textAlign = 'center';
    ctx.fillStyle = '#e7e9f0'; ctx.font = '700 18px Inter, "Segoe UI", sans-serif';
    ctx.textBaseline = 'bottom'; ctx.fillText(centerTop, cx, cy + 4);
    ctx.fillStyle = MUTED; ctx.font = '12px Inter, "Segoe UI", sans-serif';
    ctx.textBaseline = 'top'; ctx.fillText(centerBottom, cx, cy + 8);
  }

  return { bar, line, donut };
})();


/**
 * NEXUS Control — модальное окно бронирования ПК.
 * Используется на сайте, в личном кабинете и в панели администратора.
 */
const Booking = (() => {
  const { esc, money } = U;

  function needLogin() {
    sessionStorage.setItem('nexus_next', '#map');
    U.modal({
      title: 'Войдите, чтобы забронировать',
      body: `<div class="login-hint">
        <div class="login-hint__icon">🔒</div>
        <p>Бронирование доступно зарегистрированным гостям: оплата списывается с баланса личного кабинета,
        а вы получаете <b>5% бонусами</b> с каждой игры. Новым гостям — <b>500 приветственных бонусов</b>.</p>
      </div>
      <div class="modal__foot">
        <a class="btn btn--outline" href="#/register" data-close>Регистрация</a>
        <a class="btn btn--primary" href="#/login" data-close>Войти</a>
      </div>`,
    });
  }

  function open({ pcId = null, zoneId = null, admin = false, onDone = null } = {}) {
    const me = DB.currentUser();
    if (!admin) {
      if (!me) { needLogin(); return; }
      if (me.role === 'admin') { location.hash = '#/admin/bookings'; return; }
    }
    const d = DB.get();
    const pc0 = pcId ? DB.getPc(pcId) : null;
    const zone0 = zoneId || (pc0 && pc0.zoneId) || 'std';
    const now = Date.now();
    const step = 15 * DB.MIN;
    const def = Math.ceil((now + step) / step) * step;
    const clientsOpts = admin
      ? DB.clients().filter((u) => !u.blocked).map((u) => `<option value="${esc(u.login)}">${esc(u.name)} · ${esc(u.phone)}</option>`).join('')
      : '';

    const m = U.modal({
      title: pc0 ? `Бронирование ПК #${pc0.num}` : 'Бронирование компьютера',
      body: `<form class="bk" novalidate>
        ${admin ? `<div class="field"><label for="bkClient">Клиент</label>
          <input class="input" id="bkClient" list="bkClients" placeholder="Начните вводить логин" autocomplete="off" required>
          <datalist id="bkClients">${clientsOpts}</datalist></div>` : ''}
        <div class="field-row">
          <div class="field"><label for="bkZone">Зона</label>
            <select class="input" id="bkZone">${d.zones.map((z) => `<option value="${z.id}" ${z.id === zone0 ? 'selected' : ''}>${esc(z.name)} — ${z.price} ₸/ч</option>`).join('')}</select></div>
          <div class="field"><label for="bkPc">Компьютер</label><select class="input" id="bkPc"></select></div>
        </div>
        <div class="field"><span class="field__label">Тариф</span>
          <div class="tabs" role="tablist">
            <button type="button" class="tab is-active" data-tariff="hour" role="tab" aria-selected="true">Почасовой</button>
            <button type="button" class="tab" data-tariff="night" role="tab" aria-selected="false">Ночь 22:00–08:00</button>
          </div></div>
        <div class="field-row">
          <div class="field"><label for="bkDate">Дата</label>
            <input type="date" class="input" id="bkDate" value="${U.toDateInput(def)}" min="${U.toDateInput(now)}" max="${U.toDateInput(now + 14 * DB.DAY)}" required></div>
          <div class="field"><label for="bkTime">Начало</label>
            <input type="time" class="input" id="bkTime" value="${U.fmtTime(def)}" step="900" required></div>
        </div>
        <div class="field" id="bkHoursField"><label for="bkHours">Длительность: <b id="bkHoursVal"></b></label>
          <input type="range" class="range" id="bkHours" min="1" max="12" value="2">
          <div class="range-scale"><span>1 ч</span><span>3 ч −10%</span><span>5 ч −15%</span><span>12 ч</span></div></div>
        <div class="bk-status" id="bkStatus" aria-live="polite"></div>
        <div class="summary" id="bkSummary"></div>
        <div class="modal__foot">
          <button type="button" class="btn btn--outline" data-close>Отмена</button>
          <button type="submit" class="btn btn--primary" id="bkSubmit">Забронировать</button>
        </div>
      </form>`,
    });

    let tariff = 'hour';
    const $ = m.$;

    function fillPcs(selectId) {
      const z = $('#bkZone').value;
      const list = d.pcs.filter((p) => p.zoneId === z);
      $('#bkPc').innerHTML = list.map((p) => {
        const st = DB.pcState(p);
        const note = st.status === 'maintenance' ? ' — обслуживание' : st.status === 'busy' ? ` — занят до ${U.fmtTime(st.session.end)}` : '';
        return `<option value="${p.id}" ${p.status === 'maintenance' ? 'disabled' : ''} ${p.id === selectId ? 'selected' : ''}>ПК #${p.num}${note}</option>`;
      }).join('');
      if (!selectId || !$('#bkPc').value || $('#bkPc').selectedOptions[0].disabled) {
        // по умолчанию — первый ПК, свободный на выбранное время
        const night = tariff === 'night';
        const start = U.fromInputs($('#bkDate').value, night ? '22:00' : $('#bkTime').value);
        const end = start + (night ? 10 : Number($('#bkHours').value)) * DB.HOUR;
        const first = list.find((p) => !DB.checkAvailability(p.id, start, end)) || list.find((p) => p.status !== 'maintenance');
        if (first) $('#bkPc').value = first.id;
      }
    }

    function currentClient() {
      if (!admin) return DB.currentUser();
      return DB.findClient($('#bkClient').value);
    }

    function compute() {
      const night = tariff === 'night';
      const hours = night ? 10 : Number($('#bkHours').value);
      $('#bkHoursVal').textContent = U.hoursLabel(hours);
      $('#bkHoursField').hidden = night;
      $('#bkTime').disabled = night;
      if (night) $('#bkTime').value = '22:00';
      const start = U.fromInputs($('#bkDate').value, $('#bkTime').value);
      const end = start + hours * DB.HOUR;
      const pcIdSel = $('#bkPc').value;
      const user = currentClient();
      const price = DB.calcPrice({ zoneId: $('#bkZone').value, hours, night, user });
      let err = '';
      if (!$('#bkDate').value || !$('#bkTime').value || Number.isNaN(start)) err = 'Укажите дату и время начала';
      else if (start < Date.now() - 5 * DB.MIN) err = 'Выбранное время уже прошло';
      else if (start > Date.now() + 14 * DB.DAY) err = 'Бронирование возможно не более чем на 14 дней вперёд';
      else err = DB.checkAvailability(pcIdSel, start, end);
      if (!err && admin && !user) err = 'Выберите клиента из списка';
      const status = $('#bkStatus');
      status.className = `bk-status ${err ? 'is-error' : 'is-ok'}`;
      status.textContent = err || `ПК свободен ${U.relDay(start).toLowerCase()} с ${U.fmtTime(start)} до ${U.fmtTime(end)}${U.startOfDay(end) !== U.startOfDay(start) ? ' (следующего дня)' : ''}`;
      const bal = user ? user.balance : 0;
      const lack = user && bal < price.total;
      $('#bkSummary').innerHTML = `
        <div class="summary__row"><span>Стоимость${night ? ' (ночной пакет)' : ` (${U.hoursLabel(hours)})`}</span><span>${money(price.base)}</span></div>
        ${price.pkg ? `<div class="summary__row text-success"><span>Скидка за пакет</span><span>−${price.pkg}%</span></div>` : ''}
        ${price.lvl ? `<div class="summary__row text-success"><span>Скидка уровня ${esc(DB.levelOf(user).name)}</span><span>−${price.lvl}%</span></div>` : ''}
        <div class="summary__row summary__total"><span>К оплате</span><span>${money(price.total)}</span></div>
        ${user ? `<div class="summary__row muted"><span>Баланс ${admin ? 'клиента' : ''}</span><span class="${lack ? 'text-danger' : ''}">${money(bal)}</span></div>
        <div class="summary__row muted"><span>Начислим бонусов</span><span>+${Math.floor(price.total * DB.BONUS_RATE)}</span></div>` : ''}
        ${lack ? `<div class="summary__warn">Недостаточно средств. ${admin ? 'Пополните баланс клиента в разделе «Клиенты».' : '<a href="#/cabinet/topup" data-close>Пополнить баланс →</a>'}</div>` : ''}`;
      $('#bkSubmit').disabled = !!err || lack;
      $('#bkSubmit').textContent = `Забронировать за ${money(price.total)}`;
    }

    fillPcs(pcId);
    compute();
    $('#bkZone').addEventListener('change', () => { fillPcs(); compute(); });
    ['#bkPc', '#bkDate', '#bkTime', '#bkHours'].forEach((s) => $(s).addEventListener('input', compute));
    if (admin) $('#bkClient').addEventListener('input', compute);
    m.$$('[data-tariff]').forEach((b) => b.addEventListener('click', () => {
      tariff = b.dataset.tariff;
      m.$$('[data-tariff]').forEach((x) => { x.classList.toggle('is-active', x === b); x.setAttribute('aria-selected', x === b); });
      compute();
    }));

    $('.bk').addEventListener('submit', (e) => {
      e.preventDefault();
      const user = currentClient();
      try {
        const night = tariff === 'night';
        const b = DB.createBooking({
          userId: user && user.id, pcId: $('#bkPc').value,
          start: U.fromInputs($('#bkDate').value, night ? '22:00' : $('#bkTime').value),
          hours: night ? 10 : Number($('#bkHours').value), night, byAdmin: admin,
        });
        m.close();
        U.toast(`ПК #${b.pcNum} забронирован на ${U.fmtDateTime(b.start)}. Списано ${money(b.price)}`, 'success', 5000);
        if (onDone) onDone(b);
      } catch (err) {
        U.toast(err.message, 'error');
        compute();
      }
    });
  }

  return { open };
})();


/* =========================================================================
 *  ЭКРАН: публичный сайт клуба
 * ========================================================================= */
/* =========================================================================
 *  КОМПОНЕНТ: схема зала (SVG-план помещения с живыми статусами ПК)
 * ========================================================================= */
const FloorPlan = (() => {
  const { esc } = U;
  const SW = 52; const SH = 40; // размер места

  /** Координаты мест: раскладка по зонам, как в реальном клубе */
  function layout(pcs) {
    const by = (z) => pcs.filter((p) => p.zoneId === z).sort((a, b) => a.num - b.num);
    const out = [];
    // Общий зал Standard: ряды по 4 места, ряды стоят «лицом к лицу» через общий стол
    by('std').forEach((p, i) => {
      const row = Math.floor(i / 4); const pair = Math.floor(row / 2); const back = row % 2;
      out.push({ p, x: 380 + (i % 4) * (SW + 8), y: 72 + pair * 150 + back * (SH + 12), face: back ? 'up' : 'down' });
    });
    // Bootcamp: одна линия на 5 мест вдоль стены
    by('boot').forEach((p, i) => out.push({ p, x: 44 + i * (SW + 6), y: 78, face: 'up' }));
    // VIP: две комнаты, места в колонну
    const vip = by('vip'); const half = Math.ceil(vip.length / 2);
    vip.forEach((p, i) => {
      const r1 = i < half; const k = r1 ? i : i - half;
      out.push({ p, x: r1 ? 250 : 92, y: 340 + k * 56, face: r1 ? 'right' : 'left' });
    });
    // PS5 Lounge: приставки перед телевизором
    by('ps5').forEach((p, i) => out.push({ p, x: 652 + i * (SW + 26), y: 112, face: 'up', ps: true }));
    return out;
  }

  function seat({ p, x, y, face, ps }, { dim, admin }) {
    const s = DB.pcState(p);
    const z = DB.get().zones.find((zz) => zz.id === p.zoneId);
    let info = 'свободен';
    if (s.status === 'busy') info = `до ${U.fmtTime(s.session.end)}`;
    if (s.status === 'reserved') info = `бронь ${U.fmtTime(s.booking.start)}`;
    if (s.status === 'maintenance') info = 'сервис';
    const who = admin && s.session ? ` · ${s.session.clientName}` : '';
    const mon = { up: `<rect class="fp-mon" x="10" y="-7" width="32" height="4" rx="2"/>`, down: `<rect class="fp-mon" x="10" y="${SH + 3}" width="32" height="4" rx="2"/>`,
      left: `<rect class="fp-mon" x="-7" y="8" width="4" height="24" rx="2"/>`, right: `<rect class="fp-mon" x="${SW + 3}" y="8" width="4" height="24" rx="2"/>` }[face];
    const label = `${ps ? 'PS5' : 'ПК'} #${p.num} (${z ? z.name : ''}) — ${s.label}, ${info}${who}`;
    return `<g class="fp-seat fp-${s.status}${dim ? ' fp-dim' : ''}" data-pc="${p.id}" transform="translate(${x} ${y})" tabindex="${dim ? -1 : 0}" role="button" aria-label="${esc(label)}">
      <title>${esc(label)}</title>${mon}
      <rect class="fp-body" width="${SW}" height="${SH}" rx="8"/>
      <text class="fp-num" x="${SW / 2}" y="18">${ps ? '🎮' : ''}${p.num}</text>
      <text class="fp-info" x="${SW / 2}" y="31">${esc(info)}</text></g>`;
  }

  /** opts.filter(pc, state) → false — место приглушается; opts.admin — подробные подсказки */
  function svg(opts = {}) {
    const d = DB.get();
    const seats = layout(d.pcs).map((o) => seat(o, { admin: opts.admin, dim: opts.filter ? !opts.filter(o.p, DB.pcState(o.p)) : false })).join('');
    const zc = Object.fromEntries(d.zones.map((z) => [z.id, z.color]));
    return `<svg class="floorplan" viewBox="0 0 1000 690" role="group" aria-label="Схема зала клуба NEXUS">
      <defs><pattern id="fpGrid" width="20" height="20" patternUnits="userSpaceOnUse"><path d="M20 0H0V20" fill="none" stroke="rgba(255,255,255,.035)"/></pattern></defs>
      <!-- пол -->
      <polygon class="fp-floor" points="30,40 970,40 970,250 910,250 910,400 850,460 350,460 350,650 30,650"/>
      <polygon points="30,40 970,40 970,250 910,250 910,400 850,460 350,460 350,650 30,650" fill="url(#fpGrid)"/>
      <!-- подсветка зон -->
      <rect x="36" y="46" width="300" height="230" rx="6" fill="${zc.boot}" opacity=".06"/>
      <rect x="36" y="326" width="150" height="318" rx="6" fill="${zc.vip}" opacity=".07"/>
      <rect x="194" y="326" width="150" height="318" rx="6" fill="${zc.vip}" opacity=".07"/>
      <rect x="636" y="46" width="160" height="150" rx="6" fill="${zc.ps5}" opacity=".07"/>
      <rect x="362" y="52" width="256" height="282" rx="10" fill="${zc.std}" opacity=".05"/>
      <!-- наружные стены (проём — вход) -->
      <path class="fp-wall" d="M30 40H970V250H910V400L896 414M864 446L850 460H350V650H30V40"/>
      <!-- внутренние стены -->
      <path class="fp-wall fp-wall--in" d="M340 40V214M30 280H340M30 320H130M178 320H288M336 320H350V460M190 320V650
        M630 40V200H690M742 200H800V40M800 130H834M866 130H890V40M890 130H918M950 130H970"/>
      <!-- двери -->
      <path class="fp-door" d="M340 214A52 52 0 0 1 288 266M130 320A48 48 0 0 0 178 368M288 320A48 48 0 0 1 336 368M690 200A52 52 0 0 0 742 252"/>
      <!-- мебель -->
      ${[0, 1].map((k) => `<rect class="fp-desk" x="374" y="${72 + k * 150 + SH + 2}" width="${4 * SW + 3 * 8 + 12}" height="8" rx="2"/>`).join('')}
      <rect class="fp-desk" x="38" y="66" width="${5 * SW + 4 * 6 + 12}" height="6" rx="2"/>
      <rect class="fp-tv" x="80" y="236" width="220" height="8" rx="3"/><text class="fp-small" x="190" y="264">тактический экран 86″</text>
      <rect class="fp-tv" x="660" y="56" width="112" height="7" rx="3"/><text class="fp-small" x="716" y="82">TV 65″ 4K</text>
      <rect class="fp-sofa" x="650" y="166" width="132" height="22" rx="8"/>
      <rect class="fp-sofa" x="650" y="290" width="120" height="26" rx="10"/><rect class="fp-sofa" x="650" y="356" width="120" height="26" rx="10"/>
      <rect class="fp-desk" x="680" y="326" width="60" height="20" rx="4"/>
      <path class="fp-bar" d="M840 150H906V170H862V300H840Z"/>
      <rect class="fp-desk" x="752" y="404" width="96" height="20" rx="5"/>
      <!-- подписи помещений -->
      <text class="fp-room" x="188" y="60">BOOTCAMP 5×5</text>
      <text class="fp-room" x="490" y="62">STANDARD · ОБЩИЙ ЗАЛ</text>
      <text class="fp-room" x="108" y="636">VIP 2</text><text class="fp-room" x="266" y="636">VIP 1</text>
      <text class="fp-room" x="716" y="182">PS5 LOUNGE</text>
      <text class="fp-room fp-room--muted" x="845" y="92">WC</text>
      <text class="fp-room fp-room--muted" x="930" y="86">STAFF</text><text class="fp-small" x="930" y="104">персонал</text>
      <text class="fp-room fp-room--muted" x="710" y="276">ЗОНА ОТДЫХА</text>
      <text class="fp-room fp-room--muted" x="884" y="245" transform="rotate(90 884 245)">БАР · КУХНЯ</text>
      <text class="fp-small" x="800" y="440">ресепшн · касса</text>
      <text class="fp-small" x="490" y="420">проход</text>
      <!-- вход и «вы здесь» -->
      <g class="fp-entry"><path d="M935 470L895 438M895 438l14 2M895 438l2 14"/><text x="946" y="488">ВХОД</text></g>
      <g class="fp-pin" transform="translate(812 376)"><circle r="14" class="fp-pin__pulse"/><path d="M0 6C-7-2-9-6-9-10a9 9 0 0 1 18 0c0 4-2 8-9 16z"/><circle cy="-10" r="3.2" fill="#12141c"/>
        <text x="0" y="-26">ВЫ ЗДЕСЬ</text></g>
      ${seats}
    </svg>`;
  }

  /** Enter/Пробел на месте = клик (доступность с клавиатуры) */
  function bindKeys(root) {
    root.addEventListener('keydown', (e) => {
      const t = e.target.closest && e.target.closest('.fp-seat');
      if (t && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); t.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
    });
  }

  return { svg, bindKeys };
})();


const Landing = (() => {
  const { $, $$, esc, money } = U;
  let inited = false;
  let mapZone = 'all';
  let mapView = localStorage.getItem('nexus_map_view') || 'plan';
  let calcTariff = 'hour';
  let revIndex = 0;
  let revTimer = null;

  const REVIEWS = [
    { name: 'Арман К.', tag: 'CS2, 3 года с нами', stars: 5, text: 'Лучший клуб в центре. 360 Гц в буткемпе — это совсем другой уровень, тренируемся тут всей командой перед турнирами.' },
    { name: 'Айгерим С.', tag: 'PS5 Lounge', stars: 5, text: 'Отмечали день рождения подруги в PS5-лаунже: удобный диван, огромный телевизор, самсу и пиццу принесли прямо к нам. Однозначно вернёмся!' },
    { name: 'Данияр Б.', tag: 'Ночной пакет', stars: 5, text: 'Беру ночной пакет по пятницам. Цена честная, кресла удобные, админы всегда помогут. Бронирую через сайт за минуту.' },
    { name: 'Ерлан Т.', tag: 'VIP-зал', stars: 4, text: 'VIP-зал отличный: тихо, свет приглушённый, мышки Superlight. Минус звезда — в выходные вечером сложно найти свободное место.' },
    { name: 'Нурлан М.', tag: 'Dota 2', stars: 5, text: 'Удобно, что видно свободные компы онлайн. Кэшбэк бонусами уже накопил на пару бесплатных часов.' },
    { name: 'Алия Р.', tag: 'Valorant', stars: 5, text: 'Чисто, вежливый персонал, клавиатуры не липкие 😄 Приятно, что периферию протирают после каждого гостя.' },
  ];

  /* ---------- Инициализация (один раз) ---------- */
  function init() {
    if (inited) return;
    inited = true;
    $('#year').textContent = new Date().getFullYear();

    // Мобильное меню
    const burger = $('#burger'); const nav = $('#nav');
    burger.addEventListener('click', () => {
      const open = !nav.classList.contains('is-open');
      nav.classList.toggle('is-open', open);
      burger.setAttribute('aria-expanded', String(open));
      burger.setAttribute('aria-label', open ? 'Закрыть меню' : 'Открыть меню');
    });
    $$('a', nav).forEach((a) => a.addEventListener('click', () => { nav.classList.remove('is-open'); burger.setAttribute('aria-expanded', 'false'); }));

    // Шапка, scroll-spy, кнопка "наверх"
    window.addEventListener('scroll', onScroll, { passive: true });
    $('#toTop').addEventListener('click', () => window.scrollTo({ top: 0, behavior: 'smooth' }));

    // Фильтр карты
    $('#mapFilter').addEventListener('click', (e) => {
      const c = e.target.closest('[data-zone]');
      if (!c) return;
      mapZone = c.dataset.zone;
      renderMap();
    });
    $('#mapView').addEventListener('click', (e) => {
      const b = e.target.closest('[data-view]');
      if (!b) return;
      mapView = b.dataset.view; localStorage.setItem('nexus_map_view', mapView);
      renderMap();
    });
    FloorPlan.bindKeys($('#clubMap'));
    $('#clubMap').addEventListener('click', (e) => {
      const t = e.target.closest('[data-pc]');
      if (!t) return;
      const pc = DB.getPc(t.dataset.pc);
      if (pc.status === 'maintenance') { U.toast(`ПК #${pc.num} временно на обслуживании`, 'warning'); return; }
      Booking.open({ pcId: pc.id, onDone: render });
    });
    $('#zonesGrid').addEventListener('click', (e) => {
      const b = e.target.closest('[data-pick-zone]');
      if (!b) return;
      mapZone = b.dataset.pickZone;
      renderMap();
      $('#map').scrollIntoView({ behavior: 'smooth' });
    });

    // Калькулятор
    $('#calcZone').addEventListener('change', renderCalc);
    $('#calcHours').addEventListener('input', renderCalc);
    $$('[data-calc-tariff]').forEach((b) => b.addEventListener('click', () => {
      calcTariff = b.dataset.calcTariff;
      $$('[data-calc-tariff]').forEach((x) => x.classList.toggle('is-active', x === b));
      renderCalc();
    }));
    $('#calcBook').addEventListener('click', () => Booking.open({ zoneId: $('#calcZone').value, onDone: render }));

    // Промокоды
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-copy]');
      if (!b) return;
      const text = b.dataset.copy;
      const done = () => U.toast(`Промокод ${text} скопирован`, 'success');
      if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, done);
      else {
        const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); } catch (err) { /* noop */ }
        ta.remove(); done();
      }
    });

    // Отзывы
    initReviews();

    // Форма обратной связи
    const cf = $('#contactForm');
    U.phoneMask($('#cfPhone'));
    $('#cfText').addEventListener('input', () => { $('#cfCount').textContent = $('#cfText').value.length; });
    cf.addEventListener('submit', (e) => {
      e.preventDefault();
      let ok = true;
      ok = U.setError($('#cfName'), U.V.name($('#cfName').value) ? '' : 'Укажите имя (только буквы)') && ok;
      ok = U.setError($('#cfPhone'), U.V.phone($('#cfPhone').value) ? '' : 'Введите телефон полностью') && ok;
      ok = U.setError($('#cfText'), $('#cfText').value.trim().length >= 10 ? '' : 'Сообщение — минимум 10 символов') && ok;
      ok = U.setError($('#cfAgree'), $('#cfAgree').checked ? '' : 'Необходимо согласие') && ok;
      if (!ok) { U.toast('Проверьте правильность заполнения формы', 'error'); return; }
      DB.addMessage({ name: $('#cfName').value, phone: $('#cfPhone').value, text: $('#cfText').value });
      cf.reset(); $('#cfCount').textContent = '0';
      U.toast('Спасибо! Администратор перезвонит вам в течение 15 минут', 'success', 5000);
    });

    // Модалки с документами
    document.addEventListener('click', (e) => {
      if (e.target.closest('[data-privacy]')) { e.preventDefault(); showPrivacy(); }
      if (e.target.closest('[data-rules]')) { e.preventDefault(); showRules(); }
      if (e.target.closest('[data-soon]')) { e.preventDefault(); U.toast('Ссылка на соцсеть появится после запуска', 'info'); }
    });

    // Плавное появление блоков
    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver((entries) => entries.forEach((en) => {
        if (en.isIntersecting) { en.target.classList.add('is-visible'); io.unobserve(en.target); }
      }), { threshold: 0.12 });
      $$('.reveal').forEach((el) => io.observe(el));
    } else $$('.reveal').forEach((el) => el.classList.add('is-visible'));

    // Cookie
    if (!localStorage.getItem('nexus_cookie')) {
      const c = document.createElement('div');
      c.className = 'cookie';
      c.setAttribute('role', 'dialog');
      c.setAttribute('aria-label', 'Использование cookie');
      c.innerHTML = '<p>Мы используем cookie и локальное хранилище, чтобы сайт работал корректно. Подробнее — в <button type="button" class="link" data-privacy>политике конфиденциальности</button>.</p><button type="button" class="btn btn--primary btn--sm">Понятно</button>';
      c.querySelector('.btn').addEventListener('click', () => { localStorage.setItem('nexus_cookie', '1'); c.remove(); });
      $('#view-landing').appendChild(c);
    }
  }

  /* ---------- Показ экрана ---------- */
  function show(anchor) {
    init();
    render();
    onScroll();
    requestAnimationFrame(() => {
      const el = anchor ? document.getElementById(anchor) : null;
      if (el) el.scrollIntoView({ behavior: 'smooth' });
    });
  }

  function onScroll() {
    if (App.current() !== 'landing') return;
    const y = window.scrollY;
    $('#header').classList.toggle('is-scrolled', y > 20);
    $('#toTop').classList.toggle('is-visible', y > 700);
    let active = '';
    $$('#nav a').forEach((a) => {
      const sec = document.querySelector(a.getAttribute('href'));
      if (sec && sec.offsetTop - 120 <= y) active = a.getAttribute('href');
    });
    $$('#nav a').forEach((a) => a.classList.toggle('is-active', a.getAttribute('href') === active));
  }

  /* ---------- Рендеринг ---------- */
  function render() {
    renderSettings();
    renderAuth();
    renderHero();
    renderZones();
    renderMap();
    renderPrices();
    renderCalc();
    renderLevels();
  }
  function tick(events, slow) {
    if (slow || (events && events.length)) { renderHero(); renderMap(); }
    const d = new Date();
    $('#liveClock').textContent = `${U.pad(d.getHours())}:${U.pad(d.getMinutes())}:${U.pad(d.getSeconds())}`;
  }

  function renderSettings() {
    const s = DB.get().settings;
    $$('#view-landing [data-setting]').forEach((el) => { el.textContent = s[el.dataset.setting] || ''; });
    $$('#view-landing [data-setting-href]').forEach((el) => {
      const v = s[el.dataset.setting] || '';
      el.href = el.dataset.settingHref === 'tel' ? `tel:${v.replace(/[^\d+]/g, '')}` : `mailto:${v}`;
    });
  }

  function renderAuth() {
    const u = DB.currentUser();
    const btn = $('#authBtn');
    if (!u) { btn.className = 'btn btn--outline btn--sm'; btn.href = '#/login'; btn.textContent = 'Войти'; return; }
    btn.className = 'user-chip';
    btn.href = u.role === 'admin' ? '#/admin' : '#/cabinet';
    btn.innerHTML = `${U.avatar(u)}<span class="user-chip__name">${u.role === 'admin' ? 'Панель управления' : `${esc(u.name.split(' ')[0])} · <b>${money(u.balance)}</b>`}</span>`;
  }

  function renderHero() {
    const d = DB.get();
    const k = DB.kpis();
    $('#heroFree').textContent = d.pcs.filter((p) => DB.pcState(p).status === 'free').length;
    $('#heroTotal').textContent = k.total;
    $('#heroPrice').textContent = Math.min(...d.zones.map((z) => z.price));
    $('#liveLoad').textContent = k.load;
    $('#liveLoadBar').style.width = `${k.load}%`;
    $('#liveZones').innerHTML = d.zones.map((z) => {
      const list = d.pcs.filter((p) => p.zoneId === z.id);
      const busy = list.filter((p) => p.sessionId).length;
      const pct = Math.round((busy / list.length) * 100);
      return `<li><span>${z.icon} ${esc(z.name)}</span><span class="muted">${busy}/${list.length}</span>
        <div class="progress"><div class="progress__bar" style="width:${pct}%;background:${z.color}"></div></div></li>`;
    }).join('');
  }

  function renderZones() {
    const d = DB.get();
    $('#zonesGrid').innerHTML = d.zones.map((z) => {
      const list = d.pcs.filter((p) => p.zoneId === z.id);
      const free = list.filter((p) => DB.pcState(p).status === 'free').length;
      return `<article class="zone-card" style="--c:${z.color}">
        <div class="zone-card__top"><span class="zone-card__icon">${z.icon}</span>
          <span class="badge ${free ? 'badge--success' : 'badge--danger'}"><span class="dot"></span>${free ? `${free} свободно` : 'нет мест'}</span></div>
        <h3>${esc(z.name)}</h3>
        <p class="zone-card__desc">${esc(z.desc)}</p>
        <div class="zone-card__price">${z.price} ₸ <small>/ час</small></div>
        <ul class="spec-list">${z.specs.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>
        <button type="button" class="btn btn--outline btn--block" data-pick-zone="${z.id}">Выбрать место · ${list.length} ${U.plural(list.length, ['место', 'места', 'мест'])}</button>
      </article>`;
    }).join('');
    $('#nightFrom').textContent = Math.min(...d.zones.map((z) => z.nightPrice));
  }

  function pcTile(pc) {
    const st = DB.pcState(pc);
    let info = 'свободен';
    if (st.status === 'busy') info = `до ${U.fmtTime(st.session.end)}`;
    if (st.status === 'reserved') info = `бронь ${U.fmtTime(st.booking.start)}`;
    if (st.status === 'maintenance') info = 'сервис';
    return `<button type="button" class="pc pc--${st.status}" data-pc="${pc.id}" aria-label="ПК ${pc.num}: ${st.label}, ${info}" title="ПК #${pc.num} — ${st.label}">
      <span class="pc__num">${pc.num}</span><span class="pc__info">${info}</span></button>`;
  }

  function renderMap() {
    const d = DB.get();
    $('#mapFilter').innerHTML = [`<button type="button" class="chip ${mapZone === 'all' ? 'is-active' : ''}" data-zone="all">Все зоны</button>`]
      .concat(d.zones.map((z) => `<button type="button" class="chip ${mapZone === z.id ? 'is-active' : ''}" data-zone="${z.id}">${z.icon} ${esc(z.name)}</button>`)).join('');
    $$('#mapView [data-view]').forEach((b) => { b.classList.toggle('is-active', b.dataset.view === mapView); b.setAttribute('aria-pressed', b.dataset.view === mapView); });
    $('#clubMap').classList.toggle('club-map--plan', mapView === 'plan');
    if (mapView === 'plan') {
      $('#clubMap').innerHTML = `<div class="floorplan-wrap">${FloorPlan.svg({ filter: (p) => mapZone === 'all' || p.zoneId === mapZone })}</div>`;
      $('#mapUpdated').textContent = U.fmtTime(Date.now());
      return;
    }
    $('#clubMap').innerHTML = d.zones.filter((z) => mapZone === 'all' || mapZone === z.id).map((z) => {
      const list = d.pcs.filter((p) => p.zoneId === z.id);
      const free = list.filter((p) => DB.pcState(p).status === 'free').length;
      return `<div class="map-zone ${list.length > 10 || mapZone !== 'all' ? 'map-zone--wide' : ''}" style="--c:${z.color}">
        <div class="map-zone__head"><h3><i></i>${esc(z.name)}</h3><span class="muted">${free} из ${list.length} свободно · ${z.price} ₸/ч</span></div>
        <div class="pc-grid">${list.map(pcTile).join('')}</div></div>`;
    }).join('');
    $('#mapUpdated').textContent = U.fmtTime(Date.now());
  }

  function renderPrices() {
    const d = DB.get();
    $('#priceTable').innerHTML = d.zones.map((z) => {
      const p = (h) => DB.calcPrice({ zoneId: z.id, hours: h }).total;
      return `<tr><td><i style="background:${z.color}"></i>${esc(z.name)}</td><td class="num">${money(p(1))}</td>
        <td class="num">${money(p(3))}</td><td class="num">${money(p(5))}</td><td class="num best">${money(z.nightPrice)}</td></tr>`;
    }).join('');
    const sel = $('#calcZone'); const v = sel.value;
    sel.innerHTML = d.zones.map((z) => `<option value="${z.id}">${z.icon} ${esc(z.name)} — ${z.price} ₸/ч</option>`).join('');
    if (v) sel.value = v;
  }

  function renderCalc() {
    const night = calcTariff === 'night';
    const hours = Number($('#calcHours').value);
    const user = DB.currentUser();
    const client = user && user.role === 'client' ? user : null;
    const p = DB.calcPrice({ zoneId: $('#calcZone').value || 'std', hours, night, user: client });
    $('#calcHoursField').hidden = night;
    $('#calcHoursVal').textContent = U.hoursLabel(hours);
    $('#calcOld').textContent = p.discount ? money(p.base) : '';
    $('#calcTotal').textContent = money(p.total);
    const parts = [];
    if (night) parts.push('10 часов с 22:00 до 08:00');
    if (p.pkg) parts.push(`скидка пакета −${p.pkg}%`);
    if (p.lvl) parts.push(`ваш уровень −${p.lvl}%`);
    if (!client) parts.push('войдите, чтобы учесть скидку уровня');
    $('#calcInfo').textContent = parts.join(' · ');
    $('#calcBonus').textContent = `+${Math.floor(p.total * DB.BONUS_RATE)} бонусов на счёт · ${money(Math.round(p.total / p.hours))} за час`;
  }

  function renderLevels() {
    $('#levels').innerHTML = DB.LEVELS.map((l, i) => `<div class="level-card reveal is-visible" style="--c:${l.color}">
      <div class="level-card__name">${l.name}</div>
      <div class="level-card__min">${i === 0 ? 'С первой игры' : `от ${money(l.min)} за всё время`}</div>
      <div class="level-card__disc">${l.discount}%<small> скидка</small></div></div>`).join('');
  }

  /* ---------- Отзывы ---------- */
  function perView() { return window.innerWidth <= 640 ? 1 : window.innerWidth <= 960 ? 2 : 3; }
  function initReviews() {
    $('#reviewsTrack').innerHTML = REVIEWS.map((r) => `<div class="review-card"><div class="review-card__inner">
      <div class="review-card__stars" aria-label="Оценка ${r.stars} из 5">${'★'.repeat(r.stars)}${'☆'.repeat(5 - r.stars)}</div>
      <p class="review-card__text">${esc(r.text)}</p>
      <div class="review-card__author"><span class="avatar">${esc(U.initials(r.name))}</span><div><b>${esc(r.name)}</b><small>${esc(r.tag)}</small></div></div>
    </div></div>`).join('');
    $('#revPrev').addEventListener('click', () => { goReview(revIndex - 1); restartReviews(); });
    $('#revNext').addEventListener('click', () => { goReview(revIndex + 1); restartReviews(); });
    $('#revDots').addEventListener('click', (e) => { const b = e.target.closest('[data-i]'); if (b) { goReview(Number(b.dataset.i)); restartReviews(); } });
    $('#reviews').addEventListener('mouseenter', () => clearInterval(revTimer));
    $('#reviews').addEventListener('mouseleave', restartReviews);
    window.addEventListener('resize', U.debounce(() => goReview(revIndex), 150));
    goReview(0);
    restartReviews();
  }
  function goReview(i) {
    const max = REVIEWS.length - perView();
    revIndex = i < 0 ? max : i > max ? 0 : i;
    $('#reviewsTrack').style.transform = `translateX(-${(100 / perView()) * revIndex}%)`;
    $('#revDots').innerHTML = Array.from({ length: max + 1 }, (_, k) => `<button type="button" data-i="${k}" class="${k === revIndex ? 'is-active' : ''}" aria-label="Отзыв ${k + 1}"></button>`).join('');
  }
  function restartReviews() { clearInterval(revTimer); revTimer = setInterval(() => { if (App.current() === 'landing') goReview(revIndex + 1); }, 6000); }

  /* ---------- Документы ---------- */
  function showPrivacy() {
    const s = DB.get().settings;
    U.modal({
      title: 'Политика конфиденциальности', wide: true,
      body: `<div class="legal">
        <p>Настоящая политика описывает, как компьютерный клуб «${esc(s.clubName)}» обрабатывает персональные данные пользователей сайта и личного кабинета.</p>
        <h4>1. Какие данные мы собираем</h4>
        <ul><li>Имя, номер телефона и адрес электронной почты при регистрации;</li><li>История посещений, бронирований и операций по балансу;</li><li>Сообщения, отправленные через форму обратной связи.</li></ul>
        <h4>2. Цели обработки</h4>
        <ul><li>Идентификация гостя и предоставление доступа к игровым местам;</li><li>Начисление бонусов и скидок программы лояльности;</li><li>Связь с гостем по вопросам бронирования.</li></ul>
        <h4>3. Хранение и защита</h4>
        <p>Пароли хранятся только в виде хэша с индивидуальной «солью». Данные не передаются третьим лицам, за исключением случаев, предусмотренных законодательством Республики Казахстан (Закон Республики Казахстан «О персональных данных и их защите»).</p>
        <h4>4. Ваши права</h4>
        <p>Вы можете изменить данные в личном кабинете или запросить удаление аккаунта, написав на ${esc(s.email)}.</p>
        <p class="small muted">Учебный проект. Демонстрационная версия хранит данные в localStorage вашего браузера.</p>
      </div><div class="modal__foot"><button type="button" class="btn btn--primary" data-close>Понятно</button></div>`,
    });
  }
  function showRules() {
    U.modal({
      title: 'Правила клуба', wide: true,
      body: `<div class="legal"><ul>
        <li>Вход в клуб — с 14 лет; после 22:00 — только с 18 лет (по документу).</li>
        <li>Оплата игрового времени производится заранее, с баланса или на кассе.</li>
        <li>Бронь удерживается 30 минут после начала, после чего снимается без возврата.</li>
        <li>Отмена брони более чем за 1 час — возврат 100%, менее чем за 1 час — 50%.</li>
        <li>Запрещено курение (включая вейпы), распитие алкоголя и порча имущества.</li>
        <li>Свою периферию подключать можно; установка стороннего ПО — только через администратора.</li>
        <li>За нарушение правил аккаунт может быть заблокирован без возврата средств.</li>
      </ul></div><div class="modal__foot"><button type="button" class="btn btn--primary" data-close>Понятно</button></div>`,
    });
  }

  return { show, tick, render };
})();


/* =========================================================================
 *  ЭКРАН: вход, регистрация, восстановление пароля
 * ========================================================================= */
const Auth = (() => {
  const { $, $$ } = U;
  let inited = false;

  function init() {
    if (inited) return;
    inited = true;
    $$('[data-auth-tab]').forEach((b) => b.addEventListener('click', () => { location.hash = b.dataset.authTab === 'login' ? '#/login' : '#/register'; }));
    $$('#view-auth [data-toggle-pass]').forEach((b) => b.addEventListener('click', () => {
      const input = b.parentElement.querySelector('input');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      b.textContent = show ? 'Скрыть' : 'Показать';
      b.setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
    }));

    // Вход
    $('#loginForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const l = $('#lgLogin'); const p = $('#lgPass');
      let ok = U.setError(l, U.V.required(l.value) ? '' : 'Введите логин, телефон или e-mail');
      ok = U.setError(p, U.V.required(p.value) ? '' : 'Введите пароль') && ok;
      if (!ok) return;
      try {
        const u = DB.login(l.value, p.value, $('#lgRemember').checked);
        $('#loginForm').reset();
        U.toast(`Добро пожаловать, ${u.name.split(' ')[0]}!`, 'success');
        const next = sessionStorage.getItem('nexus_next');
        sessionStorage.removeItem('nexus_next');
        if (u.role === 'admin') location.hash = next && next.startsWith('#/admin') ? next : '#/admin';
        else location.hash = next && !next.startsWith('#/admin') && !next.startsWith('#/login') ? next : '#/cabinet';
      } catch (err) { U.setError(p, err.message); U.toast(err.message, 'error'); }
    });
    $('#forgotBtn').addEventListener('click', forgot);

    // Регистрация
    U.phoneMask($('#rgPhone'));
    const checks = {
      rgName: (v) => (U.V.name(v) ? '' : 'Имя: 2–40 букв'),
      rgLogin: (v) => (!U.V.login(v) ? 'Логин: 3–20 символов, латиница, цифры, _' : DB.get().users.some((u) => u.login.toLowerCase() === v.toLowerCase()) ? 'Этот логин уже занят' : ''),
      rgPhone: (v) => (U.V.phone(v) ? '' : 'Введите номер полностью'),
      rgEmail: (v) => (U.V.email(v) ? '' : 'Некорректный e-mail'),
      rgPass: (v) => (U.V.password(v) ? '' : 'Минимум 6 символов, буквы и цифры'),
      rgPass2: (v) => (v === $('#rgPass').value && v ? '' : 'Пароли не совпадают'),
    };
    Object.keys(checks).forEach((id) => $(`#${id}`).addEventListener('blur', () => { if ($(`#${id}`).value) U.setError($(`#${id}`), checks[id]($(`#${id}`).value)); }));
    $('#rgPass').addEventListener('input', () => {
      const v = $('#rgPass').value; const lvl = v ? Math.max(1, U.passwordStrength(v)) : 0;
      $('#rgStrength').dataset.level = lvl;
      $('#rgStrengthText').textContent = v ? ['', 'Слабый пароль', 'Средний пароль', 'Хороший пароль', 'Надёжный пароль'][lvl] : 'Минимум 6 символов, буквы и цифры';
    });
    $('#registerForm').addEventListener('submit', (e) => {
      e.preventDefault();
      let ok = true;
      Object.keys(checks).forEach((id) => { ok = U.setError($(`#${id}`), checks[id]($(`#${id}`).value)) && ok; });
      ok = U.setError($('#rgAgree'), $('#rgAgree').checked ? '' : 'Необходимо принять правила') && ok;
      if (!ok) { U.toast('Исправьте ошибки в форме', 'error'); return; }
      try {
        const u = DB.register({ login: $('#rgLogin').value, name: $('#rgName').value, phone: $('#rgPhone').value, email: $('#rgEmail').value, password: $('#rgPass').value });
        DB.login(u.login, $('#rgPass').value, false);
        $('#registerForm').reset();
        U.toast('Регистрация завершена! На ваш счёт начислено 500 бонусов 🎁', 'success', 5000);
        const next = sessionStorage.getItem('nexus_next');
        sessionStorage.removeItem('nexus_next');
        location.hash = next && !next.startsWith('#/admin') ? next : '#/cabinet';
      } catch (err) { U.toast(err.message, 'error'); }
    });
  }

  function forgot() {
    const m = U.modal({
      title: 'Восстановление пароля',
      body: `<form id="fpStep1" novalidate>
          <p class="muted">Укажите логин, телефон или e-mail — мы отправим SMS с кодом подтверждения.</p>
          <div class="field"><label for="fpId">Логин, телефон или e-mail</label><input class="input" id="fpId" autocomplete="username"></div>
          <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Получить код</button></div>
        </form>
        <form id="fpStep2" novalidate hidden>
          <p class="muted" id="fpSent"></p>
          <div class="field"><label for="fpCode">Код из SMS</label><input class="input mono" id="fpCode" inputmode="numeric" maxlength="4" autocomplete="one-time-code"></div>
          <div class="field"><label for="fpPass">Новый пароль</label><input class="input" id="fpPass" type="password" autocomplete="new-password"></div>
          <div class="field"><label for="fpPass2">Повторите пароль</label><input class="input" id="fpPass2" type="password" autocomplete="new-password"></div>
          <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Сменить пароль</button></div>
        </form>`,
    });
    m.$('#fpStep1').addEventListener('submit', (e) => {
      e.preventDefault();
      try {
        const r = DB.requestReset(m.$('#fpId').value);
        m.$('#fpStep1').hidden = true; m.$('#fpStep2').hidden = false;
        m.$('#fpSent').textContent = `Код отправлен на номер ${r.phone.replace(/\d{2}-\d{2}$/, '**-**')}. Код действует 5 минут.`;
        U.toast(`Демо-SMS: ваш код подтверждения ${r.code}`, 'info', 10000);
        m.$('#fpCode').focus();
      } catch (err) { U.setError(m.$('#fpId'), err.message); }
    });
    m.$('#fpStep2').addEventListener('submit', (e) => {
      e.preventDefault();
      const p = m.$('#fpPass').value;
      let ok = U.setError(m.$('#fpPass'), U.V.password(p) ? '' : 'Минимум 6 символов, буквы и цифры');
      ok = U.setError(m.$('#fpPass2'), m.$('#fpPass2').value === p ? '' : 'Пароли не совпадают') && ok;
      if (!ok) return;
      try {
        const u = DB.confirmReset(m.$('#fpCode').value, p);
        m.close();
        $('#lgLogin').value = u.login;
        U.toast('Пароль успешно изменён. Войдите с новым паролем', 'success');
      } catch (err) { U.setError(m.$('#fpCode'), err.message); }
    });
  }

  function show(tab) {
    init();
    const u = DB.currentUser();
    if (u) { location.hash = u.role === 'admin' ? '#/admin' : '#/cabinet'; return; }
    const reg = tab === 'register';
    $$('[data-auth-tab]').forEach((b) => b.classList.toggle('is-active', (b.dataset.authTab === 'register') === reg));
    $('#loginForm').hidden = reg;
    $('#registerForm').hidden = !reg;
    $('#authTitle').textContent = reg ? 'Создайте аккаунт' : 'С возвращением!';
    $('#authSub').textContent = reg ? 'Регистрация займёт меньше минуты — и 500 бонусов ваши' : 'Войдите, чтобы бронировать ПК и управлять балансом';
    window.scrollTo(0, 0);
  }

  return { show };
})();


/* =========================================================================
 *  ЭКРАН: личный кабинет клиента
 * ========================================================================= */
/* =========================================================================
 *  КОМПОНЕНТ: редактор профиля (используется в кабинете и в админ-панели)
 * ========================================================================= */
const Profile = (() => {
  const { esc, money } = U;
  const CITIES = ['Астана', 'Алматы', 'Шымкент', 'Караганда', 'Актобе', 'Тараз', 'Павлодар', 'Усть-Каменогорск', 'Семей', 'Атырау',
    'Костанай', 'Кызылорда', 'Уральск', 'Петропавловск', 'Актау', 'Туркестан', 'Кокшетау', 'Талдыкорган', 'Другой город'];
  const GAMES = ['CS2', 'Dota 2', 'Valorant', 'PUBG', 'Fortnite', 'Apex Legends', 'League of Legends', 'GTA V', 'Rust', 'Minecraft', 'EA FC 25', 'Mortal Kombat 1', 'Tekken 8'];

  const ageOf = (birth) => {
    if (!birth) return null;
    const b = new Date(`${birth}T00:00:00`); const n = new Date();
    let a = n.getFullYear() - b.getFullYear();
    if (n.getMonth() < b.getMonth() || (n.getMonth() === b.getMonth() && n.getDate() < b.getDate())) a--;
    return a;
  };

  /** Сжимает фото до 256×256 (обрезка по центру) и возвращает JPEG data-URL */
  function resizeImage(file) {
    return new Promise((resolve, reject) => {
      if (!/^image\/(jpeg|png|webp|gif)$/.test(file.type)) { reject(new Error('Выберите изображение JPG, PNG или WEBP')); return; }
      if (file.size > 8 * 1024 * 1024) { reject(new Error('Файл больше 8 МБ')); return; }
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('Не удалось прочитать файл'));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error('Файл повреждён или не является изображением'));
        img.onload = () => {
          const size = 256; const s = Math.min(img.width, img.height);
          const c = document.createElement('canvas'); c.width = size; c.height = size;
          c.getContext('2d').drawImage(img, (img.width - s) / 2, (img.height - s) / 2, s, s, 0, 0, size, size);
          resolve(c.toDataURL('image/jpeg', 0.85));
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  function render(root, user, { client = false, onChange = () => {} } = {}) {
    const p = client ? 'cp' : 'ap';
    const lvl = DB.levelOf(user);
    const age = ageOf(user.birth);
    const d = DB.get();
    const visits = d.sessions.filter((s) => s.userId === user.id).length;
    const hours = Math.round(d.sessions.filter((s) => s.userId === user.id).reduce((a, s) => a + (Math.min(s.end, Date.now()) - s.start), 0) / DB.HOUR);
    const opt = (list, val) => list.map((x) => `<option ${x === val ? 'selected' : ''}>${esc(x)}</option>`).join('');

    root.innerHTML = `
      <div class="card mb-grid profile-hero">
        <div class="avatar-edit">
          ${U.avatar(user, 'avatar--xl')}
          <label class="avatar-edit__btn" title="Загрузить фото" aria-label="Загрузить фото"><svg class="ico" viewBox="0 0 24 24"><path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/></svg>
            <input type="file" accept="image/jpeg,image/png,image/webp" hidden data-p="file"></label>
        </div>
        <div class="grow">
          <h2 class="mb-1">${esc(user.name)}${user.nick ? ` <span class="text-primary">«${esc(user.nick)}»</span>` : ''}</h2>
          <div class="flex gap-1 wrap items-center">
            ${client ? `<span class="level-badge" style="--c:${lvl.color}">${lvl.name} · −${lvl.discount}%</span>` : '<span class="badge badge--primary">Администратор клуба</span>'}
            <span class="muted small">@${esc(user.login)}${user.city ? ` · ${esc(user.city)}` : ''}${age !== null ? ` · ${age} ${U.plural(age, ['год', 'года', 'лет'])}` : ''}${user.game ? ` · 🎮 ${esc(user.game)}` : ''}</span>
          </div>
          ${user.about ? `<p class="muted mt-1 mb-0">${esc(user.about)}</p>` : ''}
          <div class="flex gap-1 wrap mt-2">
            <label class="btn btn--outline btn--sm">📷 ${user.avatar ? 'Сменить фото' : 'Загрузить фото'}<input type="file" accept="image/jpeg,image/png,image/webp" hidden data-p="file"></label>
            ${user.avatar ? '<button type="button" class="btn btn--ghost btn--sm" data-p="rmAvatar">Удалить фото</button>' : ''}
          </div>
        </div>
        <dl class="profile-hero__stats">
          ${client ? `<div><dt>Баланс</dt><dd>${money(user.balance)}</dd></div><div><dt>Бонусы</dt><dd>${U.num(user.bonus)}</dd></div>
          <div><dt>Визитов</dt><dd>${visits}</dd></div><div><dt>Часов в игре</dt><dd>${hours}</dd></div>`
          : `<div><dt>В системе с</dt><dd>${U.fmtDate(user.createdAt)}</dd></div><div><dt>Последний вход</dt><dd>${user.lastLogin ? U.fmtDateTime(user.lastLogin) : '—'}</dd></div>`}
        </dl>
      </div>

      <div class="grid grid-2">
        <form class="card" data-p="info" novalidate>
          <div class="card__head"><h3 class="card__title">Личные данные</h3><span class="muted small">Поля со * обязательны</span></div>
          <div class="field-row">
            <div class="field"><label for="${p}Name">Имя и фамилия *</label><input class="input" id="${p}Name" name="name" maxlength="40" autocomplete="name" value="${esc(user.name)}"></div>
            <div class="field"><label for="${p}Nick">Игровой никнейм</label><input class="input" id="${p}Nick" name="nick" maxlength="20" placeholder="Например, s1mple" value="${esc(user.nick || '')}"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="${p}Login">Логин для входа *</label><input class="input" id="${p}Login" name="login" maxlength="20" autocomplete="username" value="${esc(user.login)}"></div>
            <div class="field"><label for="${p}Birth">Дата рождения</label><input class="input" id="${p}Birth" name="birth" type="date" max="${U.toDateInput(Date.now())}" min="1925-01-01" value="${esc(user.birth || '')}"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="${p}Phone">Телефон *</label><input class="input" id="${p}Phone" name="phone" autocomplete="tel" value="${esc(user.phone)}"></div>
            <div class="field"><label for="${p}Email">E-mail *</label><input class="input" id="${p}Email" name="email" type="email" autocomplete="email" value="${esc(user.email)}"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="${p}City">Город</label><select class="input" id="${p}City" name="city"><option value="">Не указан</option>${opt(CITIES, user.city)}</select></div>
            <div class="field"><label for="${p}Game">Любимая игра</label><input class="input" id="${p}Game" name="game" list="${p}Games" maxlength="30" value="${esc(user.game || '')}"><datalist id="${p}Games">${GAMES.map((g) => `<option value="${esc(g)}">`).join('')}</datalist></div>
          </div>
          <div class="field"><label for="${p}About">О себе</label><textarea class="input" id="${p}About" name="about" rows="3" maxlength="200" placeholder="Пара слов о себе: роль в команде, ранг, во что ищете тиммейтов">${esc(user.about || '')}</textarea>
            <span class="field__hint"><span data-p="count">${(user.about || '').length}</span>/200</span></div>
          <div class="flex gap-1 wrap">
            <button type="submit" class="btn btn--primary">Сохранить изменения</button>
            <button type="reset" class="btn btn--ghost">Отменить</button>
          </div>
        </form>

        <div class="grid" style="align-content:start">
          <form class="card" data-p="pass" novalidate>
            <h3 class="card__title mb-2">Смена пароля</h3>
            <div class="field"><label for="${p}Old">Текущий пароль</label><input class="input" id="${p}Old" type="password" autocomplete="current-password"></div>
            <div class="field-row">
              <div class="field"><label for="${p}New">Новый пароль</label><input class="input" id="${p}New" type="password" autocomplete="new-password">
                <div class="strength" data-level="0" data-p="strength" aria-hidden="true"><i></i><i></i><i></i><i></i></div></div>
              <div class="field"><label for="${p}New2">Повторите пароль</label><input class="input" id="${p}New2" type="password" autocomplete="new-password"></div>
            </div>
            <button type="submit" class="btn btn--outline">Изменить пароль</button>
          </form>
          ${client ? `
          <div class="card">
            <h3 class="card__title mb-1">Уведомления</h3>
            <div class="setting-row"><div>E-mail о бронированиях<small>Подтверждения и напоминания</small></div><label class="switch"><input type="checkbox" data-notify="email" ${user.notify.email ? 'checked' : ''} aria-label="E-mail уведомления"><span class="switch__track"></span></label></div>
            <div class="setting-row"><div>SMS за 30 минут до брони<small>Чтобы не опоздать</small></div><label class="switch"><input type="checkbox" data-notify="sms" ${user.notify.sms ? 'checked' : ''} aria-label="SMS уведомления"><span class="switch__track"></span></label></div>
            <div class="setting-row"><div>Акции и турниры<small>Не чаще раза в неделю</small></div><label class="switch"><input type="checkbox" data-notify="promo" ${user.notify.promo ? 'checked' : ''} aria-label="Рассылка акций"><span class="switch__track"></span></label></div>
          </div>
          <div class="card" style="border-color:rgba(255,77,109,.35)">
            <h3 class="card__title mb-1 text-danger">Удаление аккаунта</h3>
            <p class="muted small">Личные данные будут удалены без возможности восстановления. История операций сохранится обезличенно.</p>
            <button type="button" class="btn btn--danger btn--sm" data-p="delete">Удалить аккаунт</button>
          </div>` : ''}
        </div>
      </div>`;

    const q = (s) => root.querySelector(s);
    const rerender = () => { const fresh = DB.getUser(user.id); render(root, fresh, { client, onChange }); onChange(); };

    // Фото
    root.querySelectorAll('[data-p="file"]').forEach((inp) => inp.addEventListener('change', async () => {
      const file = inp.files[0];
      if (!file) return;
      try { DB.setAvatar(user.id, await resizeImage(file)); U.toast('Фото профиля обновлено', 'success'); rerender(); } catch (err) { U.toast(err.message, 'error'); inp.value = ''; }
    }));
    const rm = q('[data-p="rmAvatar"]');
    if (rm) rm.addEventListener('click', async () => {
      if (!(await U.confirm('Удалить фото профиля?', { okText: 'Удалить', danger: true }))) return;
      DB.setAvatar(user.id, null); U.toast('Фото удалено', 'success'); rerender();
    });

    // Личные данные
    const form = q('[data-p="info"]');
    U.phoneMask(form.phone);
    form.about.addEventListener('input', () => { q('[data-p="count"]').textContent = form.about.value.length; });
    form.addEventListener('reset', () => setTimeout(() => { U.clearErrors(form); q('[data-p="count"]').textContent = form.about.value.length; }, 0));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const f = form;
      const nickOk = !f.nick.value.trim() || /^[\wа-яА-ЯёЁ.\-]{2,20}$/.test(f.nick.value.trim());
      const loginTaken = DB.get().users.some((u) => u.id !== user.id && u.login.toLowerCase() === f.login.value.trim().toLowerCase());
      let birthErr = '';
      if (f.birth.value) {
        const a = ageOf(f.birth.value);
        if (U.fromInputs(f.birth.value) > Date.now()) birthErr = 'Дата не может быть в будущем';
        else if (a > 100) birthErr = 'Проверьте год рождения';
        else if (client && a < 14) birthErr = 'Клуб доступен с 14 лет';
      }
      let ok = U.setError(f.name, U.V.name(f.name.value) ? '' : 'Имя: 2–40 букв');
      ok = U.setError(f.nick, nickOk ? '' : '2–20 символов: буквы, цифры, _ . -') && ok;
      ok = U.setError(f.login, !U.V.login(f.login.value.trim()) ? 'Логин: 3–20 символов, латиница, цифры, _' : loginTaken ? 'Этот логин уже занят' : '') && ok;
      ok = U.setError(f.birth, birthErr) && ok;
      ok = U.setError(f.phone, U.V.phone(f.phone.value) ? '' : 'Введите номер полностью') && ok;
      ok = U.setError(f.email, U.V.email(f.email.value) ? '' : 'Некорректный e-mail') && ok;
      if (!ok) { U.toast('Проверьте выделенные поля', 'error'); return; }
      try {
        const changed = DB.updateProfile(user.id, { name: f.name.value, nick: f.nick.value, login: f.login.value, birth: f.birth.value, phone: f.phone.value, email: f.email.value, city: f.city.value, game: f.game.value, about: f.about.value });
        U.toast(changed.length ? 'Профиль сохранён' : 'Изменений нет', changed.length ? 'success' : 'info');
        if (changed.includes('login')) U.toast(`Теперь входите с логином «${f.login.value.trim()}»`, 'info', 6000);
        if (changed.length) rerender();
      } catch (err) { U.toast(err.message, 'error'); }
    });

    // Пароль
    const pf = q('[data-p="pass"]');
    const [oldI, newI, new2I] = [q(`#${p}Old`), q(`#${p}New`), q(`#${p}New2`)];
    newI.addEventListener('input', () => { q('[data-p="strength"]').dataset.level = newI.value ? Math.max(1, U.passwordStrength(newI.value)) : 0; });
    pf.addEventListener('submit', (e) => {
      e.preventDefault();
      let ok = U.setError(oldI, oldI.value ? '' : 'Введите текущий пароль');
      ok = U.setError(newI, U.V.password(newI.value) ? '' : 'Минимум 6 символов, буквы и цифры') && ok;
      ok = U.setError(new2I, new2I.value === newI.value ? '' : 'Пароли не совпадают') && ok;
      if (!ok) return;
      try { DB.changePassword(user.id, oldI.value, newI.value); pf.reset(); q('[data-p="strength"]').dataset.level = 0; U.toast('Пароль изменён', 'success'); } catch (err) { U.setError(oldI, err.message); }
    });

    // Уведомления и удаление (только клиент)
    root.querySelectorAll('[data-notify]').forEach((c) => c.addEventListener('change', () => {
      DB.setNotify(user.id, c.dataset.notify, c.checked);
      U.toast('Настройки уведомлений сохранены', 'success');
    }));
    const del = q('[data-p="delete"]');
    if (del) del.addEventListener('click', () => {
      const fresh = DB.getUser(user.id);
      const m = U.modal({
        title: 'Удаление аккаунта',
        body: `<form novalidate>
          <p class="muted">Это действие нельзя отменить. Будут удалены имя, телефон, e-mail и фото.${fresh.balance > 0 ? ` <b class="text-warning">На балансе ${money(fresh.balance)}</b> — его можно получить наличными на кассе клуба до удаления.` : ''}${fresh.bonus ? ` Бонусы (${U.num(fresh.bonus)}) сгорят.` : ''}</p>
          <div class="field"><label for="delPass">Введите пароль для подтверждения</label><input class="input" id="delPass" type="password" autocomplete="current-password"></div>
          <label class="checkbox mb-2"><input type="checkbox" id="delOk"> <span>Я понимаю, что аккаунт будет удалён навсегда</span></label>
          <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--danger-solid">Удалить навсегда</button></div></form>`,
      });
      m.$('form').addEventListener('submit', (e) => {
        e.preventDefault();
        if (!U.setError(m.$('#delOk'), m.$('#delOk').checked ? '' : 'Подтвердите удаление')) return;
        try {
          DB.deleteAccount(user.id, m.$('#delPass').value);
          m.close(); DB.logout(); location.hash = '#/';
          U.toast('Аккаунт удалён. Будем рады видеть вас снова!', 'info', 5000);
        } catch (err) { U.setError(m.$('#delPass'), err.message); }
      });
    });
  }

  return { render, ageOf, CITIES, GAMES };
})();


const Cabinet = (() => {
  const { $, $$, esc, money } = U;
  const TITLES = { overview: 'Обзор', bookings: 'Мои бронирования', topup: 'Пополнение баланса', bar: 'Бар', history: 'История операций', profile: 'Профиль' };
  let inited = false;
  let me = null;
  let sec = 'overview';
  const st = { bkFilter: 'all', cart: {}, cat: 'Все', hType: 'all', hFrom: '', hTo: '', hPage: 1, amount: 2000, method: 'card', promo: null };

  const statusBadge = (s) => { const [t, c] = DB.BOOKING_STATUS[s] || [s, 'muted']; return `<span class="badge badge--${c}">${t}</span>`; };
  const zoneName = (id) => (DB.getZone(id) || {}).name || '—';

  /* ---------- Инициализация ---------- */
  function init() {
    if (inited) return;
    inited = true;
    const root = $('#view-cabinet');
    App.bindSidebar(root);
    $('#cLogout').addEventListener('click', logout);

    // Обзор: делегирование
    $('#cOverview').addEventListener('click', (e) => {
      const b = e.target.closest('[data-act]');
      if (!b) return;
      const act = b.dataset.act;
      if (act === 'extend') extend();
      if (act === 'convert') convert();
      if (act === 'book') Booking.open({ onDone: refresh });
      if (act === 'cancel') cancelBooking(b.dataset.id);
    });

    // Бронирования
    $('#cBkNew').addEventListener('click', () => Booking.open({ onDone: refresh }));
    $('#cBkFilter').addEventListener('click', (e) => {
      const c = e.target.closest('[data-f]');
      if (!c) return;
      st.bkFilter = c.dataset.f;
      $$('#cBkFilter .chip').forEach((x) => x.classList.toggle('is-active', x === c));
      renderBookings();
    });
    $('#cBkTable').addEventListener('click', (e) => { const b = e.target.closest('[data-cancel]'); if (b) cancelBooking(b.dataset.cancel); });

    // Пополнение
    $('#cAmounts').addEventListener('click', (e) => {
      const b = e.target.closest('[data-amount]');
      if (!b) return;
      st.amount = Number(b.dataset.amount);
      $('#cAmount').value = st.amount;
      renderTopupSummary();
    });
    $('#cAmount').addEventListener('input', () => { st.amount = Number($('#cAmount').value) || 0; renderTopupSummary(); });
    $$('input[name="cMethod"]').forEach((r) => r.addEventListener('change', () => { st.method = r.value; renderTopupSummary(); }));
    $('#cPromoApply').addEventListener('click', applyPromo);
    $('#cPromo').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); applyPromo(); } });
    $('#cPromo').addEventListener('input', () => { if (st.promo) { st.promo = null; U.setError($('#cPromo'), ''); renderTopupSummary(); } });
    $('#cTopupForm').addEventListener('submit', (e) => { e.preventDefault(); pay(); });

    // Бар
    $('#cBarCats').addEventListener('click', (e) => {
      const c = e.target.closest('[data-cat]');
      if (!c) return;
      st.cat = c.dataset.cat;
      renderBar();
    });
    $('#cProducts').addEventListener('click', (e) => { const b = e.target.closest('[data-add]'); if (b) addToCart(b.dataset.add, 1); });
    $('#cCart').addEventListener('click', (e) => {
      const b = e.target.closest('[data-qty]');
      if (b) addToCart(b.dataset.id, Number(b.dataset.qty));
      if (e.target.closest('#cOrderBtn')) order();
      if (e.target.closest('#cCartClear')) { st.cart = {}; renderCart(); }
    });

    // История
    $('#cHType').addEventListener('change', () => { st.hType = $('#cHType').value; st.hPage = 1; renderHistory(); });
    $('#cHFrom').addEventListener('change', () => { st.hFrom = $('#cHFrom').value; st.hPage = 1; renderHistory(); });
    $('#cHTo').addEventListener('change', () => { st.hTo = $('#cHTo').value; st.hPage = 1; renderHistory(); });
    $('#cHPager').addEventListener('click', (e) => { const b = e.target.closest('[data-page]'); if (b && !b.disabled) { st.hPage = Number(b.dataset.page); renderHistory(); } });
    $('#cHExport').addEventListener('click', exportHistory);
  }

  /* ---------- Навигация ---------- */
  function show(section) {
    me = DB.guard('client');
    if (!me) return;
    init();
    sec = TITLES[section] ? section : 'overview';
    $$('#view-cabinet .psec').forEach((s) => s.classList.toggle('is-active', s.id === `c-${sec}`));
    $$('#view-cabinet .side-link[data-sec]').forEach((a) => a.classList.toggle('is-active', a.dataset.sec === sec));
    $('#cTitle').textContent = TITLES[sec];
    document.title = `${TITLES[sec]} — личный кабинет NEXUS`;
    App.closeSidebar();
    if (sec === 'topup') prepareTopup();
    refresh();
    if (sec === 'profile') Profile.render($('#cProfile'), me, { client: true, onChange: () => { me = DB.currentUser(); if (me) renderTop(); } });
    window.scrollTo(0, 0);
  }

  function refresh() {
    me = DB.currentUser();
    if (!me || me.role !== 'client') { location.hash = '#/login'; return; }
    renderTop();
    // профиль не перерисовывается автоматически, чтобы не сбрасывать введённые данные
    ({ overview: renderOverview, bookings: renderBookings, topup: renderTopupSummary, bar: renderBar, history: renderHistory, profile: () => {} })[sec]();
  }
  function tick(events) {
    if (events && events.length) {
      const mine = events.filter((ev) => (ev.session && ev.session.userId === me.id) || (ev.booking && ev.booking.userId === me.id));
      mine.forEach((ev) => {
        if (ev.type === 'ended') U.toast(`Время на ПК #${ev.pc.num} закончилось. Спасибо за игру!`, 'info', 6000);
        if (ev.type === 'started') U.toast(`Ваш сеанс по брони на ПК #${ev.pc.num} начался. Приятной игры!`, 'success', 6000);
        if (ev.type === 'missed') U.toast(`Бронь ПК #${ev.booking.pcNum} снята из-за неявки`, 'warning', 6000);
      });
      refresh();
    }
  }

  function renderTop() {
    const lvl = DB.levelOf(me);
    $('#cTopBalance').textContent = money(me.balance);
    $('#cTopBonus').textContent = U.num(me.bonus);
    $('#cUserName').textContent = me.name;
    $('#cUserLevel').innerHTML = `<span style="color:${lvl.color}">${lvl.name}</span> · скидка ${lvl.discount}%`;
    $('#cAvatar').innerHTML = U.avatarInner(me);
    $('#cSideName').textContent = me.name;
  }

  /* ---------- Обзор ---------- */
  function renderOverview() {
    const d = DB.get();
    const lvl = DB.levelOf(me);
    const s = DB.activeSessionOfUser(me.id);
    const upcoming = d.bookings.filter((b) => b.userId === me.id && b.status === 'upcoming').sort((a, b) => a.start - b.start);
    const visits = d.sessions.filter((x) => x.userId === me.id).length;
    const orders = d.orders.filter((o) => o.userId === me.id).sort((a, b) => b.date - a.date).slice(0, 4);
    const txs = d.transactions.filter((t) => t.userId === me.id).sort((a, b) => b.date - a.date).slice(0, 5);

    let session = `<div class="session-empty"><div class="empty__icon">🎮</div><p>Сейчас у вас нет активного сеанса.</p>
      <button type="button" class="btn btn--primary" data-act="book">Забронировать ПК</button></div>`;
    if (s) {
      const z = DB.getZone(s.zoneId);
      const extPrice = DB.calcPrice({ zoneId: s.zoneId, hours: 1, user: me }).total;
      session = `<div class="session-card">
        <div class="session-card__head"><div><span class="badge badge--success"><span class="dot dot--pulse"></span>Идёт игра</span>
          <h3 class="mt-1 mb-0">ПК #${s.pcNum} · ${esc(z.name)}</h3><span class="muted small">${U.fmtTime(s.start)} – ${U.fmtTime(s.end)} · оплачено ${money(s.price)}</span></div></div>
        <div class="muted small">Осталось времени</div>
        <div class="session-card__timer" data-countdown="${s.end}">${U.fmtDuration(s.end - Date.now())}</div>
        <div class="progress mt-1"><div class="progress__bar" data-progress="${s.start}:${s.end}"></div></div>
        <div class="session-card__actions">
          <button type="button" class="btn btn--success" data-act="extend">Продлить на 1 час · ${money(extPrice)}</button>
          <a href="#/cabinet/bar" class="btn btn--outline">🍕 Заказать к ПК</a>
        </div></div>`;
    }

    $('#cOverview').innerHTML = `
      <div class="grid grid-4 mb-grid">
        <div class="stat stat--accent"><div class="stat__label">Баланс</div><div class="stat__value">${money(me.balance)}</div>
          <a href="#/cabinet/topup" class="btn btn--primary btn--sm">Пополнить</a><span class="stat__icon">💳</span></div>
        <div class="stat"><div class="stat__label">Бонусы</div><div class="stat__value">${U.num(me.bonus)}</div>
          <button type="button" class="btn btn--outline btn--sm" data-act="convert" ${me.bonus < 500 ? 'disabled' : ''}>Обменять на баланс</button><span class="stat__icon" style="--ic:rgba(0,224,184,.14)">💎</span></div>
        <div class="stat"><div class="stat__label">Уровень</div><div class="stat__value"><span class="level-badge" style="--c:${lvl.color}">${lvl.name}</span></div>
          <div class="progress mt-2"><div class="progress__bar" style="width:${lvl.progress}%"></div></div>
          <div class="stat__sub">${lvl.next ? `До ${lvl.next.name} (−${lvl.next.discount}%) осталось ${money(lvl.toNext)}` : 'Максимальный уровень'}</div><span class="stat__icon" style="--ic:rgba(255,200,61,.14)">🏆</span></div>
        <div class="stat"><div class="stat__label">Всего в клубе</div><div class="stat__value">${money(me.totalSpent)}</div>
          <div class="stat__sub">${visits} ${U.plural(visits, ['визит', 'визита', 'визитов'])} · с ${U.fmtDate(me.createdAt)}</div><span class="stat__icon" style="--ic:rgba(56,189,248,.14)">📈</span></div>
      </div>
      <div class="grid grid-2 mb-grid">
        <div>${session}</div>
        <div class="card"><div class="card__head"><h3 class="card__title">Ближайшие брони</h3><a href="#/cabinet/bookings" class="btn btn--ghost btn--sm">Все →</a></div>
          ${upcoming.length ? `<div class="list">${upcoming.map((b) => `<div class="list__item"><span class="avatar">#${b.pcNum}</span>
            <div class="grow"><b>${U.relDay(b.start)}, ${U.fmtTime(b.start)}–${U.fmtTime(b.end)}</b><small>${esc(zoneName(b.zoneId))} · ${U.hoursLabel(b.hours)} · ${money(b.price)}</small></div>
            <button type="button" class="btn btn--danger btn--xs" data-act="cancel" data-id="${b.id}">Отменить</button></div>`).join('')}</div>`
          : '<div class="empty"><div class="empty__icon">📅</div>Нет предстоящих броней<br><button type="button" class="btn btn--outline btn--sm mt-2" data-act="book">Забронировать</button></div>'}
        </div>
      </div>
      <div class="grid grid-2">
        <div class="card"><div class="card__head"><h3 class="card__title">Последние операции</h3><a href="#/cabinet/history" class="btn btn--ghost btn--sm">История →</a></div>
          ${txs.length ? `<div class="list">${txs.map(txRow).join('')}</div>` : '<div class="empty">Операций пока нет</div>'}</div>
        <div class="card"><div class="card__head"><h3 class="card__title">Заказы в баре</h3><a href="#/cabinet/bar" class="btn btn--ghost btn--sm">В бар →</a></div>
          ${orders.length ? `<div class="list">${orders.map(orderRow).join('')}</div>` : '<div class="empty">Вы ещё ничего не заказывали</div>'}</div>
      </div>`;
    U.updateTimers($('#cOverview'));
  }
  function txRow(t) {
    const plus = t.amount > 0;
    return `<div class="list__item"><div class="grow"><b>${esc(DB.TX_TYPES[t.type] || t.type)}</b><small>${esc(t.desc)}</small></div>
      <div class="list__meta"><b class="${plus ? 'text-success' : ''}">${plus ? '+' : '−'}${money(Math.abs(t.amount))}</b><small>${U.fmtDateTime(t.date)}</small></div></div>`;
  }
  function orderRow(o) {
    const s = { new: ['Готовится', 'warning'], done: ['Выдан', 'success'], cancelled: ['Отменён', 'danger'] }[o.status];
    return `<div class="list__item"><div class="grow"><b>Заказ №${o.num}</b><small>${esc(o.items.map((i) => `${i.name} × ${i.qty}`).join(', '))}</small></div>
      <div class="list__meta"><span class="badge badge--${s[1]}">${s[0]}</span><small>${money(o.total)} · ${U.fmtTime(o.date)}</small></div></div>`;
  }

  async function extend() {
    const s = DB.activeSessionOfUser(me.id);
    if (!s) return;
    const price = DB.calcPrice({ zoneId: s.zoneId, hours: 1, user: me }).total;
    if (!(await U.confirm(`Продлить сеанс на ПК #${s.pcNum} на 1 час? С баланса будет списано ${money(price)}.`, { okText: 'Продлить' }))) return;
    try { DB.extendSession(s.pcId, 1); U.toast('Сеанс продлён на 1 час', 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
  }
  function convert() {
    const m = U.modal({
      title: 'Обмен бонусов',
      body: `<p class="muted">1 бонус = 1 ₸. Минимум для обмена — 500 бонусов. Доступно: <b>${U.num(me.bonus)}</b>.</p>
        <form novalidate><div class="field"><label for="cvPts">Сколько бонусов обменять</label>
        <input class="input" id="cvPts" type="number" min="500" max="${me.bonus}" step="10" value="${Math.floor(me.bonus / 10) * 10}"></div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Обменять</button></div></form>`,
    });
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      try { DB.convertBonus(me.id, m.$('#cvPts').value); m.close(); U.toast('Бонусы зачислены на баланс', 'success'); refresh(); } catch (err) { U.setError(m.$('#cvPts'), err.message); }
    });
  }
  async function cancelBooking(id) {
    const b = DB.getBooking(id);
    const full = b.start - Date.now() >= DB.HOUR;
    const msg = `Отменить бронь ПК #${b.pcNum} на ${U.fmtDateTime(b.start)}? ${full ? `Вернём на баланс ${money(b.price)}.` : `До начала меньше часа — вернём 50%: ${money(Math.round(b.price / 2))}.`}`;
    if (!(await U.confirm(msg, { okText: 'Отменить бронь', danger: true }))) return;
    try { const r = DB.cancelBooking(id); U.toast(`Бронь отменена, возвращено ${money(r)}`, 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
  }

  /* ---------- Бронирования ---------- */
  function renderBookings() {
    const groups = { upcoming: ['upcoming', 'active'], done: ['done', 'missed'], cancelled: ['cancelled'] };
    const list = DB.get().bookings.filter((b) => b.userId === me.id && (st.bkFilter === 'all' || groups[st.bkFilter].includes(b.status)))
      .sort((a, b) => b.start - a.start);
    $('#cBkTable').innerHTML = list.length ? `<table class="table"><thead><tr><th>ПК</th><th>Зона</th><th>Дата</th><th>Время</th><th>Тариф</th><th class="num">Сумма</th><th>Статус</th><th></th></tr></thead><tbody>
      ${list.map((b) => `<tr><td><b>#${b.pcNum}</b></td><td>${esc(zoneName(b.zoneId))}</td><td class="nowrap">${U.relDay(b.start)}</td>
        <td class="nowrap">${U.fmtTime(b.start)}–${U.fmtTime(b.end)}</td><td>${b.night ? 'Ночь' : U.hoursLabel(b.hours)}</td>
        <td class="num">${money(b.price)}${b.refund ? `<br><small class="text-success">возврат ${money(b.refund)}</small>` : ''}</td><td>${statusBadge(b.status)}</td>
        <td class="text-right">${b.status === 'upcoming' ? `<button type="button" class="btn btn--danger btn--xs" data-cancel="${b.id}">Отменить</button>` : ''}</td></tr>`).join('')}
      </tbody></table>` : '<div class="empty"><div class="empty__icon">📅</div>Бронирований не найдено</div>';
  }

  /* ---------- Пополнение ---------- */
  function prepareTopup() {
    $('#cAmount').value = st.amount;
    $$('input[name="cMethod"]').forEach((r) => { r.checked = r.value === st.method; });
  }
  function applyPromo() {
    const code = $('#cPromo').value.trim();
    if (!code) { U.setError($('#cPromo'), 'Введите промокод'); return; }
    try {
      const r = DB.checkPromo(me, code, st.amount);
      st.promo = r.promo.code;
      U.setError($('#cPromo'), '');
      U.toast(`Промокод ${r.promo.code} применён: +${money(r.bonus)}`, 'success');
    } catch (err) { st.promo = null; U.setError($('#cPromo'), err.message); }
    renderTopupSummary();
  }
  function renderTopupSummary() {
    $$('#cAmounts [data-amount]').forEach((b) => b.classList.toggle('is-active', Number(b.dataset.amount) === st.amount));
    let bonus = 0;
    if (st.promo) { try { bonus = DB.checkPromo(me, st.promo, st.amount).bonus; } catch (e) { bonus = 0; } }
    const valid = st.amount >= 500 && st.amount <= 200000;
    U.setError($('#cAmount'), !st.amount || valid ? '' : 'Сумма — от 500 до 200 000 ₸');
    $('#cTopupSummary').innerHTML = `
      <div class="summary__row"><span>Сумма пополнения</span><span>${money(st.amount)}</span></div>
      ${st.promo ? `<div class="summary__row text-success"><span>Промокод ${esc(st.promo)}</span><span>${bonus ? `+${money(bonus)}` : 'не действует для этой суммы'}</span></div>` : ''}
      <div class="summary__row"><span>Способ оплаты</span><span>${esc(DB.METHODS[st.method])}</span></div>
      <div class="summary__row summary__total"><span>Зачислим на баланс</span><span>${money(st.amount + bonus)}</span></div>
      <div class="summary__row muted"><span>Баланс после пополнения</span><span>${money(me.balance + st.amount + bonus)}</span></div>`;
    $('#cPayBtn').disabled = !valid;
    $('#cPayBtn').textContent = `Оплатить ${money(st.amount)}`;
  }
  function pay() {
    if (!(st.amount >= 500 && st.amount <= 200000)) { U.toast('Сумма — от 500 до 200 000 ₸', 'error'); return; }
    const m = U.modal({
      title: 'Оплата',
      body: `<div class="pay-steps"><div class="spinner"></div><p id="payStep">Создаём платёж…</p></div>`,
    });
    const step = (t) => { const el = m.$('#payStep'); if (el) el.textContent = t; };
    setTimeout(() => step(st.method === 'kaspi' ? 'Ожидаем подтверждение в приложении Kaspi.kz…' : 'Перенаправляем на защищённую страницу оплаты…'), 700);
    setTimeout(() => step('Платёж подтверждён банком, зачисляем средства…'), 1600);
    setTimeout(() => {
      if (!m.el.isConnected) { U.toast('Оплата отменена', 'warning'); return; }
      try {
        const r = DB.topUp(me.id, st.amount, st.method, st.promo || '');
        m.body.innerHTML = `<div class="pay-steps"><div class="ok">✓</div><h3 class="mt-2">Оплата прошла успешно</h3>
          <p>Зачислено ${money(r.amount + r.extra)}. Текущий баланс: <b>${money(r.balance)}</b></p></div>
          <div class="modal__foot"><a href="#/cabinet" class="btn btn--outline" data-close>В кабинет</a><button type="button" class="btn btn--primary" data-close data-book>Забронировать ПК</button></div>`;
        st.promo = null; $('#cPromo').value = '';
        refresh();
      } catch (err) { m.close(); U.toast(err.message, 'error'); }
    }, 2500);
  }

  /* ---------- Бар ---------- */
  function renderBar() {
    const d = DB.get();
    const cats = ['Все', ...new Set(d.products.map((p) => p.category))];
    $('#cBarCats').innerHTML = cats.map((c) => `<button type="button" class="chip ${st.cat === c ? 'is-active' : ''}" data-cat="${esc(c)}">${esc(c)}</button>`).join('');
    const list = d.products.filter((p) => st.cat === 'Все' || p.category === st.cat);
    $('#cProducts').innerHTML = list.map((p) => `<div class="product ${p.stock ? '' : 'is-out'}">
      <div class="product__emoji">${p.emoji}</div><div class="product__name">${esc(p.name)}</div>
      <div class="product__meta"><span class="product__price">${money(p.price)}</span><span>${p.stock ? (p.stock < 10 ? `осталось ${p.stock}` : 'в наличии') : 'нет в наличии'}</span></div>
      <button type="button" class="btn btn--outline btn--sm btn--block mt-1" data-add="${p.id}" ${p.stock ? '' : 'disabled'}>В корзину</button></div>`).join('');
    renderCart();
    const orders = d.orders.filter((o) => o.userId === me.id).sort((a, b) => b.date - a.date).slice(0, 8);
    $('#cOrders').innerHTML = orders.length ? `<div class="list">${orders.map(orderRow).join('')}</div>` : '<div class="empty">Заказов пока нет</div>';
  }
  function addToCart(id, delta) {
    const p = DB.getProduct(id);
    const q = (st.cart[id] || 0) + delta;
    if (q > p.stock) { U.toast(`В наличии только ${p.stock} шт.`, 'warning'); return; }
    if (q <= 0) delete st.cart[id]; else st.cart[id] = q;
    renderCart();
  }
  function renderCart() {
    const items = Object.entries(st.cart).map(([id, qty]) => ({ p: DB.getProduct(id), qty })).filter((x) => x.p);
    const total = items.reduce((a, x) => a + x.p.price * x.qty, 0);
    const s = DB.activeSessionOfUser(me.id);
    $('#cCart').innerHTML = `<div class="card__head"><h3 class="card__title">Корзина</h3>${items.length ? '<button type="button" class="btn btn--ghost btn--xs" id="cCartClear">Очистить</button>' : ''}</div>
      ${items.length ? `<div class="cart__items">${items.map(({ p, qty }) => `<div class="cart__item"><span>${p.emoji} ${esc(p.name)}</span>
        <span class="qty"><button type="button" data-qty="-1" data-id="${p.id}" aria-label="Меньше">−</button><span>${qty}</span><button type="button" data-qty="1" data-id="${p.id}" aria-label="Больше">+</button></span>
        <small>${money(p.price)} × ${qty}</small><b class="text-right">${money(p.price * qty)}</b></div>`).join('')}</div>` : '<div class="empty">Корзина пуста</div>'}
      <div class="cart__total"><span>Итого</span><span>${money(total)}</span></div>
      <p class="small muted">${s ? `🚚 Принесём к ПК #${s.pcNum}` : '🏪 Заберите заказ на баре'} · оплата с баланса (${money(me.balance)}) · +${Math.floor(total * DB.BONUS_RATE)} бонусов</p>
      <button type="button" class="btn btn--primary btn--block" id="cOrderBtn" ${items.length && total <= me.balance ? '' : 'disabled'}>${total > me.balance ? 'Недостаточно средств' : 'Оформить заказ'}</button>`;
  }
  function order() {
    const items = Object.entries(st.cart).map(([productId, qty]) => ({ productId, qty }));
    const s = DB.activeSessionOfUser(me.id);
    try {
      const o = DB.createOrder({ userId: me.id, items, pcNum: s ? s.pcNum : null });
      st.cart = {};
      U.toast(`Заказ №${o.num} принят${s ? `, принесём к ПК #${s.pcNum}` : ''}`, 'success');
      refresh();
    } catch (err) { U.toast(err.message, 'error'); }
  }

  /* ---------- История ---------- */
  function historyList() {
    const from = st.hFrom ? U.fromInputs(st.hFrom) : 0;
    const to = st.hTo ? U.fromInputs(st.hTo) + DB.DAY : Infinity;
    return DB.get().transactions.filter((t) => t.userId === me.id && (st.hType === 'all' || t.type === st.hType) && t.date >= from && t.date < to)
      .sort((a, b) => b.date - a.date);
  }
  function renderHistory() {
    const all = historyList();
    const pg = U.paginate(all, st.hPage, 12);
    st.hPage = pg.page;
    $('#cHTable').innerHTML = pg.items.length ? `<table class="table"><thead><tr><th>Дата</th><th>Операция</th><th>Описание</th><th>Способ</th><th class="num">Сумма</th></tr></thead><tbody>
      ${pg.items.map((t) => `<tr><td class="nowrap">${U.fmtDateTime(t.date)}</td><td>${esc(DB.TX_TYPES[t.type] || t.type)}</td>
        <td>${esc(t.desc)}${t.bonus ? ` <span class="badge badge--primary">+${t.bonus} Б</span>` : ''}</td><td class="muted">${esc(DB.METHODS[t.method] || t.method)}</td>
        <td class="num ${t.amount > 0 ? 'text-success' : ''}"><b>${t.amount > 0 ? '+' : '−'}${money(Math.abs(t.amount))}</b></td></tr>`).join('')}</tbody></table>`
      : '<div class="empty"><div class="empty__icon">🧾</div>Операций за выбранный период нет</div>';
    $('#cHPager').innerHTML = U.pagerHtml(pg);
    const inc = all.filter((t) => t.amount > 0).reduce((a, t) => a + t.amount, 0);
    const out = all.filter((t) => t.amount < 0).reduce((a, t) => a - t.amount, 0);
    $('#cHStats').innerHTML = `<span class="badge badge--success">Поступления: ${money(inc)}</span><span class="badge badge--danger">Списания: ${money(out)}</span>`;
  }
  function exportHistory() {
    const rows = [['Дата', 'Операция', 'Описание', 'Способ', 'Сумма, ₸']].concat(historyList().map((t) => [U.fmtDateTime(t.date), DB.TX_TYPES[t.type], t.desc, DB.METHODS[t.method] || t.method, t.amount]));
    U.download(`nexus_history_${U.toDateInput(Date.now())}.csv`, U.toCSV(rows), 'text/csv');
    U.toast('Файл с историей операций сохранён', 'success');
  }

  async function logout() {
    if (!(await U.confirm('Выйти из личного кабинета?', { okText: 'Выйти' }))) return;
    DB.logout();
    location.hash = '#/';
    U.toast('Вы вышли из аккаунта', 'info');
  }

  return { show, tick, refresh };
})();


/* =========================================================================
 *  ЭКРАН: панель администратора клуба
 * ========================================================================= */
const Admin = (() => {
  const { $, $$, esc, money } = U;
  const TITLES = {
    dashboard: 'Дашборд', map: 'Карта клуба', bookings: 'Бронирования', clients: 'Клиенты', bar: 'Бар и склад',
    tariffs: 'Тарифы и промокоды', finance: 'Финансы и смены', messages: 'Обращения', logs: 'Журнал действий', settings: 'Настройки', profile: 'Мой профиль',
  };
  let inited = false;
  let me = null;
  let sec = 'dashboard';
  const st = {
    mapZone: 'all', mapStatus: 'all', mapSearch: '', mapView: localStorage.getItem('nexus_amap_view') || 'plan',
    bkDate: '', bkStatus: 'active', bkSearch: '', bkPage: 1,
    clSearch: '', clFilter: 'all', clSort: 'name', clDir: 1, clPage: 1,
    barTab: 'orders', pos: {}, period: 'today', finType: 'all', finSearch: '', finPage: 1,
    logSearch: '', logPage: 1,
  };
  const statusBadge = (s) => { const [t, c] = DB.BOOKING_STATUS[s] || [s, 'muted']; return `<span class="badge badge--${c}">${t}</span>`; };
  const zoneName = (id) => (DB.getZone(id) || {}).name || '—';

  /* ---------- Инициализация ---------- */
  function init() {
    if (inited) return;
    inited = true;
    App.bindSidebar($('#view-admin'));
    $('#aLogout').addEventListener('click', async () => {
      if (!(await U.confirm('Выйти из панели управления?', { okText: 'Выйти' }))) return;
      DB.logout(); location.hash = '#/login';
    });
    window.addEventListener('resize', U.debounce(() => { if (App.current() === 'admin' && sec === 'dashboard') renderCharts(); }, 200));

    // Дашборд
    $('#aEnding').addEventListener('click', (e) => { const r = e.target.closest('[data-pc]'); if (r) openPc(r.dataset.pc); });

    // Карта
    $('#aMapZones').addEventListener('click', (e) => { const c = e.target.closest('[data-zone]'); if (c) { st.mapZone = c.dataset.zone; renderMap(); } });
    $('#aMapStatus').addEventListener('change', () => { st.mapStatus = $('#aMapStatus').value; renderMap(); });
    $('#aMapSearch').addEventListener('input', U.debounce(() => { st.mapSearch = $('#aMapSearch').value.trim().toLowerCase(); renderMap(); }, 150));
    $('#aMap').addEventListener('click', (e) => { const t = e.target.closest('[data-pc]'); if (t) openPc(t.dataset.pc); });
    FloorPlan.bindKeys($('#aMap'));
    $('#aMapView').addEventListener('click', (e) => {
      const b = e.target.closest('[data-view]');
      if (!b) return;
      st.mapView = b.dataset.view; localStorage.setItem('nexus_amap_view', st.mapView);
      renderMap();
    });

    // Бронирования
    $('#aBkNew').addEventListener('click', () => Booking.open({ admin: true, onDone: refresh }));
    $('#aBkDate').addEventListener('change', () => { st.bkDate = $('#aBkDate').value; st.bkPage = 1; renderBookings(); });
    $('#aBkStatus').addEventListener('change', () => { st.bkStatus = $('#aBkStatus').value; st.bkPage = 1; renderBookings(); });
    $('#aBkSearch').addEventListener('input', U.debounce(() => { st.bkSearch = $('#aBkSearch').value.trim().toLowerCase(); st.bkPage = 1; renderBookings(); }, 200));
    $('#aBkTable').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-cancel]');
      if (b) {
        const bk = DB.getBooking(b.dataset.cancel);
        if (!(await U.confirm(`Отменить бронь ПК #${bk.pcNum} (${bk.clientName}) на ${U.fmtDateTime(bk.start)}? Клиенту вернётся ${money(bk.price)}.`, { okText: 'Отменить бронь', danger: true }))) return;
        try { DB.cancelBooking(bk.id, { byAdmin: true }); U.toast('Бронь отменена, средства возвращены клиенту', 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
      }
      const p = e.target.closest('[data-page]');
      if (p && !p.disabled) { st.bkPage = Number(p.dataset.page); renderBookings(); }
    });

    // Клиенты
    $('#aClNew').addEventListener('click', () => clientForm());
    $('#aClSearch').addEventListener('input', U.debounce(() => { st.clSearch = $('#aClSearch').value.trim().toLowerCase(); st.clPage = 1; renderClients(); }, 200));
    $('#aClFilter').addEventListener('change', () => { st.clFilter = $('#aClFilter').value; st.clPage = 1; renderClients(); });
    $('#aClTable').addEventListener('click', (e) => {
      const th = e.target.closest('th[data-sort]');
      if (th) { const k = th.dataset.sort; st.clDir = st.clSort === k ? -st.clDir : 1; st.clSort = k; renderClients(); return; }
      const p = e.target.closest('[data-page]');
      if (p && !p.disabled) { st.clPage = Number(p.dataset.page); renderClients(); return; }
      const b = e.target.closest('[data-cl]');
      if (!b) return;
      const id = b.dataset.id;
      ({ view: clientView, topup: clientTopup, edit: (x) => clientForm(DB.getUser(x)), block: toggleBlock })[b.dataset.cl](id);
    });

    // Бар
    $('#aBarTabs').addEventListener('click', (e) => {
      const t = e.target.closest('[data-tab]');
      if (!t) return;
      st.barTab = t.dataset.tab;
      renderBar();
    });
    $('#aBarBody').addEventListener('click', barClick);

    // Тарифы
    $('#aZones').addEventListener('submit', (e) => {
      e.preventDefault();
      const f = e.target.closest('form[data-zone]');
      try {
        DB.updateZone(f.dataset.zone, { price: f.price.value, nightPrice: f.night.value, desc: f.desc.value.trim() });
        U.toast(`Тариф зоны «${zoneName(f.dataset.zone)}» сохранён`, 'success');
        renderTariffs();
      } catch (err) { U.toast(err.message, 'error'); }
    });
    $('#aPromoNew').addEventListener('click', () => promoForm());
    $('#aPromos').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-promo]');
      if (!b) return;
      const id = b.dataset.id;
      if (b.dataset.promo === 'toggle') { DB.togglePromo(id); renderTariffs(); }
      if (b.dataset.promo === 'edit') promoForm(DB.get().promos.find((p) => p.id === id));
      if (b.dataset.promo === 'del' && (await U.confirm('Удалить промокод без возможности восстановления?', { okText: 'Удалить', danger: true }))) { DB.deletePromo(id); renderTariffs(); U.toast('Промокод удалён', 'success'); }
    });

    // Финансы
    $('#aPeriod').addEventListener('click', (e) => { const c = e.target.closest('[data-period]'); if (c) { st.period = c.dataset.period; st.finPage = 1; renderFinance(); } });
    $('#aFinType').addEventListener('change', () => { st.finType = $('#aFinType').value; st.finPage = 1; renderFinance(); });
    $('#aFinSearch').addEventListener('input', U.debounce(() => { st.finSearch = $('#aFinSearch').value.trim().toLowerCase(); st.finPage = 1; renderFinance(); }, 200));
    $('#aFinPager').addEventListener('click', (e) => { const p = e.target.closest('[data-page]'); if (p && !p.disabled) { st.finPage = Number(p.dataset.page); renderFinance(); } });
    $('#aFinExport').addEventListener('click', exportFinance);
    $('#aShiftCard').addEventListener('click', (e) => { if (e.target.closest('[data-shift]')) shiftDialog(); });

    // Обращения
    $('#aMsgs').addEventListener('click', async (e) => {
      const b = e.target.closest('[data-msg]');
      if (!b) return;
      const id = b.dataset.id;
      if (b.dataset.msg === 'read') DB.markMessage(id, true);
      if (b.dataset.msg === 'unread') DB.markMessage(id, false);
      if (b.dataset.msg === 'del') { if (!(await U.confirm('Удалить обращение?', { okText: 'Удалить', danger: true }))) return; DB.deleteMessage(id); }
      refresh();
    });

    // Журнал
    $('#aLogSearch').addEventListener('input', U.debounce(() => { st.logSearch = $('#aLogSearch').value.trim().toLowerCase(); st.logPage = 1; renderLogs(); }, 200));
    $('#aLogPager').addEventListener('click', (e) => { const p = e.target.closest('[data-page]'); if (p && !p.disabled) { st.logPage = Number(p.dataset.page); renderLogs(); } });
    $('#aLogExport').addEventListener('click', () => {
      const rows = [['Дата', 'Пользователь', 'Действие']].concat(filteredLogs().map((l) => [U.fmtDateTime(l.date), l.actor, l.action]));
      U.download(`nexus_log_${U.toDateInput(Date.now())}.csv`, U.toCSV(rows), 'text/csv');
    });
    $('#aLogClear').addEventListener('click', async () => {
      if (!(await U.confirm('Очистить журнал действий? Это действие нельзя отменить.', { okText: 'Очистить', danger: true }))) return;
      DB.clearLogs(); renderLogs(); U.toast('Журнал очищен', 'success');
    });

    // Настройки
    U.phoneMask($('#asPhone'));
    $('#aSettingsForm').addEventListener('submit', (e) => {
      e.preventDefault();
      const f = e.target;
      let ok = U.setError(f.clubName, f.clubName.value.trim().length >= 2 ? '' : 'Минимум 2 символа');
      ok = U.setError(f.address, f.address.value.trim().length >= 5 ? '' : 'Укажите адрес') && ok;
      ok = U.setError(f.phone, U.V.phone(f.phone.value) ? '' : 'Формат: +7 (XXX) XXX-XX-XX') && ok;
      ok = U.setError(f.email, U.V.email(f.email.value) ? '' : 'Некорректный e-mail') && ok;
      if (!ok) return;
      DB.updateSettings({ clubName: f.clubName.value.trim(), address: f.address.value.trim(), metro: f.metro.value.trim(), phone: f.phone.value, email: f.email.value.trim(), hours: f.hours.value.trim() });
      U.toast('Настройки сохранены — изменения уже на сайте', 'success');
    });
    $('#aExport').addEventListener('click', () => {
      U.download(`nexus_backup_${U.toDateInput(Date.now())}.json`, DB.exportJSON(), 'application/json');
      U.toast('Резервная копия сохранена', 'success');
    });
    $('#aImport').addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = async () => {
        e.target.value = '';
        if (!(await U.confirm('Текущие данные будут заменены данными из файла. Продолжить?', { okText: 'Восстановить', danger: true }))) return;
        try { DB.importJSON(reader.result); U.toast('Данные восстановлены из резервной копии', 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
      };
      reader.readAsText(file);
    });
    $('#aReset').addEventListener('click', async () => {
      if (!(await U.confirm('Сбросить все данные к демонстрационным? Клиенты, операции и настройки будут перезаписаны.', { okText: 'Сбросить', danger: true }))) return;
      DB.reset();
      U.toast('Демо-данные восстановлены. Войдите заново.', 'success');
      DB.logout();
      location.hash = '#/login';
    });
  }

  /* ---------- Навигация ---------- */
  function show(section) {
    me = DB.guard('admin');
    if (!me) return;
    init();
    sec = TITLES[section] ? section : 'dashboard';
    $$('#view-admin .psec').forEach((s) => s.classList.toggle('is-active', s.id === `a-${sec}`));
    $$('#view-admin .side-link[data-sec]').forEach((a) => a.classList.toggle('is-active', a.dataset.sec === sec));
    $('#aTitle').textContent = TITLES[sec];
    document.title = `${TITLES[sec]} — NEXUS Control`;
    App.closeSidebar();
    if (sec === 'settings') fillSettings();
    refresh();
    if (sec === 'profile') Profile.render($('#aProfile'), me, { onChange: () => { me = DB.currentUser(); if (me) renderTop(); } });
    window.scrollTo(0, 0);
  }
  function refresh() {
    me = DB.currentUser();
    if (!me || me.role !== 'admin') { location.hash = '#/login'; return; }
    renderTop();
    ({
      dashboard: renderDashboard, map: renderMap, bookings: renderBookings, clients: renderClients, bar: renderBar,
      tariffs: renderTariffs, finance: renderFinance, messages: renderMessages, logs: renderLogs, settings: () => {}, profile: () => {},
    })[sec]();
  }
  let slow = 0;
  function tick(events) {
    const d = new Date();
    $('#aClock').textContent = `${U.pad(d.getHours())}:${U.pad(d.getMinutes())}:${U.pad(d.getSeconds())}`;
    if (events && events.length) {
      events.forEach((ev) => {
        if (ev.type === 'ended') U.toast(`ПК #${ev.pc.num}: время сеанса (${ev.session.clientName}) истекло`, 'warning', 6000);
        if (ev.type === 'started') U.toast(`ПК #${ev.pc.num}: запущен сеанс по брони (${ev.session.clientName})`, 'info', 6000);
        if (ev.type === 'missed') U.toast(`Бронь ПК #${ev.booking.pcNum} снята — неявка`, 'warning', 6000);
      });
      refresh();
      return;
    }
    // карта перерисовывается раз в 5 с (статусы «скоро бронь» / «заканчивается»)
    if (++slow % 5 === 0 && (sec === 'map' || sec === 'dashboard')) { if (sec === 'map') renderMap(); else renderDashLists(); }
  }

  function renderTop() {
    const k = DB.kpis();
    const sh = DB.get().shift;
    $('#aCntOrders').textContent = k.newOrders || '';
    $('#aCntMsg').textContent = k.unread || '';
    $('#aShift').innerHTML = sh.open
      ? `<span class="badge badge--success"><span class="dot"></span>Смена открыта с ${U.fmtTime(sh.openedAt)}</span>`
      : '<span class="badge badge--danger"><span class="dot"></span>Смена закрыта</span>';
    $('#aUserName').textContent = me.name;
    $('#aAvatar').innerHTML = U.avatarInner(me);
    $('#aLoadChip').textContent = `${k.busy}/${k.total} ПК`;
  }

  /* =====================================================================
   *  Дашборд
   * ===================================================================== */
  function renderDashboard() {
    const k = DB.kpis();
    const trend = k.delta >= 0 ? `<span class="trend-up">▲ ${k.delta}%</span>` : `<span class="trend-down">▼ ${Math.abs(k.delta)}%</span>`;
    $('#aKpis').innerHTML = `
      <div class="stat stat--accent"><div class="stat__label">Выручка сегодня</div><div class="stat__value">${money(k.todayRev)}</div>
        <div class="stat__sub">${trend} к вчера на это время (${money(k.yRev)})</div><span class="stat__icon">💰</span></div>
      <div class="stat"><div class="stat__label">Загрузка клуба</div><div class="stat__value">${k.load}%</div>
        <div class="progress mt-1"><div class="progress__bar" style="width:${k.load}%"></div></div>
        <div class="stat__sub">${k.busy} занято · ${k.free} свободно · ${k.maint} в сервисе</div><span class="stat__icon" style="--ic:rgba(255,77,109,.14)">🖥️</span></div>
      <div class="stat"><div class="stat__label">Сеансов сегодня</div><div class="stat__value">${k.todaySessions}</div>
        <div class="stat__sub">Средний чек ${money(k.avgCheck)}</div><span class="stat__icon" style="--ic:rgba(0,224,184,.14)">🎮</span></div>
      <div class="stat"><div class="stat__label">Брони на сегодня</div><div class="stat__value">${k.bookingsToday}</div>
        <div class="stat__sub"><a href="#/admin/bookings" class="text-primary">Открыть список →</a></div><span class="stat__icon" style="--ic:rgba(255,176,32,.14)">📅</span></div>
      <div class="stat"><div class="stat__label">Клиентов в базе</div><div class="stat__value">${k.clients}</div>
        <div class="stat__sub"><span class="trend-up">+${k.newClients}</span> за 7 дней</div><span class="stat__icon" style="--ic:rgba(56,189,248,.14)">👥</span></div>`;
    renderCharts();
    renderDashLists();
  }
  function renderCharts() {
    const rev = DB.revenueByDay(7);
    Charts.bar($('#chRevenue'), rev.labels, rev.values, { color: '#7c5cff', format: (v) => (v >= 1000 ? `${Math.round(v / 100) / 10}k ₸` : `${Math.round(v)} ₸`) });
    const load = DB.loadByHour(7);
    Charts.line($('#chLoad'), load.labels, load.values, { color: '#00e0b8', format: (v) => `${Math.round(v)}%`, labelEvery: 4, max: 100 });
    const zones = DB.zoneShare(30);
    const total = zones.reduce((a, z) => a + z.value, 0);
    Charts.donut($('#chZones'), zones, { centerTop: `${Math.round(total / 1000)}k ₸`, centerBottom: 'за 30 дней' });
    $('#zonesLegend').innerHTML = zones.map((z) => `<li><i style="background:${z.color}"></i><span>${esc(z.label)}</span><b>${total ? Math.round((z.value / total) * 100) : 0}%</b></li>`).join('');
  }
  function renderDashLists() {
    const d = DB.get();
    const active = d.sessions.filter((s) => s.status === 'active').sort((a, b) => a.end - b.end).slice(0, 6);
    $('#aEnding').innerHTML = active.length ? active.map((s) => `<div class="list__item" data-pc="${s.pcId}" style="cursor:pointer">
      <span class="avatar">#${s.pcNum}</span><div class="grow"><b>${esc(s.clientName)}</b><small>${esc(zoneName(s.zoneId))} · до ${U.fmtTime(s.end)}</small></div>
      <div class="list__meta mono ${s.end - Date.now() < 10 * DB.MIN ? 'text-warning' : ''}" data-countdown="${s.end}">${U.fmtDuration(s.end - Date.now())}</div></div>`).join('')
      : '<div class="empty">Активных сеансов нет</div>';
    $('#aEvents').innerHTML = d.logs.slice(0, 7).map((l) => `<div class="list__item"><div class="grow">${esc(l.action)}<small>${esc(l.actor)}</small></div>
      <div class="list__meta small muted">${U.relDay(l.date) === 'Сегодня' ? U.fmtTime(l.date) : U.fmtDateTime(l.date)}</div></div>`).join('') || '<div class="empty">Событий нет</div>';
    const orders = d.orders.filter((o) => o.status === 'new');
    $('#aDashOrders').innerHTML = orders.length ? orders.map((o) => `<div class="list__item"><span class="avatar">🍕</span><div class="grow"><b>№${o.num} · ${o.pcNum ? `ПК #${o.pcNum}` : 'на баре'}</b>
      <small>${esc(o.items.map((i) => `${i.name} × ${i.qty}`).join(', '))}</small></div><a href="#/admin/bar" class="btn btn--sm btn--outline">Выдать</a></div>`).join('')
      : '<div class="empty">Новых заказов нет 👌</div>';
  }

  /* =====================================================================
   *  Карта клуба и управление ПК
   * ===================================================================== */
  function renderMap() {
    const d = DB.get();
    const now = Date.now();
    $('#aMapZones').innerHTML = [`<button type="button" class="chip ${st.mapZone === 'all' ? 'is-active' : ''}" data-zone="all">Все</button>`]
      .concat(d.zones.map((z) => `<button type="button" class="chip ${st.mapZone === z.id ? 'is-active' : ''}" data-zone="${z.id}">${esc(z.name)}</button>`)).join('');
    const count = { free: 0, busy: 0, reserved: 0, maintenance: 0 };
    d.pcs.forEach((p) => { count[DB.pcState(p, now).status]++; });
    $('#aMapSummary').innerHTML = `<span class="badge badge--success">Свободно: ${count.free}</span><span class="badge badge--danger">Занято: ${count.busy}</span>
      <span class="badge badge--warning">Бронь в течение часа: ${count.reserved}</span><span class="badge">Сервис: ${count.maintenance}</span>`;
    const match = (p, s) => {
      if (st.mapZone !== 'all' && p.zoneId !== st.mapZone) return false;
      if (st.mapStatus !== 'all' && s.status !== st.mapStatus) return false;
      if (st.mapSearch) {
        const hay = `${p.num} ${s.session ? s.session.clientName : ''} ${s.booking ? s.booking.clientName : ''}`.toLowerCase();
        if (!hay.includes(st.mapSearch)) return false;
      }
      return true;
    };
    $$('#aMapView [data-view]').forEach((b) => { b.classList.toggle('is-active', b.dataset.view === st.mapView); b.setAttribute('aria-pressed', b.dataset.view === st.mapView); });
    if (st.mapView === 'plan') {
      $('#aMap').innerHTML = `<div class="floorplan-wrap card">${FloorPlan.svg({ admin: true, filter: match })}</div>`;
      return;
    }
    const html = d.zones.filter((z) => st.mapZone === 'all' || st.mapZone === z.id).map((z) => {
      const list = d.pcs.filter((p) => p.zoneId === z.id).filter((p) => {
        const s = DB.pcState(p, now);
        if (st.mapStatus !== 'all' && s.status !== st.mapStatus) return false;
        if (st.mapSearch) {
          const hay = `${p.num} ${s.session ? s.session.clientName : ''} ${s.booking ? s.booking.clientName : ''}`.toLowerCase();
          if (!hay.includes(st.mapSearch)) return false;
        }
        return true;
      });
      if (!list.length) return '';
      return `<div class="map-zone" style="--c:${z.color}"><div class="map-zone__head"><h3><i></i>${esc(z.name)}</h3>
        <span class="muted small">${z.price} ₸/ч · ночь ${z.nightPrice} ₸</span></div>
        <div class="pc-grid pc-grid--admin">${list.map((p) => adminTile(p, now)).join('')}</div></div>`;
    }).join('');
    $('#aMap').innerHTML = html || '<div class="empty card"><div class="empty__icon">🔎</div>Ничего не найдено</div>';
    U.updateTimers($('#aMap'));
  }
  function adminTile(p, now) {
    const s = DB.pcState(p, now);
    let info = 'Свободен'; let user = s.nextBooking ? `бронь ${U.relDay(s.nextBooking.start) === 'Сегодня' ? U.fmtTime(s.nextBooking.start) : U.fmtShortDate(s.nextBooking.start)}` : '';
    let cls = '';
    if (s.status === 'busy') {
      info = `<span data-countdown="${s.session.end}">${U.fmtDuration(s.session.end - now)}</span>`;
      user = esc(s.session.clientName);
      if (s.session.end - now < 10 * DB.MIN) cls = 'pc--ending';
    }
    if (s.status === 'reserved') { info = `Бронь ${U.fmtTime(s.booking.start)}`; user = esc(s.booking.clientName); }
    if (s.status === 'maintenance') { info = 'Обслуживание'; user = esc(p.note); }
    return `<button type="button" class="pc pc--${s.status} ${cls}" data-pc="${p.id}" aria-label="ПК ${p.num}: ${s.label}">
      <span class="pc__num">${p.num}</span><span class="pc__info">${info}</span><span class="pc__user">${user || '&nbsp;'}</span></button>`;
  }

  function openPc(pcId) {
    const pc = DB.getPc(pcId);
    const z = DB.getZone(pc.zoneId);
    const s = DB.pcState(pc);
    const m = U.modal({ title: `ПК #${pc.num} · ${z.name}`, body: '<div class="pc-panel"></div>', wide: s.status === 'busy' });
    const done = (msg) => { m.close(); U.toast(msg, 'success'); refresh(); };
    const fail = (err) => U.toast(err.message, 'error');
    const panel = m.$('.pc-panel');
    const upcoming = DB.get().bookings.filter((b) => b.pcId === pc.id && b.status === 'upcoming').sort((a, b) => a.start - b.start);
    const bookingsHtml = upcoming.length ? `<div><div class="section-label">Ближайшие брони</div><div class="list">${upcoming.slice(0, 3).map((b) =>
      `<div class="list__item"><div class="grow"><b>${esc(b.clientName)}</b><small>${U.relDay(b.start)}, ${U.fmtTime(b.start)}–${U.fmtTime(b.end)}</small></div><span class="badge badge--info">${money(b.price)}</span></div>`).join('')}</div></div>` : '';

    if (s.status === 'maintenance') {
      panel.innerHTML = `<div class="pc-panel__status"><div><div class="section-label">Статус</div><b>На обслуживании</b><div class="muted small">${esc(pc.note || 'Без комментария')}</div></div><span class="badge">Сервис</span></div>
        <div class="muted small">Характеристики: ${esc(z.specs.slice(0, 3).join(' · '))}</div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Закрыть</button><button type="button" class="btn btn--success" id="pcBack">Вернуть в работу</button></div>`;
      m.$('#pcBack').addEventListener('click', () => { try { DB.setMaintenance(pc.id, false); done(`ПК #${pc.num} снова доступен`); } catch (e) { fail(e); } });
      return;
    }

    if (s.status === 'busy') {
      const ss = s.session;
      const user = ss.userId ? DB.getUser(ss.userId) : null;
      const freeSame = DB.get().pcs.filter((p) => p.zoneId === pc.zoneId && p.id !== pc.id && DB.pcState(p).status === 'free');
      panel.innerHTML = `
        <div class="pc-panel__status"><div><div class="section-label">Осталось</div><div class="pc-panel__timer" data-countdown="${ss.end}">${U.fmtDuration(ss.end - Date.now())}</div></div>
          <span class="badge badge--danger"><span class="dot dot--pulse"></span>Занят</span></div>
        <div class="progress"><div class="progress__bar" data-progress="${ss.start}:${ss.end}"></div></div>
        <div class="grid grid-2">
          <dl class="kv"><dt>Клиент</dt><dd>${esc(ss.clientName)}</dd>
            ${user ? `<dt>Телефон</dt><dd>${esc(user.phone)}</dd><dt>Баланс</dt><dd>${money(user.balance)}</dd>` : '<dt>Тип</dt><dd>Гость без аккаунта</dd>'}
            <dt>Начало</dt><dd>${U.fmtTime(ss.start)}</dd><dt>Окончание</dt><dd>${U.fmtTime(ss.end)}</dd>
            <dt>Оплачено</dt><dd>${money(ss.price)} · ${esc(DB.METHODS[ss.method] || (ss.method === 'booking' ? 'Бронь' : ss.method))}</dd></dl>
          <div>
            <div class="section-label">Продлить сеанс</div>
            <div class="flex gap-1 wrap mb-2">
              <select class="input" id="pcExtH" style="flex:1;min-width:110px">${[1, 2, 3, 4].map((h) => `<option value="${h}">+${U.hoursLabel(h)}</option>`).join('')}</select>
              ${user ? '' : `<select class="input" id="pcExtM" style="flex:1;min-width:110px"><option value="cash">Наличные</option><option value="terminal">Терминал</option></select>`}
              <button type="button" class="btn btn--success" id="pcExt">Продлить</button>
            </div>
            <div class="muted small" id="pcExtPrice"></div>
            <div class="section-label mt-2">Пересадить на другой ПК</div>
            <div class="flex gap-1">
              <select class="input" id="pcMoveTo" style="flex:1" ${freeSame.length ? '' : 'disabled'}>${freeSame.length ? freeSame.map((p) => `<option value="${p.id}">ПК #${p.num}</option>`).join('') : '<option>Нет свободных ПК в зоне</option>'}</select>
              <button type="button" class="btn btn--outline" id="pcMove" ${freeSame.length ? '' : 'disabled'}>Пересадить</button>
            </div>
          </div>
        </div>
        <div><div class="section-label">Удалённое управление</div>
          <div class="remote">
            <button type="button" class="btn btn--outline" data-cmd="message"><span>💬</span>Сообщение</button>
            <button type="button" class="btn btn--outline" data-cmd="lock"><span>🔒</span>Блокировка</button>
            <button type="button" class="btn btn--outline" data-cmd="reboot"><span>🔄</span>Перезагрузка</button>
            <button type="button" class="btn btn--outline" data-cmd="shutdown"><span>⏻</span>Выключение</button>
          </div></div>
        ${bookingsHtml}
        <div class="pc-panel__status"><label class="checkbox"><input type="checkbox" id="pcRefund" checked> <span>Вернуть за неиспользованное время: <b id="pcRefundSum">${money(DB.refundEstimate(ss))}</b> ${user ? 'на баланс' : 'наличными'}</span></label>
          <button type="button" class="btn btn--danger-solid" id="pcStop">Завершить сеанс</button></div>`;
      const extPrice = () => {
        const h = Number(m.$('#pcExtH').value);
        m.$('#pcExtPrice').textContent = `Стоимость продления: ${money(DB.calcPrice({ zoneId: pc.zoneId, hours: h, user }).total)}${user ? ' — спишется с баланса клиента' : ''}`;
      };
      extPrice();
      m.$('#pcExtH').addEventListener('change', extPrice);
      m.$('#pcExt').addEventListener('click', () => {
        try { const p = DB.extendSession(pc.id, Number(m.$('#pcExtH').value), user ? 'balance' : m.$('#pcExtM').value); done(`Сеанс продлён, оплачено ${money(p)}`); } catch (e) { fail(e); }
      });
      m.$('#pcMove').addEventListener('click', () => {
        try { DB.moveSession(pc.id, m.$('#pcMoveTo').value); done('Клиент пересажен'); } catch (e) { fail(e); }
      });
      m.$$('[data-cmd]').forEach((b) => b.addEventListener('click', async () => {
        const cmd = b.dataset.cmd;
        if (cmd === 'message') {
          const mm = U.modal({ title: `Сообщение на ПК #${pc.num}`, body: `<form novalidate><div class="field"><label for="pcMsg">Текст сообщения на экране клиента</label><textarea class="input" id="pcMsg" maxlength="200">Уважаемый гость, до конца сеанса осталось 10 минут.</textarea></div><div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Отправить</button></div></form>` });
          mm.$('form').addEventListener('submit', (e) => {
            e.preventDefault();
            if (!mm.$('#pcMsg').value.trim()) { U.setError(mm.$('#pcMsg'), 'Введите текст'); return; }
            DB.remoteCommand(pc.id, 'message'); mm.close(); U.toast(`Сообщение отправлено на ПК #${pc.num}`, 'success');
          });
          return;
        }
        if (cmd !== 'lock' && !(await U.confirm(`${cmd === 'reboot' ? 'Перезагрузить' : 'Выключить'} ПК #${pc.num}? Несохранённый прогресс клиента может быть потерян.`, { okText: 'Выполнить', danger: true }))) return;
        DB.remoteCommand(pc.id, cmd);
        U.toast(`Команда отправлена на ПК #${pc.num}`, 'success');
      }));
      m.$('#pcRefund').addEventListener('change', () => { m.$('#pcRefundSum').style.opacity = m.$('#pcRefund').checked ? 1 : 0.4; });
      m.$('#pcStop').addEventListener('click', async () => {
        if (!(await U.confirm(`Завершить сеанс ${ss.clientName} на ПК #${pc.num}?`, { okText: 'Завершить', danger: true }))) return;
        try { const r = DB.stopSession(pc.id, { refund: m.$('#pcRefund').checked }); done(`Сеанс завершён${r ? `, возврат ${money(r)}` : ''}`); } catch (e) { fail(e); }
      });
      U.updateTimers(panel);
      return;
    }

    // Свободен / скоро бронь — запуск сеанса
    const clientsOpts = DB.clients().filter((u) => !u.blocked).map((u) => `<option value="${esc(u.login)}">${esc(u.name)} · ${esc(u.phone)} · ${money(u.balance)}</option>`).join('');
    const night = DB.nightAvailable();
    panel.innerHTML = `
      <div class="pc-panel__status"><div><div class="section-label">Статус</div><b>${s.status === 'reserved' ? `Забронирован с ${U.fmtTime(s.booking.start)} (${esc(s.booking.clientName)})` : 'Свободен'}</b></div>
        <span class="badge ${s.status === 'reserved' ? 'badge--warning' : 'badge--success'}">${s.label}</span></div>
      <form id="pcStart" novalidate>
        <div class="field"><span class="field__label">Кто играет</span><div class="tabs"><button type="button" class="tab is-active" data-who="client">Клиент с аккаунтом</button><button type="button" class="tab" data-who="guest">Гость</button></div></div>
        <div class="field" id="pcClientF"><label for="pcClient">Клиент</label><input class="input" id="pcClient" list="pcClients" placeholder="Логин, телефон или e-mail" autocomplete="off"><datalist id="pcClients">${clientsOpts}</datalist></div>
        <div class="field-row" id="pcGuestF" hidden>
          <div class="field"><label for="pcGuest">Имя гостя (необязательно)</label><input class="input" id="pcGuest" maxlength="30"></div>
          <div class="field"><label for="pcMethod">Оплата</label><select class="input" id="pcMethod"><option value="cash">Наличные</option><option value="terminal">Терминал (карта)</option></select></div>
        </div>
        <div class="field"><label for="pcHours">Тариф</label><select class="input" id="pcHours">
          ${Array.from({ length: 12 }, (_, i) => `<option value="${i + 1}" ${i === 1 ? 'selected' : ''}>${U.hoursLabel(i + 1)}${i + 1 >= 5 ? ' (−15%)' : i + 1 >= 3 ? ' (−10%)' : ''}</option>`).join('')}
          <option value="night" ${night ? '' : 'disabled'}>Ночной пакет до 08:00${night ? '' : ' — с 21:00'}</option></select></div>
        <div class="bk-status" id="pcAvail"></div>
        <div class="summary" id="pcSum"></div>
        <div class="modal__foot">
          <button type="button" class="btn btn--ghost" id="pcMaint">🔧 На обслуживание</button>
          <button type="button" class="btn btn--outline" id="pcBook">Забронировать</button>
          <button type="submit" class="btn btn--primary" id="pcGo">Запустить сеанс</button>
        </div>
      </form>
      ${bookingsHtml}`;
    let who = 'client';
    const calc = () => {
      const hv = m.$('#pcHours').value; const isNight = hv === 'night';
      const hours = isNight ? 10 : Number(hv);
      const user = who === 'client' ? DB.findClient(m.$('#pcClient').value) : null;
      const end = isNight ? DB.nightEnd() : Date.now() + hours * DB.HOUR;
      let err = DB.checkAvailability(pc.id, Date.now(), end);
      if (!err && who === 'client' && !user) err = 'Выберите клиента из списка или переключитесь на «Гость»';
      if (!err && user && DB.activeSessionOfUser(user.id)) err = `У клиента уже идёт сеанс на ПК #${DB.activeSessionOfUser(user.id).pcNum}`;
      const p = DB.calcPrice({ zoneId: pc.zoneId, hours, night: isNight, user });
      const lack = user && user.balance < p.total;
      m.$('#pcAvail').className = `bk-status ${err ? 'is-error' : 'is-ok'}`;
      m.$('#pcAvail').textContent = err || `Сеанс до ${U.fmtTime(end)}${U.startOfDay(end) !== U.startOfDay() ? ' (завтра)' : ''}`;
      m.$('#pcSum').innerHTML = `<div class="summary__row"><span>Стоимость</span><span>${money(p.base)}</span></div>
        ${p.pct ? `<div class="summary__row text-success"><span>Скидка (пакет ${p.pkg}% + уровень ${p.lvl}%)</span><span>−${money(p.discount)}</span></div>` : ''}
        <div class="summary__row summary__total"><span>К оплате</span><span>${money(p.total)}</span></div>
        ${user ? `<div class="summary__row muted"><span>Баланс клиента</span><span class="${lack ? 'text-danger' : ''}">${money(user.balance)}</span></div>` : ''}
        ${lack ? '<div class="summary__warn">Недостаточно средств — пополните баланс клиента в разделе «Клиенты» или оформите как гостя</div>' : ''}`;
      m.$('#pcGo').disabled = !!err || lack;
    };
    m.$$('[data-who]').forEach((b) => b.addEventListener('click', () => {
      who = b.dataset.who;
      m.$$('[data-who]').forEach((x) => x.classList.toggle('is-active', x === b));
      m.$('#pcClientF').hidden = who !== 'client';
      m.$('#pcGuestF').hidden = who !== 'guest';
      calc();
    }));
    ['#pcClient', '#pcHours'].forEach((q) => m.$(q).addEventListener('input', calc));
    calc();
    m.$('#pcStart').addEventListener('submit', (e) => {
      e.preventDefault();
      const hv = m.$('#pcHours').value;
      const user = who === 'client' ? DB.findClient(m.$('#pcClient').value) : null;
      try {
        DB.startSession({ pcId: pc.id, userId: user ? user.id : null, guestName: who === 'guest' ? m.$('#pcGuest').value : '', hours: hv === 'night' ? 10 : Number(hv), night: hv === 'night', method: m.$('#pcMethod').value });
        done(`Сеанс на ПК #${pc.num} запущен`);
      } catch (err) { fail(err); }
    });
    m.$('#pcBook').addEventListener('click', () => { m.close(); Booking.open({ admin: true, pcId: pc.id, onDone: refresh }); });
    m.$('#pcMaint').addEventListener('click', () => {
      m.close();
      const mm = U.modal({ title: `ПК #${pc.num} на обслуживание`, body: `<form novalidate><div class="field"><label for="mtNote">Причина</label><input class="input" id="mtNote" maxlength="80" placeholder="Например: не работает мышь"></div>
        ${upcoming.length ? `<div class="summary__warn mb-2">На этом ПК есть ${upcoming.length} ${U.plural(upcoming.length, ['бронь', 'брони', 'броней'])}. Не забудьте предупредить клиентов.</div>` : ''}
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--warning">Перевести</button></div></form>` });
      mm.$('form').addEventListener('submit', (e) => {
        e.preventDefault();
        const note = mm.$('#mtNote').value.trim();
        if (!note) { U.setError(mm.$('#mtNote'), 'Укажите причину'); return; }
        try { DB.setMaintenance(pc.id, true, note); mm.close(); U.toast(`ПК #${pc.num} переведён на обслуживание`, 'success'); refresh(); } catch (err) { fail(err); }
      });
    });
  }

  /* =====================================================================
   *  Бронирования
   * ===================================================================== */
  function renderBookings() {
    const groups = { active: ['upcoming', 'active'], upcoming: ['upcoming'], done: ['done'], cancelled: ['cancelled'], missed: ['missed'], all: Object.keys(DB.BOOKING_STATUS) };
    let list = DB.get().bookings.filter((b) => groups[st.bkStatus].includes(b.status));
    if (st.bkDate) { const d0 = U.fromInputs(st.bkDate); list = list.filter((b) => b.start < d0 + DB.DAY && b.end > d0); }
    if (st.bkSearch) list = list.filter((b) => `${b.clientName} ${b.pcNum}`.toLowerCase().includes(st.bkSearch));
    list.sort((a, b) => (st.bkStatus === 'active' || st.bkStatus === 'upcoming' ? a.start - b.start : b.start - a.start));
    const pg = U.paginate(list, st.bkPage, 10);
    st.bkPage = pg.page;
    $('#aBkTable').innerHTML = (pg.items.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Клиент</th><th>ПК</th><th>Дата</th><th>Время</th><th>Тариф</th><th class="num">Сумма</th><th>Создана</th><th>Статус</th><th></th></tr></thead><tbody>
      ${pg.items.map((b) => { const u = DB.getUser(b.userId); return `<tr><td><div class="user-cell"><span class="avatar">${esc(U.initials(b.clientName))}</span><div><b>${esc(b.clientName)}</b><br><small class="muted">${u ? esc(u.phone) : ''}</small></div></div></td>
        <td><b>#${b.pcNum}</b><br><small class="muted">${esc(zoneName(b.zoneId))}</small></td><td class="nowrap">${U.relDay(b.start)}</td><td class="nowrap">${U.fmtTime(b.start)}–${U.fmtTime(b.end)}</td>
        <td>${b.night ? 'Ночь' : U.hoursLabel(b.hours)}</td><td class="num">${money(b.price)}${b.refund ? `<br><small class="text-success">возврат ${money(b.refund)}</small>` : ''}</td>
        <td class="nowrap small muted">${U.fmtDateTime(b.createdAt)}<br>${b.createdBy === 'admin' ? 'администратором' : 'клиентом онлайн'}</td><td>${statusBadge(b.status)}</td>
        <td class="text-right">${b.status === 'upcoming' ? `<button type="button" class="btn btn--danger btn--xs" data-cancel="${b.id}">Отменить</button>` : ''}</td></tr>`; }).join('')}
      </tbody></table></div>` : '<div class="card empty"><div class="empty__icon">📅</div>Бронирований не найдено</div>') + U.pagerHtml(pg);
  }

  /* =====================================================================
   *  Клиенты
   * ===================================================================== */
  function renderClients() {
    let list = DB.clients();
    if (st.clFilter === 'active') list = list.filter((u) => DB.activeSessionOfUser(u.id));
    if (st.clFilter === 'blocked') list = list.filter((u) => u.blocked);
    if (st.clFilter === 'balance') list = list.filter((u) => u.balance > 0);
    if (st.clFilter === 'new') list = list.filter((u) => u.createdAt > Date.now() - 7 * DB.DAY);
    if (st.clSearch) list = list.filter((u) => `${u.name} ${u.login} ${u.phone} ${u.email}`.toLowerCase().includes(st.clSearch));
    const key = st.clSort;
    list.sort((a, b) => {
      const va = a[key]; const vb = b[key];
      return (typeof va === 'string' ? va.localeCompare(vb, 'ru') : va - vb) * st.clDir;
    });
    const pg = U.paginate(list, st.clPage, 10);
    st.clPage = pg.page;
    const th = (k, t, cls = '') => `<th data-sort="${k}" class="${cls} ${st.clSort === k ? (st.clDir > 0 ? 'sort-asc' : 'sort-desc') : ''}">${t}</th>`;
    $('#aClTable').innerHTML = `<div class="table-wrap"><table class="table"><thead><tr>${th('name', 'Клиент')}${th('phone', 'Телефон')}${th('balance', 'Баланс', 'num')}${th('bonus', 'Бонусы', 'num')}${th('totalSpent', 'Уровень', 'num')}${th('createdAt', 'Регистрация')}<th>Статус</th><th></th></tr></thead><tbody>
      ${pg.items.length ? pg.items.map((u) => { const lvl = DB.levelOf(u); const s = DB.activeSessionOfUser(u.id); return `<tr>
        <td><div class="user-cell">${U.avatar(u)}<div><b>${esc(u.name)}</b>${u.nick ? ` <span class="text-primary small">«${esc(u.nick)}»</span>` : ''}<br><small class="muted">@${esc(u.login)}</small></div></div></td>
        <td class="nowrap">${esc(u.phone)}</td><td class="num"><b>${money(u.balance)}</b></td><td class="num">${U.num(u.bonus)}</td>
        <td class="num"><span class="level-badge" style="--c:${lvl.color}">${lvl.name}</span><br><small class="muted">${money(u.totalSpent)}</small></td>
        <td class="nowrap">${U.fmtDate(u.createdAt)}</td>
        <td>${u.blocked ? '<span class="badge badge--danger">Заблокирован</span>' : s ? `<span class="badge badge--success">ПК #${s.pcNum}</span>` : '<span class="badge">Не в клубе</span>'}</td>
        <td><div class="actions"><button type="button" class="btn btn--xs btn--outline" data-cl="view" data-id="${u.id}">Профиль</button>
          <button type="button" class="btn btn--xs btn--success" data-cl="topup" data-id="${u.id}" ${u.blocked ? 'disabled' : ''}>+ ₸</button>
          <button type="button" class="btn btn--xs btn--ghost" data-cl="edit" data-id="${u.id}" aria-label="Редактировать">✎</button>
          <button type="button" class="btn btn--xs ${u.blocked ? 'btn--outline' : 'btn--danger'}" data-cl="block" data-id="${u.id}">${u.blocked ? 'Разблок.' : 'Блок'}</button></div></td></tr>`; }).join('')
      : '<tr><td colspan="8"><div class="empty">Клиенты не найдены</div></td></tr>'}</tbody></table></div>${U.pagerHtml(pg)}`;
  }
  function clientForm(u = null) {
    const m = U.modal({
      title: u ? `Редактирование: ${u.name}` : 'Новый клиент',
      body: `<form novalidate>
        <div class="field"><label for="cfN">ФИО</label><input class="input" id="cfN" value="${u ? esc(u.name) : ''}" maxlength="40"></div>
        <div class="field-row">
          <div class="field"><label for="cfP">Телефон</label><input class="input" id="cfP" value="${u ? esc(u.phone) : ''}"></div>
          <div class="field"><label for="cfE">E-mail</label><input class="input" id="cfE" type="email" value="${u ? esc(u.email) : ''}"></div>
        </div>
        ${u ? `<div class="field-row">
          <div class="field"><label for="cfNick">Никнейм</label><input class="input" id="cfNick" maxlength="20" value="${esc(u.nick || '')}"></div>
          <div class="field"><label for="cfB">Дата рождения</label><input class="input" id="cfB" type="date" max="${U.toDateInput(Date.now())}" value="${esc(u.birth || '')}"></div>
        </div>
        <div class="field-row">
          <div class="field"><label for="cfC">Город</label><select class="input" id="cfC"><option value="">Не указан</option>${Profile.CITIES.map((c) => `<option ${c === u.city ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select></div>
          <div class="field"><label for="cfG">Любимая игра</label><input class="input" id="cfG" list="cfGames" maxlength="30" value="${esc(u.game || '')}"><datalist id="cfGames">${Profile.GAMES.map((g) => `<option value="${esc(g)}">`).join('')}</datalist></div>
        </div>
        <div class="field"><label for="cfNote">Заметка администратора (клиент её не видит)</label><textarea class="input" id="cfNote" rows="2" maxlength="200">${esc(u.note || '')}</textarea></div>` : `
        <div class="field-row">
          <div class="field"><label for="cfL">Логин</label><input class="input" id="cfL" autocomplete="off"></div>
          <div class="field"><label for="cfPw">Временный пароль</label><input class="input mono" id="cfPw" value="nx${Math.floor(1000 + Math.random() * 9000)}a"></div>
        </div>`}
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">${u ? 'Сохранить' : 'Создать клиента'}</button></div></form>`,
    });
    U.phoneMask(m.$('#cfP'));
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      let ok = U.setError(m.$('#cfN'), U.V.name(m.$('#cfN').value) ? '' : 'Имя: 2–40 букв');
      ok = U.setError(m.$('#cfP'), U.V.phone(m.$('#cfP').value) ? '' : 'Введите номер полностью') && ok;
      ok = U.setError(m.$('#cfE'), !m.$('#cfE').value || U.V.email(m.$('#cfE').value) ? '' : 'Некорректный e-mail') && ok;
      if (!u) {
        ok = U.setError(m.$('#cfL'), U.V.login(m.$('#cfL').value) ? '' : 'Логин: 3–20 символов, латиница, цифры') && ok;
        ok = U.setError(m.$('#cfPw'), U.V.password(m.$('#cfPw').value) ? '' : 'Минимум 6 символов, буквы и цифры') && ok;
      }
      if (!ok) return;
      try {
        if (u) DB.adminUpdateClient(u.id, { name: m.$('#cfN').value, phone: m.$('#cfP').value, email: m.$('#cfE').value, note: m.$('#cfNote').value, nick: m.$('#cfNick').value, birth: m.$('#cfB').value, city: m.$('#cfC').value, game: m.$('#cfG').value });
        else DB.adminCreateClient({ name: m.$('#cfN').value, phone: m.$('#cfP').value, email: m.$('#cfE').value, login: m.$('#cfL').value, password: m.$('#cfPw').value });
        m.close();
        U.toast(u ? 'Данные клиента сохранены' : `Клиент создан. Логин: ${m.$('#cfL').value}`, 'success');
        refresh();
      } catch (err) { U.toast(err.message, 'error'); }
    });
  }
  function clientTopup(id) {
    const u = DB.getUser(id);
    const m = U.modal({
      title: `Пополнение: ${u.name}`,
      body: `<form novalidate><p class="muted">Текущий баланс: <b>${money(u.balance)}</b></p>
        <div class="amounts">${[1000, 2000, 5000, 10000, 20000].map((a) => `<button type="button" class="amount-btn" data-a="${a}">${U.num(a)} ₸</button>`).join('')}</div>
        <div class="field-row"><div class="field"><label for="tpA">Сумма, ₸</label><input class="input" id="tpA" type="number" min="500" max="200000" value="2000"></div>
          <div class="field"><label for="tpM">Способ оплаты</label><select class="input" id="tpM"><option value="cash">Наличные</option><option value="terminal">Терминал (карта)</option><option value="kaspi">Kaspi QR</option></select></div></div>
        <div class="field"><label for="tpP">Промокод (необязательно)</label><input class="input" id="tpP" style="text-transform:uppercase"></div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--success">Пополнить</button></div></form>`,
    });
    m.$$('[data-a]').forEach((b) => b.addEventListener('click', () => { m.$('#tpA').value = b.dataset.a; }));
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      try {
        const r = DB.topUp(u.id, m.$('#tpA').value, m.$('#tpM').value, m.$('#tpP').value.trim());
        m.close(); U.toast(`Баланс пополнен на ${money(r.amount + r.extra)}. Итого: ${money(r.balance)}`, 'success'); refresh();
      } catch (err) { U.toast(err.message, 'error'); }
    });
  }
  async function toggleBlock(id) {
    const u = DB.getUser(id);
    if (!(await U.confirm(u.blocked ? `Разблокировать ${u.name}?` : `Заблокировать ${u.name}? Клиент не сможет войти и бронировать.`, { okText: u.blocked ? 'Разблокировать' : 'Заблокировать', danger: !u.blocked }))) return;
    try { DB.setBlocked(id, !u.blocked); U.toast(u.blocked ? 'Клиент заблокирован' : 'Клиент разблокирован', 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
  }
  function clientView(id) {
    const u = DB.getUser(id);
    const d = DB.get();
    const lvl = DB.levelOf(u);
    const txs = d.transactions.filter((t) => t.userId === id).sort((a, b) => b.date - a.date).slice(0, 8);
    const visits = d.sessions.filter((s) => s.userId === id);
    const bks = d.bookings.filter((b) => b.userId === id);
    const s = DB.activeSessionOfUser(id);
    const m = U.modal({
      title: 'Карточка клиента', wide: true,
      body: `<div class="profile-head">${U.avatar(u, 'avatar--lg')}<div><h2>${esc(u.name)}${u.nick ? ` <span class="text-primary">«${esc(u.nick)}»</span>` : ''}</h2>
          <span class="level-badge" style="--c:${lvl.color}">${lvl.name} · −${lvl.discount}%</span> ${u.blocked ? '<span class="badge badge--danger">Заблокирован</span>' : ''} ${s ? `<span class="badge badge--success">Сейчас на ПК #${s.pcNum}</span>` : ''}</div></div>
        <div class="grid grid-3 mb-grid">
          <div class="stat"><div class="stat__label">Баланс</div><div class="stat__value">${money(u.balance)}</div></div>
          <div class="stat"><div class="stat__label">Бонусы</div><div class="stat__value">${U.num(u.bonus)}</div></div>
          <div class="stat"><div class="stat__label">Потрачено</div><div class="stat__value">${money(u.totalSpent)}</div></div>
        </div>
        <div class="grid grid-2 mb-grid">
          <dl class="kv"><dt>Логин</dt><dd>@${esc(u.login)}</dd><dt>Телефон</dt><dd><a href="tel:${esc(u.phone.replace(/[^\d+]/g, ''))}">${esc(u.phone)}</a></dd><dt>E-mail</dt><dd>${esc(u.email || '—')}</dd>
            <dt>Дата рождения</dt><dd>${u.birth ? `${U.fmtDate(U.fromInputs(u.birth))} (${Profile.ageOf(u.birth)} ${U.plural(Profile.ageOf(u.birth), ['год', 'года', 'лет'])})` : '—'}</dd><dt>Город</dt><dd>${esc(u.city || '—')}</dd><dt>Любимая игра</dt><dd>${esc(u.game || '—')}</dd>
            <dt>Регистрация</dt><dd>${U.fmtDate(u.createdAt)}</dd><dt>Последний вход</dt><dd>${u.lastLogin ? U.fmtDateTime(u.lastLogin) : '—'}</dd></dl>
          <dl class="kv"><dt>Визитов</dt><dd>${visits.length}</dd><dt>Часов в клубе</dt><dd>${visits.reduce((a, x) => a + (x.end - x.start), 0) / DB.HOUR | 0}</dd>
            <dt>Броней</dt><dd>${bks.length} (отмен: ${bks.filter((b) => b.status === 'cancelled').length})</dd><dt>Промокоды</dt><dd>${esc(u.promoUsed.join(', ') || '—')}</dd>
            <dt>Заметка</dt><dd>${esc(u.note || '—')}</dd></dl>
        </div>
        <div class="section-label">Последние операции</div>
        ${txs.length ? `<div class="table-wrap mb-grid"><table class="table"><tbody>${txs.map((t) => `<tr><td class="nowrap small">${U.fmtDateTime(t.date)}</td><td>${esc(t.desc)}</td><td class="num ${t.amount > 0 ? 'text-success' : ''}">${t.amount > 0 ? '+' : '−'}${money(Math.abs(t.amount))}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty">Операций нет</div>'}
        <div class="modal__foot">
          <button type="button" class="btn btn--ghost" data-v="reset">🔑 Сбросить пароль</button>
          <button type="button" class="btn btn--outline" data-v="adjust">Корректировка</button>
          <button type="button" class="btn btn--outline" data-v="edit">Редактировать</button>
          <button type="button" class="btn btn--success" data-v="topup" ${u.blocked ? 'disabled' : ''}>Пополнить</button>
        </div>`,
    });
    m.$$('[data-v]').forEach((b) => b.addEventListener('click', async () => {
      const v = b.dataset.v;
      if (v === 'topup') { m.close(); clientTopup(id); }
      if (v === 'edit') { m.close(); clientForm(u); }
      if (v === 'reset') {
        if (!(await U.confirm(`Сбросить пароль клиента ${u.name}? Будет создан временный пароль.`, { okText: 'Сбросить' }))) return;
        const temp = DB.resetPassword(id);
        U.modal({ title: 'Временный пароль', body: `<p class="muted">Сообщите клиенту временный пароль и попросите сменить его в личном кабинете:</p><p class="mono" style="font-size:26px;font-weight:800;text-align:center">${esc(temp)}</p><div class="modal__foot"><button type="button" class="btn btn--primary" data-close>Готово</button></div>` });
      }
      if (v === 'adjust') {
        m.close();
        const mm = U.modal({ title: `Корректировка баланса: ${u.name}`, body: `<form novalidate><p class="muted">Положительная сумма — начисление, отрицательная — списание. Используйте для исправления ошибок.</p>
          <div class="field"><label for="adA">Сумма, ₸</label><input class="input" id="adA" type="number" step="10" placeholder="например, -200"></div>
          <div class="field"><label for="adR">Причина</label><input class="input" id="adR" maxlength="80"></div>
          <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Применить</button></div></form>` });
        mm.$('form').addEventListener('submit', (e) => {
          e.preventDefault();
          if (!mm.$('#adR').value.trim()) { U.setError(mm.$('#adR'), 'Укажите причину'); return; }
          try { DB.adjustBalance(id, mm.$('#adA').value, mm.$('#adR').value.trim()); mm.close(); U.toast('Баланс скорректирован', 'success'); refresh(); } catch (err) { U.setError(mm.$('#adA'), err.message); }
        });
      }
    }));
  }

  /* =====================================================================
   *  Бар и склад
   * ===================================================================== */
  function renderBar() {
    const d = DB.get();
    const newCount = d.orders.filter((o) => o.status === 'new').length;
    $('#aBarTabs').innerHTML = [['orders', `Заказы${newCount ? ` (${newCount})` : ''}`], ['pos', 'Касса'], ['stock', 'Склад']]
      .map(([k, t]) => `<button type="button" class="tab ${st.barTab === k ? 'is-active' : ''}" data-tab="${k}">${t}</button>`).join('');
    if (st.barTab === 'orders') {
      const list = d.orders.slice().sort((a, b) => ((b.status === 'new') - (a.status === 'new')) || (b.date - a.date)).slice(0, 40);
      $('#aBarBody').innerHTML = list.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>№</th><th>Время</th><th>Клиент</th><th>Куда</th><th>Состав</th><th class="num">Сумма</th><th>Статус</th><th></th></tr></thead><tbody>
        ${list.map((o) => { const s = { new: ['Новый', 'warning'], done: ['Выдан', 'success'], cancelled: ['Отменён', 'danger'] }[o.status]; return `<tr>
          <td><b>${o.num}</b></td><td class="nowrap">${U.relDay(o.date) === 'Сегодня' ? U.fmtTime(o.date) : U.fmtDateTime(o.date)}</td><td>${esc(o.clientName)}</td>
          <td>${o.pcNum ? `<b>ПК #${o.pcNum}</b>` : 'Бар'}</td><td class="small">${esc(o.items.map((i) => `${i.name} × ${i.qty}`).join(', '))}</td>
          <td class="num">${money(o.total)}</td><td><span class="badge badge--${s[1]}">${s[0]}</span></td>
          <td><div class="actions">${o.status === 'new' ? `<button type="button" class="btn btn--xs btn--success" data-order="done" data-id="${o.id}">Выдан</button><button type="button" class="btn btn--xs btn--danger" data-order="cancelled" data-id="${o.id}">Отменить</button>` : ''}</div></td></tr>`; }).join('')}
        </tbody></table></div>` : '<div class="card empty"><div class="empty__icon">🍕</div>Заказов пока нет</div>';
    }
    if (st.barTab === 'pos') {
      const items = Object.entries(st.pos).map(([id, qty]) => ({ p: DB.getProduct(id), qty })).filter((x) => x.p);
      const total = items.reduce((a, x) => a + x.p.price * x.qty, 0);
      const opts = DB.clients().filter((u) => !u.blocked).map((u) => `<option value="${esc(u.login)}">${esc(u.name)} · ${money(u.balance)}</option>`).join('');
      $('#aBarBody').innerHTML = `<div class="shop-layout"><div class="products">${d.products.map((p) => `<div class="product ${p.stock ? '' : 'is-out'}">
          <div class="product__emoji">${p.emoji}</div><div class="product__name">${esc(p.name)}</div>
          <div class="product__meta"><span class="product__price">${money(p.price)}</span><span>${p.stock} шт.</span></div>
          <button type="button" class="btn btn--outline btn--sm btn--block mt-1" data-pos="${p.id}" data-q="1" ${p.stock ? '' : 'disabled'}>Добавить</button></div>`).join('')}</div>
        <div class="card cart"><div class="card__head"><h3 class="card__title">Чек</h3>${items.length ? '<button type="button" class="btn btn--ghost btn--xs" data-pos-clear>Очистить</button>' : ''}</div>
          ${items.length ? `<div class="cart__items">${items.map(({ p, qty }) => `<div class="cart__item"><span>${p.emoji} ${esc(p.name)}</span>
            <span class="qty"><button type="button" data-pos="${p.id}" data-q="-1" aria-label="Меньше">−</button><span>${qty}</span><button type="button" data-pos="${p.id}" data-q="1" aria-label="Больше">+</button></span>
            <small>${money(p.price)} × ${qty}</small><b class="text-right">${money(p.price * qty)}</b></div>`).join('')}</div>` : '<div class="empty">Добавьте товары</div>'}
          <div class="cart__total"><span>Итого</span><span>${money(total)}</span></div>
          <div class="field"><label for="posM">Оплата</label><select class="input" id="posM"><option value="cash">Наличные</option><option value="terminal">Терминал</option><option value="balance">С баланса клиента</option></select></div>
          <div class="field" id="posClientF" hidden><label for="posC">Клиент</label><input class="input" id="posC" list="posClients" placeholder="Логин клиента" autocomplete="off"><datalist id="posClients">${opts}</datalist></div>
          <button type="button" class="btn btn--primary btn--block" data-pos-pay ${items.length ? '' : 'disabled'}>Провести продажу</button></div></div>`;
      $('#posM').addEventListener('change', () => { $('#posClientF').hidden = $('#posM').value !== 'balance'; });
    }
    if (st.barTab === 'stock') {
      $('#aBarBody').innerHTML = `<div class="section__bar"><span class="muted">Товаров: ${d.products.length} · мало на складе: ${d.products.filter((p) => p.stock < 10).length}</span>
        <button type="button" class="btn btn--primary btn--sm" data-prod="new">+ Добавить товар</button></div>
        <div class="table-wrap"><table class="table"><thead><tr><th>Товар</th><th>Категория</th><th class="num">Цена</th><th class="num">Остаток</th><th class="num">Продано за 7 дн.</th><th></th></tr></thead><tbody>
        ${d.products.map((p) => { const sold = d.orders.filter((o) => o.date > Date.now() - 7 * DB.DAY && o.status !== 'cancelled').reduce((a, o) => a + o.items.filter((i) => i.productId === p.id).reduce((x, i) => x + i.qty, 0), 0); return `<tr>
          <td><span style="font-size:20px;margin-right:8px">${p.emoji}</span><b>${esc(p.name)}</b></td><td>${esc(p.category)}</td><td class="num">${money(p.price)}</td>
          <td class="num"><span class="badge ${p.stock === 0 ? 'badge--danger' : p.stock < 10 ? 'badge--warning' : 'badge--success'}">${p.stock} шт.</span></td><td class="num">${sold}</td>
          <td><div class="actions"><button type="button" class="btn btn--xs btn--success" data-prod="restock" data-id="${p.id}">+ Приход</button>
          <button type="button" class="btn btn--xs btn--ghost" data-prod="edit" data-id="${p.id}" aria-label="Редактировать">✎</button>
          <button type="button" class="btn btn--xs btn--danger" data-prod="del" data-id="${p.id}" aria-label="Удалить">✕</button></div></td></tr>`; }).join('')}</tbody></table></div>`;
    }
  }
  async function barClick(e) {
    const o = e.target.closest('[data-order]');
    if (o) {
      if (o.dataset.order === 'cancelled' && !(await U.confirm('Отменить заказ? Средства вернутся клиенту, товары — на склад.', { okText: 'Отменить заказ', danger: true }))) return;
      try { DB.setOrderStatus(o.dataset.id, o.dataset.order); U.toast(o.dataset.order === 'done' ? 'Заказ выдан' : 'Заказ отменён', 'success'); refresh(); } catch (err) { U.toast(err.message, 'error'); }
      return;
    }
    const p = e.target.closest('[data-pos]');
    if (p) {
      const prod = DB.getProduct(p.dataset.pos);
      const q = (st.pos[prod.id] || 0) + Number(p.dataset.q);
      if (q > prod.stock) { U.toast(`На складе только ${prod.stock} шт.`, 'warning'); return; }
      if (q <= 0) delete st.pos[prod.id]; else st.pos[prod.id] = q;
      const m = $('#posM') ? $('#posM').value : 'cash'; const c = $('#posC') ? $('#posC').value : '';
      renderBar();
      $('#posM').value = m; $('#posC').value = c; $('#posClientF').hidden = m !== 'balance';
      return;
    }
    if (e.target.closest('[data-pos-clear]')) { st.pos = {}; renderBar(); return; }
    if (e.target.closest('[data-pos-pay]')) {
      const method = $('#posM').value;
      let user = null;
      if (method === 'balance') { user = DB.findClient($('#posC').value); if (!user) { U.setError($('#posC'), 'Выберите клиента'); return; } }
      try {
        const ord = DB.createOrder({ userId: user ? user.id : null, items: Object.entries(st.pos).map(([productId, qty]) => ({ productId, qty })), method, byAdmin: true });
        st.pos = {};
        U.toast(`Продажа №${ord.num} на ${money(ord.total)} проведена`, 'success');
        refresh();
      } catch (err) { U.toast(err.message, 'error'); }
      return;
    }
    const pr = e.target.closest('[data-prod]');
    if (!pr) return;
    const act = pr.dataset.prod; const prod = pr.dataset.id ? DB.getProduct(pr.dataset.id) : null;
    if (act === 'new' || act === 'edit') productForm(prod);
    if (act === 'del') {
      if (!(await U.confirm(`Удалить товар «${prod.name}»?`, { okText: 'Удалить', danger: true }))) return;
      DB.deleteProduct(prod.id); U.toast('Товар удалён', 'success'); refresh();
    }
    if (act === 'restock') {
      const m = U.modal({ title: `Приход: ${prod.name}`, body: `<form novalidate><p class="muted">Сейчас на складе: <b>${prod.stock} шт.</b></p><div class="field"><label for="rsQ">Количество поступления</label><input class="input" id="rsQ" type="number" min="1" value="24"></div><div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--success">Оприходовать</button></div></form>` });
      m.$('form').addEventListener('submit', (ev) => { ev.preventDefault(); try { DB.restock(prod.id, m.$('#rsQ').value); m.close(); U.toast('Остаток обновлён', 'success'); refresh(); } catch (err) { U.setError(m.$('#rsQ'), err.message); } });
    }
  }
  function productForm(p = null) {
    const cats = [...new Set(DB.get().products.map((x) => x.category))];
    const m = U.modal({
      title: p ? 'Редактирование товара' : 'Новый товар',
      body: `<form novalidate>
        <div class="field-row"><div class="field" style="grid-column:span 1"><label for="pfN">Название</label><input class="input" id="pfN" maxlength="40" value="${p ? esc(p.name) : ''}"></div>
          <div class="field"><label for="pfE">Иконка (эмодзи)</label><input class="input" id="pfE" maxlength="4" value="${p ? esc(p.emoji) : '🛒'}"></div></div>
        <div class="field-row--3 field-row">
          <div class="field"><label for="pfC">Категория</label><input class="input" id="pfC" list="pfCats" value="${p ? esc(p.category) : 'Напитки'}"><datalist id="pfCats">${cats.map((c) => `<option value="${esc(c)}">`).join('')}</datalist></div>
          <div class="field"><label for="pfP">Цена, ₸</label><input class="input" id="pfP" type="number" min="1" value="${p ? p.price : ''}"></div>
          <div class="field"><label for="pfS">Остаток, шт.</label><input class="input" id="pfS" type="number" min="0" value="${p ? p.stock : 0}"></div></div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Сохранить</button></div></form>`,
    });
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      if (!m.$('#pfC').value.trim()) { U.setError(m.$('#pfC'), 'Укажите категорию'); return; }
      try {
        DB.saveProduct({ id: p ? p.id : null, name: m.$('#pfN').value.trim(), emoji: m.$('#pfE').value.trim() || '🛒', category: m.$('#pfC').value.trim(), price: Math.round(Number(m.$('#pfP').value)), stock: Math.floor(Number(m.$('#pfS').value)) });
        m.close(); U.toast('Товар сохранён', 'success'); refresh();
      } catch (err) { U.toast(err.message, 'error'); }
    });
  }

  /* =====================================================================
   *  Тарифы и промокоды
   * ===================================================================== */
  function renderTariffs() {
    const d = DB.get();
    $('#aZones').innerHTML = d.zones.map((z) => {
      const count = d.pcs.filter((p) => p.zoneId === z.id).length;
      return `<form class="card" data-zone="${z.id}" novalidate style="border-top:3px solid ${z.color}">
        <div class="card__head"><h3 class="card__title">${z.icon} ${esc(z.name)}</h3><span class="badge">${count} ${U.plural(count, ['место', 'места', 'мест'])}</span></div>
        <div class="field-row"><div class="field"><label>Цена за час, ₸</label><input class="input" name="price" type="number" min="10" value="${z.price}"></div>
          <div class="field"><label>Ночной пакет, ₸</label><input class="input" name="night" type="number" min="10" value="${z.nightPrice}"></div></div>
        <div class="field"><label>Описание на сайте</label><textarea class="input" name="desc" rows="3" maxlength="200">${esc(z.desc)}</textarea></div>
        <div class="flex justify-between items-center gap-1 wrap"><span class="muted small">3 ч: ${money(DB.calcPrice({ zoneId: z.id, hours: 3 }).total)} · 5 ч: ${money(DB.calcPrice({ zoneId: z.id, hours: 5 }).total)}</span>
        <button class="btn btn--primary btn--sm">Сохранить</button></div></form>`;
    }).join('');
    $('#aPromos').innerHTML = `<div class="table-wrap"><table class="table"><thead><tr><th>Код</th><th>Бонус</th><th class="num">Мин. сумма</th><th>Использование</th><th class="num">Применён</th><th>Статус</th><th></th></tr></thead><tbody>
      ${d.promos.map((p) => { const used = d.users.filter((u) => u.promoUsed.includes(p.code)).length + d.transactions.filter((t) => t.type === 'promo' && t.desc.endsWith(p.code) && !p.once).length; return `<tr>
        <td><b class="mono">${esc(p.code)}</b></td><td>${p.type === 'percent' ? `+${p.value}% к пополнению` : `+${money(p.value)}`}</td><td class="num">${money(p.minAmount)}</td>
        <td>${p.once ? 'Один раз на клиента' : 'Без ограничений'}</td><td class="num">${used}</td>
        <td><label class="switch"><input type="checkbox" data-promo="toggle" data-id="${p.id}" ${p.active ? 'checked' : ''} aria-label="Активен"><span class="switch__track"></span></label></td>
        <td><div class="actions"><button type="button" class="btn btn--xs btn--ghost" data-promo="edit" data-id="${p.id}">✎</button><button type="button" class="btn btn--xs btn--danger" data-promo="del" data-id="${p.id}">✕</button></div></td></tr>`; }).join('')}
      </tbody></table></div>`;
    $('#aLevels').innerHTML = DB.LEVELS.map((l) => { const n = DB.clients().filter((u) => DB.levelOf(u).name === l.name).length; return `<div class="list__item"><span class="level-badge" style="--c:${l.color}">${l.name}</span>
      <div class="grow"><small>от ${money(l.min)} потрачено</small></div><div class="list__meta"><b>−${l.discount}%</b><small>${n} ${U.plural(n, ['клиент', 'клиента', 'клиентов'])}</small></div></div>`; }).join('');
  }
  function promoForm(p = null) {
    const m = U.modal({
      title: p ? `Промокод ${p.code}` : 'Новый промокод',
      body: `<form novalidate>
        <div class="field-row"><div class="field"><label for="prC">Код</label><input class="input mono" id="prC" maxlength="16" style="text-transform:uppercase" value="${p ? esc(p.code) : ''}"></div>
          <div class="field"><label for="prT">Тип</label><select class="input" id="prT"><option value="percent" ${p && p.type === 'percent' ? 'selected' : ''}>Процент к пополнению</option><option value="fixed" ${p && p.type === 'fixed' ? 'selected' : ''}>Фиксированная сумма</option></select></div></div>
        <div class="field-row"><div class="field"><label for="prV">Размер (% или ₸)</label><input class="input" id="prV" type="number" min="1" value="${p ? p.value : 10}"></div>
          <div class="field"><label for="prM">Мин. сумма пополнения, ₸</label><input class="input" id="prM" type="number" min="500" value="${p ? p.minAmount : 3000}"></div></div>
        <label class="checkbox mb-2"><input type="checkbox" id="prO" ${!p || p.once ? 'checked' : ''}> <span>Один раз на клиента</span></label>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--primary">Сохранить</button></div></form>`,
    });
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      try {
        DB.savePromo({ id: p ? p.id : null, code: m.$('#prC').value, type: m.$('#prT').value, value: Number(m.$('#prV').value), minAmount: Math.max(500, Number(m.$('#prM').value) || 500), once: m.$('#prO').checked, active: p ? p.active : true });
        m.close(); U.toast('Промокод сохранён', 'success'); refresh();
      } catch (err) { U.setError(m.$('#prC'), err.message); }
    });
  }

  /* =====================================================================
   *  Финансы и смены
   * ===================================================================== */
  function periodRange() {
    const t0 = U.startOfDay();
    if (st.period === 'today') return [t0, Date.now() + 1];
    if (st.period === 'yesterday') return [t0 - DB.DAY, t0];
    if (st.period === 'week') return [t0 - 6 * DB.DAY, Date.now() + 1];
    if (st.period === 'shift') return [DB.get().shift.open ? DB.get().shift.openedAt : t0, Date.now() + 1];
    return [t0 - 29 * DB.DAY, Date.now() + 1];
  }
  function finList() {
    const [from, to] = periodRange();
    return DB.get().transactions.filter((t) => t.date >= from && t.date < to && (st.finType === 'all' || t.type === st.finType)
      && (!st.finSearch || `${t.desc} ${t.userId ? (DB.getUser(t.userId) || {}).name : 'гость'}`.toLowerCase().includes(st.finSearch))).sort((a, b) => b.date - a.date);
  }
  function renderFinance() {
    const sh = DB.get().shift;
    const [from, to] = periodRange();
    const r = DB.report(from, to);
    $$('#aPeriod [data-period]').forEach((c) => c.classList.toggle('is-active', c.dataset.period === st.period));
    if (sh.open) {
      const sr = DB.report(sh.openedAt);
      $('#aShiftCard').innerHTML = `<div><div class="section-label">Текущая смена</div><div class="big-num">Открыта с ${U.fmtTime(sh.openedAt)}</div><div class="muted small">${esc(sh.openedBy)} · ${U.relDay(sh.openedAt)}</div></div>
        <div><div class="section-label">Выручка смены</div><div class="big-num">${money(sr.revenue)}</div></div>
        <div><div class="section-label">Наличные в кассе (расчёт)</div><div class="big-num">${money(sh.cashStart + sr.cashIn - sr.cashOut)}</div><div class="muted small">на начало ${money(sh.cashStart)}</div></div>
        <button type="button" class="btn btn--danger" data-shift>Закрыть смену</button>`;
    } else {
      $('#aShiftCard').innerHTML = `<div><div class="section-label">Смена</div><div class="big-num text-danger">Закрыта</div><div class="muted small">Откройте смену, чтобы начать учёт наличных</div></div>
        <button type="button" class="btn btn--success" data-shift>Открыть смену</button>`;
    }
    const m = r.byMethod;
    $('#aFinStats').innerHTML = `
      <div class="stat stat--accent"><div class="stat__label">Выручка за период</div><div class="stat__value">${money(r.revenue)}</div><div class="stat__sub">${r.count} операций</div></div>
      <div class="stat"><div class="stat__label">Игровое время</div><div class="stat__value">${money(r.byType.session + r.byType.booking)}</div><div class="stat__sub">сеансы ${money(r.byType.session)} · брони ${money(r.byType.booking)}</div></div>
      <div class="stat"><div class="stat__label">Бар</div><div class="stat__value">${money(r.byType.shop)}</div><div class="stat__sub">возвраты <span class="text-danger">${money(-r.byType.refund)}</span></div></div>
      <div class="stat"><div class="stat__label">Пополнения балансов</div><div class="stat__value">${money(r.topups)}</div><div class="stat__sub">+ промо-бонусы ${money(r.promo)}</div></div>
      <div class="stat"><div class="stat__label">Поступления по способам</div><div class="stat__sub" style="display:grid;gap:4px;margin-top:0">
        ${['cash', 'terminal', 'card', 'kaspi'].map((k) => `<span class="flex justify-between"><span>${DB.METHODS[k]}</span><b>${money(m[k] || 0)}</b></span>`).join('')}</div></div>`;
    const all = finList();
    const pg = U.paginate(all, st.finPage, 12);
    st.finPage = pg.page;
    $('#aFinTable').innerHTML = pg.items.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Дата</th><th>Тип</th><th>Клиент</th><th>Описание</th><th>Способ</th><th>Кассир</th><th class="num">Сумма</th></tr></thead><tbody>
      ${pg.items.map((t) => { const u = t.userId ? DB.getUser(t.userId) : null; const rv = DB.revenueOf(t); return `<tr><td class="nowrap">${U.fmtDateTime(t.date)}</td><td>${esc(DB.TX_TYPES[t.type] || t.type)}</td>
        <td>${u ? esc(u.name) : '<span class="muted">Гость</span>'}</td><td class="small">${esc(t.desc)}</td><td class="muted">${esc(DB.METHODS[t.method] || t.method)}</td><td class="small muted">${esc(t.actor || '—')}</td>
        <td class="num"><b class="${rv > 0 || t.type === 'topup' ? 'text-success' : rv < 0 ? 'text-danger' : ''}">${money(t.type === 'topup' || t.type === 'promo' || t.type === 'bonus' || t.type === 'correction' ? t.amount : rv)}</b></td></tr>`; }).join('')}
      </tbody></table></div>` : '<div class="card empty">Операций за период нет</div>';
    $('#aFinPager').innerHTML = U.pagerHtml(pg);
    const shifts = DB.get().shifts;
    $('#aShifts').innerHTML = shifts.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Открыта</th><th>Закрыта</th><th>Кассир</th><th class="num">Выручка</th><th class="num">Касса (расчёт)</th><th class="num">Факт</th><th class="num">Расхождение</th></tr></thead><tbody>
      ${shifts.map((s) => `<tr><td class="nowrap">${U.fmtDateTime(s.openedAt)}</td><td class="nowrap">${U.fmtDateTime(s.closedAt)}</td><td>${esc(s.closedBy)}</td><td class="num">${money(s.revenue)}</td>
        <td class="num">${money(s.expected)}</td><td class="num">${money(s.cashActual)}</td><td class="num ${s.diff ? (s.diff > 0 ? 'text-success' : 'text-danger') : ''}">${s.diff > 0 ? '+' : ''}${money(s.diff)}</td></tr>`).join('')}</tbody></table></div>`
      : '<div class="empty">Закрытых смен пока нет</div>';
  }
  function shiftDialog() {
    const sh = DB.get().shift;
    if (!sh.open) {
      const m = U.modal({ title: 'Открытие смены', body: `<form novalidate><div class="field"><label for="shC">Наличные в кассе на начало смены, ₸</label><input class="input" id="shC" type="number" min="0" value="30000"></div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--success">Открыть смену</button></div></form>` });
      m.$('form').addEventListener('submit', (e) => { e.preventDefault(); try { DB.openShift(m.$('#shC').value); m.close(); U.toast('Смена открыта', 'success'); refresh(); } catch (err) { U.setError(m.$('#shC'), err.message); } });
      return;
    }
    const r = DB.report(sh.openedAt);
    const expected = sh.cashStart + r.cashIn - r.cashOut;
    const m = U.modal({
      title: 'Закрытие смены (Z-отчёт)',
      body: `<form novalidate><dl class="kv mb-2"><dt>Смена открыта</dt><dd>${U.fmtDateTime(sh.openedAt)}</dd><dt>Кассир</dt><dd>${esc(sh.openedBy)}</dd>
        <dt>Выручка (сеансы)</dt><dd>${money(r.byType.session + r.byType.booking)}</dd><dt>Выручка (бар)</dt><dd>${money(r.byType.shop)}</dd><dt>Возвраты</dt><dd class="text-danger">${money(r.byType.refund)}</dd>
        <dt>Пополнения балансов</dt><dd>${money(r.topups)}</dd><dt>Наличные: приход / расход</dt><dd>${money(r.cashIn)} / ${money(r.cashOut)}</dd><dt><b>Должно быть в кассе</b></dt><dd><b>${money(expected)}</b></dd></dl>
        <div class="field"><label for="shA">Фактически в кассе, ₸</label><input class="input" id="shA" type="number" min="0" value="${expected}"></div><div class="muted small" id="shDiff"></div>
        <div class="modal__foot"><button type="button" class="btn btn--outline" data-close>Отмена</button><button class="btn btn--danger-solid">Закрыть смену</button></div></form>`,
    });
    const diff = () => { const d = Number(m.$('#shA').value) - expected; m.$('#shDiff').innerHTML = d ? `Расхождение: <b class="${d > 0 ? 'text-success' : 'text-danger'}">${d > 0 ? '+' : ''}${money(d)}</b>` : 'Расхождений нет ✓'; };
    diff(); m.$('#shA').addEventListener('input', diff);
    m.$('form').addEventListener('submit', (e) => {
      e.preventDefault();
      try {
        const s = DB.closeShift(m.$('#shA').value);
        m.close();
        U.toast(`Смена закрыта. Выручка ${money(s.revenue)}`, 'success');
        const rows = [['Z-отчёт NEXUS'], ['Открыта', U.fmtDateTime(s.openedAt)], ['Закрыта', U.fmtDateTime(s.closedAt)], ['Кассир', s.closedBy], ['Выручка', s.revenue], ['Пополнения', s.topups], ['Касса расчёт', s.expected], ['Касса факт', s.cashActual], ['Расхождение', s.diff]];
        U.download(`z-report_${U.toDateInput(s.closedAt)}.csv`, U.toCSV(rows), 'text/csv');
        refresh();
      } catch (err) { U.setError(m.$('#shA'), err.message); }
    });
  }
  function exportFinance() {
    const rows = [['Дата', 'Тип', 'Клиент', 'Описание', 'Способ', 'Кассир', 'Сумма, ₸']].concat(finList().map((t) => [U.fmtDateTime(t.date), DB.TX_TYPES[t.type], t.userId ? (DB.getUser(t.userId) || {}).name : 'Гость', t.desc, DB.METHODS[t.method] || t.method, t.actor, t.amount]));
    U.download(`nexus_finance_${st.period}_${U.toDateInput(Date.now())}.csv`, U.toCSV(rows), 'text/csv');
    U.toast('Отчёт выгружен в CSV (открывается в Excel)', 'success');
  }

  /* =====================================================================
   *  Обращения, журнал, настройки
   * ===================================================================== */
  function renderMessages() {
    const list = DB.get().messages;
    $('#aMsgs').innerHTML = list.length ? list.map((m) => `<div class="msg ${m.read ? '' : 'is-unread'}">
      <div class="msg__head"><div><b>${esc(m.name)}</b> · <a href="tel:${esc(m.phone.replace(/[^\d+]/g, ''))}" class="text-primary">${esc(m.phone)}</a></div>
        <span class="muted small">${m.read ? '' : '<span class="badge badge--primary">Новое</span> '}${U.fmtDateTime(m.date)}</span></div>
      <p class="msg__text">${esc(m.text)}</p>
      <div class="msg__actions">${m.read ? `<button type="button" class="btn btn--xs btn--outline" data-msg="unread" data-id="${m.id}">Отметить непрочитанным</button>` : `<button type="button" class="btn btn--xs btn--success" data-msg="read" data-id="${m.id}">✓ Обработано</button>`}
        <button type="button" class="btn btn--xs btn--danger" data-msg="del" data-id="${m.id}">Удалить</button></div></div>`).join('')
      : '<div class="card empty"><div class="empty__icon">✉️</div>Обращений пока нет. Они приходят с формы на сайте.</div>';
  }
  function filteredLogs() { return DB.get().logs.filter((l) => !st.logSearch || `${l.action} ${l.actor}`.toLowerCase().includes(st.logSearch)); }
  function renderLogs() {
    const pg = U.paginate(filteredLogs(), st.logPage, 15);
    st.logPage = pg.page;
    $('#aLogTable').innerHTML = pg.items.length ? `<div class="table-wrap"><table class="table"><thead><tr><th>Дата и время</th><th>Пользователь</th><th>Действие</th></tr></thead><tbody>
      ${pg.items.map((l) => `<tr><td class="nowrap mono small">${U.fmtDateTime(l.date)}</td><td class="nowrap">${esc(l.actor)}</td><td>${esc(l.action)}</td></tr>`).join('')}</tbody></table></div>`
      : '<div class="card empty">Записей нет</div>';
    $('#aLogPager').innerHTML = U.pagerHtml(pg);
  }
  function fillSettings() {
    const s = DB.get().settings; const f = $('#aSettingsForm');
    ['clubName', 'address', 'metro', 'phone', 'email', 'hours'].forEach((k) => { f[k].value = s[k] || ''; });
    const d = DB.get();
    $('#aDataInfo').innerHTML = `<dl class="kv"><dt>Клиентов</dt><dd>${DB.clients().length}</dd><dt>Сеансов</dt><dd>${d.sessions.length}</dd><dt>Операций</dt><dd>${d.transactions.length}</dd>
      <dt>Объём данных</dt><dd>${(new Blob([localStorage.getItem('nexus_db_v1') || '']).size / 1024).toFixed(1)} КБ</dd></dl>`;
  }

  return { show, tick, refresh };
})();


/* =========================================================================
 *  МАРШРУТИЗАТОР ПРИЛОЖЕНИЯ (одностраничное приложение на hash-адресах)
 *  #/            — сайт клуба (#zones, #map … — якоря на сайте)
 *  #/login       — вход            #/register — регистрация
 *  #/cabinet/... — кабинет клиента #/admin/...  — панель администратора
 * ========================================================================= */
const App = (() => {
  const VIEWS = { landing: Landing, auth: Auth, cabinet: Cabinet, admin: Admin };
  let cur = null;
  let seconds = 0;

  function parse() {
    const h = location.hash || '';
    if (!h.startsWith('#/')) return { view: 'landing', arg: h.slice(1) };
    const parts = h.slice(2).split('?')[0].split('/').filter(Boolean);
    switch (parts[0]) {
      case 'login': return { view: 'auth', arg: 'login' };
      case 'register': return { view: 'auth', arg: 'register' };
      case 'cabinet': return { view: 'cabinet', arg: parts[1] || 'overview' };
      case 'admin': return { view: 'admin', arg: parts[1] || 'dashboard' };
      default: return { view: 'landing', arg: '' };
    }
  }

  function route() {
    const r = parse();
    if (cur !== r.view) {
      Object.keys(VIEWS).forEach((v) => { document.getElementById(`view-${v}`).hidden = v !== r.view; });
      document.body.dataset.view = r.view;
      cur = r.view;
      if (r.view === 'landing') document.title = 'NEXUS — компьютерный клуб 24/7 · Онлайн-бронирование ПК';
      if (r.view === 'auth') document.title = 'Вход и регистрация — NEXUS';
    }
    VIEWS[r.view].show(r.arg);
  }

  function bindSidebar(root) {
    const sb = root.querySelector('.sidebar');
    const ov = root.querySelector('.sidebar-overlay');
    root.querySelector('.side-toggle').addEventListener('click', () => { sb.classList.add('is-open'); ov.classList.add('is-open'); });
    ov.addEventListener('click', closeSidebar);
  }
  function closeSidebar() {
    document.querySelectorAll('.sidebar.is-open, .sidebar-overlay.is-open').forEach((el) => el.classList.remove('is-open'));
  }

  function start() {
    DB.init();
    window.addEventListener('hashchange', route);
    // Кнопки «Забронировать» в любом месте приложения
    document.addEventListener('click', (e) => {
      const b = e.target.closest('[data-book]');
      if (!b) return;
      e.preventDefault();
      if (cur !== 'landing' && cur !== 'cabinet') location.hash = '#/';
      Booking.open({ zoneId: b.dataset.book || null, onDone: () => { if (VIEWS[cur].refresh) VIEWS[cur].refresh(); else if (cur === 'landing') Landing.render(); } });
    });
    // Синхронизация между вкладками браузера
    DB.onChange((kind) => {
      if (kind === 'auth') { route(); return; }
      if (cur === 'landing') Landing.render();
      else if (VIEWS[cur].refresh) VIEWS[cur].refresh();
    });
    // Единый таймер: живые счётчики + автоматика клуба
    setInterval(() => {
      seconds++;
      U.updateTimers();
      const events = DB.tick();
      const slow = seconds % 5 === 0;
      if (VIEWS[cur] && VIEWS[cur].tick) VIEWS[cur].tick(events, slow);
    }, 1000);
    route();
  }

  return { start, current: () => cur, bindSidebar, closeSidebar };
})();

App.start();

