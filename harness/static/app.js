/* CISCN Harness Dashboard frontend (vanilla JS, zero external deps) */
'use strict';

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5.5c0 4.6-3 8-7 9.5-4-1.5-7-4.9-7-9.5V6z"/><path d="M8.8 12.2l2.2 2.2 4.2-4.8"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 10-2.3 5.7"/><path d="M20 4v7h-7"/></svg>',
  bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8a6 6 0 10-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/></svg>',
  bellOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M13.7 21a2 2 0 01-3.4 0"/><path d="M18.6 13.8A17 17 0 0118 8a6 6 0 00-9.3-5"/><path d="M6.3 6.3A6 6 0 006 8c0 7-3 7-3 9h14"/><path d="M3 3l18 18"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12l5 5L20 6"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M5 5l14 14M19 5L5 19"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l10 18H2z"/><path d="M12 9v5"/><circle cx="12" cy="17.3" r=".7" fill="currentColor"/></svg>',
  target: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/></svg>',
  flag: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21V4"/><path d="M5 5h11l-2 4 2 4H5"/></svg>',
  clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h4l11-11-4-4L4 16z"/><path d="M13.5 6.5l4 4"/></svg>',
  stop: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>',
  ban: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg>',
  note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v12H8l-4 4z"/><path d="M8 8h8M8 12h5"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 5l7 7-7 7"/></svg>',
  play: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M7 4l12 8-12 8z"/></svg>',
  layers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/><path d="M3 17l9 5 9-5"/></svg>',
  list: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3.5" cy="6" r="1" fill="currentColor"/><circle cx="3.5" cy="12" r="1" fill="currentColor"/><circle cx="3.5" cy="18" r="1" fill="currentColor"/></svg>',
  activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l3-8 4 16 3-8h6"/></svg>',
  terminal: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/></svg>',
  inbox: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16v15H4z"/><path d="M4 13h5l1.5 2h3L15 13h5"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><circle cx="12" cy="7.5" r=".8" fill="currentColor"/></svg>',
  chat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/></svg>',
  checkCircle: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M8 12.2l2.7 2.7L16.3 9"/></svg>',
  arrowRight: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
};

const STATUS_ORDER = ['todo', 'queued', 'running', 'solved', 'partial', 'stuck', 'needs_review', 'waiting_target', 'abandoned'];
const STATUS_LABELS = {
  todo: '待办', queued: '排队', running: '运行中', solved: '已解',
  partial: '部分', stuck: '卡住', needs_review: '待复核', waiting_target: '等靶机', abandoned: '放弃',
};
const STATUS_RANK = {
  running: 0, waiting_target: 1, stuck: 2, needs_review: 3, queued: 4, partial: 5, todo: 6, solved: 7, abandoned: 8,
};
const KIND_LABELS = { target: '待申请靶机', flag: '待提交 Flag', decision: '需要决策', other: '待处理' };
const EVENT_LABELS = {
  worker_started: 'Worker 启动', worker_spawned: '派生 Worker', worker_finished: 'Worker 结束',
  challenge_finalized: '题目定稿', flag_verified: 'Flag 验证', flag_ledger: 'Flag 账本',
  submission: '平台回执', status_changed: '状态变化', challenge_added: '新题目',
  challenge_removed: '题目移除', challenge_requeued: '重新排队', container_acquired: '申请靶机',
  container_released: '释放靶机', container_expired: '靶机过期', container_denied: '靶机被拒',
  target_granted: '已授靶机', target_released_by_ops: '释放靶机', flag_submission_result: '平台回执',
  consult_request_created: '顾问请求', consult_answered: '顾问回复', worker_stalled: 'Worker 停滞',
  container_lease_renewed: '续租靶机',
};
const ACTION_LABELS = {
  'target-grant': '申请靶机', 'target-release': '释放靶机', 'flag-result': '记录平台结果',
  'stop': '停止 Worker', 'requeue': '重新排队', 'note': '注入提示', 'abandon': '放弃题目',
  'set': '修改题目配置',
};

const state = {
  snapshot: null,
  serverOffset: 0,
  selectedCid: null,
  detail: null,
  detailLoading: false,
  detailVersionLoaded: null,
  detailRawLoaded: {},
  filters: { search: '', category: 'all', status: 'all', wave: 'all', sort: 'default' },
  soundEnabled: false,
  eventsInitialized: false,
  seenEventIds: new Set(),
  highlightedEventIds: new Set(),
  pendingInitialized: false,
  prevPendingKeys: new Set(),
  sse: null,
  pollingTimer: null,
  sseConnected: false,
  lastSnapshotAt: 0,
  categoriesInitialized: false,
  lastPendingSignature: null,
  lastChallengesSignature: null,
  lastEventsSignature: null,
  busy: false,
  chatMetaSig: null,
  chatVersion: null,
  chatSending: false,
};

/* ------------------------------------------------------------------ */
/* DOM & format helpers                                               */
/* ------------------------------------------------------------------ */

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'html') el.innerHTML = v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'disabled') { if (v) el.disabled = true; }
      else if (k === 'checked' || k === 'open' || k === 'selected') { if (v) el[k] = true; }
      else el.setAttribute(k, v === true ? '' : String(v));
    }
  }
  const append = (c) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(append); return; }
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  children.forEach(append);
  return el;
}

function icon(name, cls) {
  const span = document.createElement('span');
  span.className = 'icon' + (cls ? ' ' + cls : '');
  span.innerHTML = ICONS[name] || '';
  return span;
}

function $id(id) { return document.getElementById(id); }
function clearEl(el) { while (el && el.firstChild) el.removeChild(el.firstChild); return el; }

function serverNow() {
  return Date.now() / 1000 + state.serverOffset;
}

function pad2(n) { return String(n).padStart(2, '0'); }

function fmtHMS(sec) {
  if (sec === null || sec === undefined || !isFinite(sec)) return '--:--:--';
  let total = Math.max(0, Math.floor(sec));
  const hh = Math.floor(total / 3600);
  const mm = Math.floor((total % 3600) / 60);
  const ss = total % 60;
  return `${pad2(hh)}:${pad2(mm)}:${pad2(ss)}`;
}

function fmtDur(sec) {
  if (sec === null || sec === undefined || !isFinite(sec)) return '—';
  let total = Math.max(0, Math.floor(sec));
  const hh = Math.floor(total / 3600);
  const mm = Math.floor((total % 3600) / 60);
  const ss = total % 60;
  if (hh > 0) return `${hh}:${pad2(mm)}:${pad2(ss)}`;
  return `${mm}:${pad2(ss)}`;
}

function fmtDurLong(sec) {
  if (sec === null || sec === undefined || !isFinite(sec)) return '—';
  let total = Math.max(0, Math.floor(sec));
  if (total < 60) return `${total} 秒`;
  const m = Math.floor(total / 60);
  const s = total % 60;
  if (m < 60) return s ? `${m} 分 ${s} 秒` : `${m} 分钟`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return rm ? `${h} 小时 ${rm} 分` : `${h} 小时`;
}

function fmtRel(epoch, now) {
  if (epoch === null || epoch === undefined || !isFinite(epoch)) return '—';
  const ref = now === undefined ? serverNow() : now;
  const diff = ref - epoch;
  if (diff < 0) {
    const d = Math.abs(diff);
    if (d < 60) return `${Math.floor(d)} 秒后`;
    if (d < 3600) return `${Math.floor(d / 60)} 分钟后`;
    return `${Math.floor(d / 3600)} 小时后`;
  }
  if (diff < 8) return '刚刚';
  if (diff < 60) return `${Math.floor(diff)} 秒前`;
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}

function fmtNumber(n) {
  const num = Number(n || 0);
  return num.toLocaleString('zh-CN');
}

function fmtTokens(n) {
  const num = Number(n || 0);
  if (num >= 1000000) return `${(num / 1000000).toFixed(2)}M`;
  if (num >= 10000) return `${(num / 1000).toFixed(1)}K`;
  return fmtNumber(num);
}

function fmtRate(n) {
  const num = Number(n || 0);
  if (num >= 10000) return `${(num / 1000).toFixed(1)}K/min`;
  if (num >= 100) return `${Math.round(num)}/min`;
  return `${num.toFixed(1)}/min`;
}

function fmtConfidence(v) {
  if (v === null || v === undefined || v === '') return '';
  const s = String(v).toLowerCase();
  if (s === 'high') return '高';
  if (s === 'medium' || s === 'med') return '中';
  if (s === 'low') return '低';
  return String(v);
}

function fmtClock(epoch) {
  if (!epoch || !isFinite(epoch)) return '--:--:--';
  const d = new Date(epoch * 1000);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function fmtClockFull(epoch) {
  const d = epoch ? new Date(epoch * 1000) : new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function flagShort(f, max) {
  const s = String(f || '');
  const lim = max || 44;
  return s.length > lim ? s.slice(0, lim) + '…' : s;
}

function statusBadge(status, labelOverride) {
  const st = status || 'todo';
  return h('span', { class: `badge status-badge status-${st}` },
    h('span', { class: 'dot' }),
    labelOverride || STATUS_LABELS[st] || st
  );
}

function copyText(text) {
  const done = () => toast('已复制到剪贴板', 'info', { duration: 1800 });
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
  } else {
    fallbackCopy(text, done);
  }
}

function fallbackCopy(text, done) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    done();
  } catch (e) {
    toast('复制失败，请手动选择文本', 'error');
  }
}

/* ------------------------------------------------------------------ */
/* Toast / sound / modal                                              */
/* ------------------------------------------------------------------ */

function toast(message, type, opts) {
  type = type || 'info';
  const options = opts || {};
  const root = $id('toast-root');
  const iconName = type === 'success' ? 'checkCircle' : type === 'error' ? 'alert' : type === 'warn' ? 'alert' : 'info';
  const el = h('div', { class: `toast t-${type}` },
    icon(iconName, 'toast-icon'),
    h('div', { class: 'toast-msg', text: message })
  );
  root.appendChild(el);
  while (root.children.length > 6) root.removeChild(root.firstChild);
  const dur = options.duration || (type === 'error' ? 6500 : 4000);
  setTimeout(() => {
    el.classList.add('out');
    setTimeout(() => { if (el.parentNode) el.parentNode.removeChild(el); }, 240);
  }, dur);
}

let audioCtx = null;
function beep(kind) {
  if (!state.soundEnabled) return;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    if (!audioCtx) audioCtx = new AC();
    if (audioCtx.state === 'suspended') audioCtx.resume();
    const osc = audioCtx.createOscillator();
    const gain = audioCtx.createGain();
    osc.type = 'sine';
    const freq = kind === 'flag' ? 880 : kind === 'pending' ? 660 : 520;
    osc.frequency.value = freq;
    const t = audioCtx.currentTime;
    gain.gain.setValueAtTime(0.0001, t);
    gain.gain.exponentialRampToValueAtTime(0.075, t + 0.012);
    gain.gain.exponentialRampToValueAtTime(0.0001, t + 0.3);
    osc.connect(gain).connect(audioCtx.destination);
    osc.start(t);
    if (kind === 'flag') {
      const osc2 = audioCtx.createOscillator();
      const g2 = audioCtx.createGain();
      osc2.type = 'sine';
      osc2.frequency.value = 1174;
      g2.gain.setValueAtTime(0.0001, t + 0.11);
      g2.gain.exponentialRampToValueAtTime(0.06, t + 0.13);
      g2.gain.exponentialRampToValueAtTime(0.0001, t + 0.42);
      osc2.connect(g2).connect(audioCtx.destination);
      osc2.start(t + 0.11);
      osc2.stop(t + 0.45);
    }
    osc.stop(t + 0.34);
  } catch (e) { /* audio is optional */ }
}

function setupSoundToggle() {
  const btn = $id('sound-toggle');
  const sync = () => {
    btn.classList.toggle('sound-on', state.soundEnabled);
    btn.setAttribute('aria-pressed', state.soundEnabled ? 'true' : 'false');
    $id('sound-icon').innerHTML = state.soundEnabled ? ICONS.bell : ICONS.bellOff;
    $id('sound-text').textContent = state.soundEnabled ? '提示音 开' : '提示音 关';
  };
  try { state.soundEnabled = localStorage.getItem('ciscn_dash_sound') === '1'; } catch (e) { state.soundEnabled = false; }
  sync();
  btn.addEventListener('click', () => {
    state.soundEnabled = !state.soundEnabled;
    try { localStorage.setItem('ciscn_dash_sound', state.soundEnabled ? '1' : '0'); } catch (e) {}
    sync();
    if (state.soundEnabled) beep('info');
    toast(state.soundEnabled ? '提示音已开启' : '提示音已静音', 'info', { duration: 1800 });
  });
}

function closeModal() {
  const root = $id('modal-root');
  if (root._onKey) {
    document.removeEventListener('keydown', root._onKey);
    root._onKey = null;
  }
  root.classList.add('hidden');
  clearEl(root);
}

function openModal(opts) {
  const root = $id('modal-root');
  closeModal();
  clearEl(root);
  const errorBox = h('div', { class: 'modal-error hidden' });
  const submitBtn = h('button', { class: 'btn ' + (opts.submitClass || 'btn-primary'), type: 'submit' }, opts.submitLabel || '确认');
  const cancelBtn = h('button', { class: 'btn btn-ghost', type: 'button', onclick: closeModal }, '取消');
  const inputs = {};
  const fields = opts.fields || [];
  const box = h('form', { class: 'modal' },
    h('div', { class: 'modal-head' }, h('div', { class: 'modal-title', text: opts.title || '' })),
    opts.description ? h('div', { class: 'modal-desc', text: opts.description }) : null
  );

  fields.forEach((f) => {
    const label = h('label', { for: 'modal-' + f.name, text: f.label || f.name });
    let input;
    if (f.type === 'textarea') {
      input = h('textarea', { id: 'modal-' + f.name, name: f.name, placeholder: f.placeholder || '' });
      input.value = f.value === null || f.value === undefined ? '' : String(f.value);
    } else if (f.type === 'select') {
      input = h('select', { id: 'modal-' + f.name, name: f.name });
      (f.options || []).forEach((opt) => {
        const o = typeof opt === 'string' ? { value: opt, label: opt } : opt;
        const option = h('option', { value: o.value, text: o.label || o.value });
        if (String(o.value) === String(f.value === undefined ? '' : f.value)) option.selected = true;
        input.appendChild(option);
      });
    } else {
      input = h('input', {
        id: 'modal-' + f.name,
        name: f.name,
        type: f.type || 'text',
        placeholder: f.placeholder || '',
        value: f.value === null || f.value === undefined ? '' : String(f.value),
      });
      if (f.min !== undefined) input.setAttribute('min', f.min);
      if (f.max !== undefined) input.setAttribute('max', f.max);
    }
    inputs[f.name] = input;
    box.appendChild(h('div', { class: 'modal-field' }, label, input));
  });
  box.appendChild(errorBox);
  box.appendChild(h('div', { class: 'modal-actions' }, cancelBtn, submitBtn));
  root.appendChild(box);
  root.classList.remove('hidden');
  setTimeout(() => { const first = box.querySelector('input, textarea, select'); if (first) first.focus(); }, 30);

  const onKey = (ev) => { if (ev.key === 'Escape') closeModal(); };
  root._onKey = onKey;
  document.addEventListener('keydown', onKey);
  root.onclick = (ev) => { if (ev.target === root) closeModal(); };
  box.onsubmit = async (ev) => {
    ev.preventDefault();
    const values = {};
    fields.forEach((f) => { values[f.name] = inputs[f.name].value; });
    errorBox.classList.add('hidden');
    submitBtn.disabled = true;
    const oldLabel = submitBtn.textContent;
    submitBtn.textContent = '处理中…';
    try {
      await opts.onSubmit(values);
      document.removeEventListener('keydown', onKey);
      closeModal();
    } catch (err) {
      errorBox.textContent = err && err.message ? err.message : String(err);
      errorBox.classList.remove('hidden');
      submitBtn.disabled = false;
      submitBtn.textContent = oldLabel;
    }
  };
}

function openConfirm(opts) {
  return new Promise((resolve) => {
    openModal({
      title: opts.title || '确认操作',
      description: opts.message || '',
      fields: [],
      submitLabel: opts.confirmLabel || '确认',
      submitClass: opts.danger ? 'btn-danger' : 'btn-primary',
      onSubmit: async () => { resolve(true); },
    });
    // If cancelled/closed, resolve(false)
    const root = $id('modal-root');
    const obs = new MutationObserver(() => {
      if (root.classList.contains('hidden')) {
        obs.disconnect();
        resolve(false);
      }
    });
    obs.observe(root, { attributes: true, attributeFilter: ['class'] });
  });
}

/* ------------------------------------------------------------------ */
/* API / streaming                                                    */
/* ------------------------------------------------------------------ */

async function apiGet(path) {
  const res = await fetch(path, { cache: 'no-store' });
  let data = null;
  try { data = await res.json(); } catch (e) { data = { ok: false, error: `HTTP ${res.status}` }; }
  if (!res.ok || data.ok === false) {
    throw new Error((data && data.error) || `HTTP ${res.status}`);
  }
  return data;
}

async function opsRequest(action, payload) {
  const res = await fetch('/api/ops/' + encodeURIComponent(action), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload || {}),
  });
  let data = null;
  try { data = await res.json(); } catch (e) { data = { ok: false, error: `HTTP ${res.status}` }; }
  if (!res.ok || !data.ok) {
    const parts = [data && data.error, data && data.stderr, data && data.stdout]
      .filter((x) => typeof x === 'string' && x.trim());
    throw new Error(parts.join('\n') || `HTTP ${res.status}`);
  }
  return data;
}

async function runOp(btn, action, payload, opts) {
  const options = opts || {};
  if (options.confirm) {
    const ok = await openConfirm({
      title: options.confirmTitle || ('确认' + (ACTION_LABELS[action] || action)),
      message: options.confirm,
      confirmLabel: options.confirmLabel || '确认执行',
      danger: !!options.danger,
    });
    if (!ok) return null;
  }
  if (btn) { btn.disabled = true; btn.classList.add('loading'); }
  try {
    const data = await opsRequest(action, payload);
    toast(`操作成功：${ACTION_LABELS[action] || action}`, 'success');
    await refreshNow();
    return data;
  } catch (err) {
    toast(`操作失败：${err.message || err}`, 'error', { duration: 7500 });
    return null;
  } finally {
    if (btn) { btn.disabled = false; btn.classList.remove('loading'); }
  }
}

async function refreshNow() {
  await fetchSnapshot(false);
  if (state.selectedCid) await loadDetail(state.selectedCid, { silent: true });
}

function setConn(cls, text) {
  const el = $id('conn-state');
  el.className = 'conn conn-' + cls;
  $id('conn-text').textContent = text;
}

function showErrorBanner(msg) {
  const b = $id('error-banner');
  $id('error-banner-text').textContent = msg || '连接失败';
  b.classList.remove('hidden');
}

function hideErrorBanner() {
  $id('error-banner').classList.add('hidden');
}

async function fetchSnapshot(isPoll) {
  try {
    const data = await apiGet('/api/snapshot');
    onSnapshot(data);
    if (!state.sseConnected) setConn(isPoll ? 'live' : 'connecting', isPoll ? '轮询中' : '连接中…');
    hideErrorBanner();
    return true;
  } catch (err) {
    setConn('offline', '离线');
    showErrorBanner(`无法获取快照：${err.message || err}`);
    return false;
  }
}

function startPolling() {
  if (state.pollingTimer) return;
  fetchSnapshot(true);
  state.pollingTimer = setInterval(() => fetchSnapshot(true), 2000);
}

function stopPolling() {
  if (state.pollingTimer) {
    clearInterval(state.pollingTimer);
    state.pollingTimer = null;
  }
}

function connectSSE() {
  if (!window.EventSource) { startPolling(); return; }
  try {
    const es = new EventSource('/api/stream');
    state.sse = es;
    es.onopen = () => {
      state.sseConnected = true;
      setConn('live', '实时连接');
      stopPolling();
      hideErrorBanner();
    };
    es.addEventListener('snapshot', (ev) => {
      try {
        const data = JSON.parse(ev.data);
        state.sseConnected = true;
        setConn('live', '实时连接');
        stopPolling();
        hideErrorBanner();
        onSnapshot(data);
      } catch (err) {
        console.error('bad snapshot', err);
      }
    });
    es.onerror = () => {
      state.sseConnected = false;
      setConn('reconnecting', '重连中…');
      startPolling();
    };
  } catch (err) {
    startPolling();
  }
}

/* ------------------------------------------------------------------ */
/* Snapshot orchestration                                             */
/* ------------------------------------------------------------------ */

function eventTone(ev) {
  const name = ev.event || '';
  if (name === 'flag_verified' || name === 'flag_ledger') {
    return (ev.valid === false) ? 'danger' : 'success';
  }
  if (name === 'submission' || name === 'flag_submission_result') {
    return ev.ok === false || /rejected|fail/i.test(ev.status || ev.reason || '') ? 'danger' : 'success';
  }
  if (name === 'status_changed') {
    if (ev.status === 'solved') return 'success';
    if (ev.status === 'stuck') return 'danger';
    return 'info';
  }
  if (name === 'challenge_finalized' || name === 'worker_finished') {
    if (/solved/.test(ev.status || '')) return 'success';
    if (/stuck/.test(ev.status || '')) return 'danger';
    return 'info';
  }
  if (name.startsWith('container_') || name.startsWith('target_')) return 'warn';
  if (name === 'worker_stalled' || name === 'challenge_requeued') return 'warn';
  if (name === 'worker_started' || name === 'worker_spawned') return 'info';
  if (name === 'consult_request_created') return 'warn';
  return 'neutral';
}

function isImportantEvent(ev) {
  const n = ev.event || '';
  if (n === 'flag_verified' || n === 'flag_ledger') return ev.valid !== false;
  if (n === 'submission' || n === 'flag_submission_result') return ev.ok !== false;
  return false;
}

function pendingKey(item, idx) {
  if (!item) return 'p' + idx;
  return item.key || [item.kind, item.challenge_id, item.sub_id, item.flag, item.reason_code].join('|') || ('p' + idx);
}

function onSnapshot(data) {
  const prevSnapshot = state.snapshot;
  state.snapshot = data;
  state.lastSnapshotAt = Date.now();
  state.serverOffset = Number(data.now_epoch || Date.now() / 1000) - Date.now() / 1000;

  // New events detection
  const events = Array.isArray(data.events) ? data.events : [];
  const freshImportant = [];
  if (!state.eventsInitialized) {
    events.forEach((e) => state.seenEventIds.add(e.id));
    state.eventsInitialized = true;
  } else {
    events.forEach((e) => {
      if (!state.seenEventIds.has(e.id)) {
        state.seenEventIds.add(e.id);
        state.highlightedEventIds.add(e.id);
        if (isImportantEvent(e)) freshImportant.push(e);
        setTimeout(() => {
          state.highlightedEventIds.delete(e.id);
          const node = document.querySelector(`[data-event-id="${CSS.escape(e.id)}"]`);
          if (node) node.classList.remove('ev-new');
        }, 7000);
      }
    });
  }
  freshImportant.forEach((e) => {
    const toned = eventTone(e);
    toast(e.message || `${e.event} ${e.challenge_id || ''}`, toned === 'success' ? 'success' : 'warn', { duration: 5500 });
  });
  if (freshImportant.length) beep('flag');

  // New pending detection
  const pending = data.pending || { items: [], counts: {} };
  const items = Array.isArray(pending.items) ? pending.items : [];
  const newPending = [];
  if (!state.pendingInitialized) {
    items.forEach((it, idx) => state.prevPendingKeys.add(pendingKey(it, idx)));
    state.pendingInitialized = true;
  } else {
    items.forEach((it, idx) => {
      const k = pendingKey(it, idx);
      if (!state.prevPendingKeys.has(k)) newPending.push(it);
    });
    state.prevPendingKeys = new Set(items.map((it, idx) => pendingKey(it, idx)));
  }
  if (newPending.length) {
    const first = newPending[0];
    const msg = newPending.length === 1
      ? `新待办：${KIND_LABELS[first.kind] || first.kind} · ${first.title || first.challenge_id || ''}`
      : `新增 ${newPending.length} 项人工待办`;
    toast(msg, 'warn', { duration: 5200 });
    beep('pending');
  }

  state.categoriesInitialized = renderFilterOptions(data);

  renderHeader(data);
  renderOverview(data);
  renderPending(data);
  renderChallenges(data);
  renderEvents(data);
  renderChat(data.chat);

  if (state.selectedCid) {
    const summary = (data.challenges || []).find((c) => c.id === state.selectedCid);
    if (!summary) {
      // Challenge vanished while drawer open.
      closeDrawer();
    } else if (summary.detail_version !== state.detailVersionLoaded && !state.detailLoading) {
      loadDetail(state.selectedCid, { silent: true });
    }
  }
  tick();
}

/* ------------------------------------------------------------------ */
/* Header / overview                                                  */
/* ------------------------------------------------------------------ */

function updateClockAndElapsed() {
  const snap = state.snapshot;
  const now = serverNow();
  const d = new Date();
  $id('clock-view').textContent = `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  $id('clock-view').title = fmtClockFull(now);

  const labelEl = $id('elapsed-label');
  const elEl = $id('elapsed-view');
  if (!snap) return;
  const comp = snap.competition || {};
  const anchor = Number(comp.anchor_ts);
  if (!anchor || !isFinite(anchor)) {
    labelEl.textContent = '比赛时长';
    elEl.textContent = '未配置';
    elEl.title = 'config.toml 未设置 competition.start_time 且暂无题目时间';
    return;
  }
  if (comp.elapsed_source === 'competition') {
    labelEl.textContent = '比赛已进行';
    if (comp.before_start) {
      elEl.textContent = '未开始';
      elEl.title = `开始时间：${comp.start_time || ''}`;
      return;
    }
  } else {
    labelEl.textContent = '会话已进行';
  }
  elEl.textContent = fmtHMS(now - anchor);
  if (comp.start_time) elEl.title = `开始时间：${comp.start_time}`;
}

function renderHeader(data) {
  const meta = data.meta || {};
  const opsBadge = $id('ops-badge');
  if (meta.ops_exists) {
    opsBadge.textContent = 'ops.py 就绪';
    opsBadge.className = 'tone-success-soft';
  } else {
    opsBadge.textContent = 'ops.py 未就绪（本地推导待办）';
    opsBadge.className = 'tone-warn-soft';
  }
  const comp = data.competition || {};
  const waveEl = $id('wave-view');
  if (comp.before_start) {
    waveEl.textContent = '未开始';
    waveEl.className = 'badge badge-wave badge-neutral';
  } else if (comp.active_wave === null || comp.active_wave === undefined) {
    waveEl.textContent = '全部开放';
    waveEl.className = 'badge badge-wave badge-info';
  } else {
    waveEl.textContent = `Wave ${comp.active_wave}`;
    waveEl.className = 'badge badge-wave badge-info';
  }
  const waves = (comp.wave_start_minutes || []).map((m, i) => `W${i + 1}@${m}min`).join(' / ');
  waveEl.title = `波次开放分钟：${waves || '—'}`;
}

function renderOverview(data) {
  const ov = data.overview || {};
  const counts = ov.counts || {};
  const total = ov.total_challenges || 0;
  $id('total-challenges').textContent = `${total} 题`;

  const strip = clearEl($id('status-strip'));
  STATUS_ORDER.forEach((st) => {
    const n = counts[st] || 0;
    const chip = h('button', {
      class: 'status-chip status-' + st + (state.filters.status === st ? ' active' : ''),
      type: 'button',
      title: `筛选状态：${STATUS_LABELS[st]} (${n})`,
      onclick: () => {
        state.filters.status = state.filters.status === st ? 'all' : st;
        $id('filter-status').value = state.filters.status;
        renderChallenges(state.snapshot);
        renderOverview(state.snapshot);
      },
    },
      h('span', { class: 'dot' }),
      h('span', { text: STATUS_LABELS[st] }),
      h('span', { class: 'count', text: String(n) })
    );
    strip.appendChild(chip);
  });

  $id('verified-flags').textContent = fmtNumber(ov.verified_flags || 0);
  $id('confirmed-flags').textContent = fmtNumber(ov.platform_confirmed || 0);
  $id('active-workers').textContent = fmtNumber(ov.active_workers || 0);
  $id('workers-limit').textContent = `/ ${data.competition?.max_workers ?? '—'}`;
  $id('tokens-total').textContent = fmtTokens(ov.tokens_total || 0);
  $id('tokens-total').title = `${fmtNumber(ov.tokens_total || 0)} tokens`;
  $id('tokens-rate').textContent = fmtRate(ov.tokens_per_min || 0);
  $id('tokens-rate').title = `平均速率 ${Number(ov.tokens_per_sec || 0).toFixed(1)} tokens/s`;

  // Slots
  const leases = Array.isArray(data.leases) ? data.leases : [];
  const limit = data.competition?.max_containers || ov.lease_limit || 2;
  $id('slots-count').textContent = `${leases.length} / ${limit}`;
  const slotsView = clearEl($id('slots-view'));
  const shown = Math.max(limit, leases.length);
  for (let i = 0; i < shown; i++) {
    const lease = leases[i];
    if (lease) {
      const exp = Number(lease.expires_epoch) || 0;
      const ttl = Number(lease.ttl_sec) || 900;
      const remain = Math.max(0, exp - serverNow());
      const pct = Math.max(0, Math.min(100, (remain / ttl) * 100));
      const addr = lease.host ? `${lease.host}:${lease.port ?? ''}` : '地址待填入';
      const card = h('div', {
        class: 'slot occupied',
        title: lease.hypothesis || '',
        dataset: { expiresEpoch: exp, ttlSec: ttl },
      },
        h('div', { class: 'slot-top' },
          h('div', { style: { minWidth: 0 } },
            h('div', { class: 'slot-chal', text: lease.challenge_id || '' }),
            h('div', { class: 'slot-meta', text: `${lease.title || ''} · ${addr}`, title: `${lease.title || ''} · ${addr}` })
          ),
          h('div', { class: 'slot-ttl', text: `TTL ${fmtDur(remain)}`, dataset: { slotTtl: '1' } })
        ),
        h('div', { class: 'slot-bar' }, h('i', { dataset: { slotBar: '1' }, style: { width: pct + '%' } }))
      );
      card.addEventListener('click', () => openDrawer(lease.challenge_id));
      slotsView.appendChild(card);
    } else {
      slotsView.appendChild(h('div', { class: 'slot empty' },
        h('span', { text: `槽位 ${i + 1} 空闲` }),
        icon('target')
      ));
    }
  }
}

/* ------------------------------------------------------------------ */
/* Pending queue                                                      */
/* ------------------------------------------------------------------ */

function renderPending(data) {
  const pending = data.pending || { items: [], counts: {}, source: 'derived' };
  const sig = JSON.stringify(pending.items) + '|' + pending.source + '|' + (pending.ops_error || '');
  if (sig === state.lastPendingSignature) return;
  state.lastPendingSignature = sig;

  const items = Array.isArray(pending.items) ? pending.items : [];
  const counts = pending.counts || {};
  $id('pending-total').textContent = `${items.length} 项`;
  const srcBadge = $id('pending-source');
  if (pending.source === 'ops') {
    srcBadge.textContent = 'ops.py pending';
    srcBadge.className = 'badge badge-source ops';
  } else {
    srcBadge.textContent = '本地推导';
    srcBadge.className = 'badge badge-source derived';
  }
  const summary = clearEl($id('pending-summary'));
  const kinds = [['target', '待申请靶机'], ['flag', '待提交 Flag'], ['decision', '需决策'], ['other', '其他']];
  kinds.forEach(([k, label]) => {
    if ((counts[k] || 0) > 0 || k !== 'other') {
      summary.appendChild(h('span', { class: `badge ${k === 'target' ? 'badge-warn' : k === 'flag' ? 'badge-info' : k === 'decision' ? 'badge-danger' : 'badge-neutral'}` },
        `${label} ${counts[k] || 0}`));
    }
  });

  const notice = $id('pending-notice');
  if (pending.source !== 'ops' && pending.ops_error) {
    const missing = !data.meta?.ops_exists;
    notice.textContent = missing
      ? 'ops.py 尚未就绪：当前待办由 status.json / flags / activity 自动推导。操作按钮在 ops.py 就绪前会提示错误。'
      : `ops.py pending 调用失败，已切换为本地推导：${pending.ops_error}`;
    notice.classList.remove('hidden');
  } else {
    notice.classList.add('hidden');
  }

  const list = clearEl($id('pending-list'));
  if (!items.length) {
    list.appendChild(h('div', { class: 'pending-empty' },
      h('span', { class: 'big' }, icon('checkCircle')),
      h('div', null,
        h('div', { text: '暂无人工待办，调度与 worker 正常运行中' }),
        h('small', { text: pending.source === 'ops' ? '由 ops.py pending 实时提供' : '当前由本地状态推导' })
      )
    ));
    return;
  }
  items.forEach((item, idx) => list.appendChild(renderPendingCard(item, idx)));
}

function pendingTitleEl(item) {
  const title = item.title || item.challenge_id || '未知题目';
  const el = h('span', { class: 'pc-chal-title', text: title, title: '点击查看题目详情' });
  el.addEventListener('click', () => { if (item.challenge_id) openDrawer(item.challenge_id); });
  return el;
}

function renderPendingCard(item, idx) {
  const kind = item.kind || 'other';
  const cardClass = 'pending-card kind-' + kind + (kind === 'decision' && item.reason_code === 'running_stalled' ? ' stalled' : '');
  const card = h('div', { class: cardClass, dataset: { pendingKey: pendingKey(item, idx) } });
  const kindLabel = KIND_LABELS[kind] || kind;
  const kindIcon = kind === 'target' ? 'target' : kind === 'flag' ? 'flag' : kind === 'decision' ? 'alert' : 'info';
  const kindBadgeClass = kind === 'target' ? 'badge-warn' : kind === 'flag' ? 'badge-info' : kind === 'decision' ? (item.reason_code === 'running_stalled' ? 'badge-warn' : 'badge-danger') : 'badge-neutral';

  card.appendChild(h('div', { class: 'pc-head' },
    h('div', { class: 'pc-title-wrap' },
      h('div', { class: 'pc-title-row' },
        h('span', { class: 'badge ' + kindBadgeClass }, icon(kindIcon), kindLabel),
        pendingTitleEl(item)
      ),
      h('div', { class: 'pc-meta' },
        h('span', { class: 'mono', text: item.challenge_id || '—' }),
        item.category ? h('span', { class: 'tag', text: item.category }) : null,
        item.wave !== null && item.wave !== undefined ? h('span', { class: 'tag', text: 'W' + item.wave }) : null,
        item.status ? statusBadge(item.status) : null,
        item.attempts !== undefined && item.attempts !== null
          ? h('span', { text: `尝试 ${item.attempts}${item.max_attempts ? '/' + item.max_attempts : ''}` })
          : null,
        item.elapsed_sec !== undefined && item.elapsed_sec !== null
          ? h('span', { class: 'mono', text: fmtDur(item.elapsed_sec) })
          : null
      )
    )
  ));

  if (kind === 'target') {
    const hyp = item.hypothesis || '';
    card.appendChild(h('div', { class: 'pc-text target-hyp' + (hyp ? '' : ' empty'), text: hyp || '（worker 未记录假设；查看 notes 了解请求原因）' }));
    card.appendChild(h('div', { class: 'pc-actions' },
      h('button', {
        class: 'btn btn-primary btn-sm', type: 'button',
        onclick: (ev) => openTargetGrantModal(item.challenge_id, ev.currentTarget),
      }, icon('target'), '已申请，填入地址'),
      h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => openDrawer(item.challenge_id) }, '查看详情')
    ));
  } else if (kind === 'flag') {
    const subName = item.sub_name && item.sub_name !== item.sub_id ? item.sub_name : (item.sub_id && item.sub_id !== 'main' ? item.sub_id : '主 Flag');
    card.appendChild(h('div', { class: 'pc-meta' },
      h('span', { class: 'badge badge-mono', text: `sub ${item.sub_id || 'main'}` }),
      subName && subName !== '主 Flag' ? h('span', { class: 'tag', text: subName }) : null,
      item.verified ? h('span', { class: 'badge badge-success' }, icon('checkCircle'), '本地已验证') : h('span', { class: 'badge badge-neutral' }, '候选待验证'),
      item.confidence !== null && item.confidence !== undefined && item.confidence !== ''
        ? h('span', { class: 'tag', text: `置信度 ${fmtConfidence(item.confidence)}` }) : null,
      item.source ? h('span', { class: 'tag', text: `来源 ${item.source}` }) : null
    ));
    card.appendChild(h('div', { class: 'flag-row' },
      h('code', { class: 'flag-code', text: item.flag || '(空)', title: item.flag || '' }),
      h('button', { class: 'icon-btn', type: 'button', title: '复制 flag', onclick: () => copyText(item.flag || '') }, icon('copy'))
    ));
    if (item.evidence) card.appendChild(h('div', { class: 'reason-meta', text: `证据：${item.evidence}` }));
    if (item.reason && String(item.reason).toLowerCase() !== 'ok') card.appendChild(h('div', { class: 'reason-meta', text: `说明：${item.reason}` }));
    card.appendChild(h('div', { class: 'pc-actions' },
      h('button', {
        class: 'btn btn-ok btn-sm', type: 'button',
        onclick: (ev) => runOp(ev.currentTarget, 'flag-result', {
          challenge: item.challenge_id, sub: item.sub_id || 'main', flag: item.flag, ok: true,
        }),
      }, icon('check'), '平台提交成功'),
      h('button', {
        class: 'btn btn-danger btn-sm', type: 'button',
        onclick: (ev) => runOp(ev.currentTarget, 'flag-result', {
          challenge: item.challenge_id, sub: item.sub_id || 'main', flag: item.flag, ok: false,
        }, { confirm: `确认记录 ${item.challenge_id} / sub=${item.sub_id || 'main'} 的平台提交失败？\n\n${item.flag}`, confirmTitle: '记录平台失败', danger: true }),
      }, icon('x'), '失败'),
      h('span', { class: 'grow' }),
      h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => openDrawer(item.challenge_id) }, '详情')
    ));
  } else if (kind === 'decision') {
    const reasonText = item.last_error || item.reason || item.last_summary || '需要人工决策';
    card.appendChild(h('div', { class: 'pc-text decision-reason', text: reasonText }));
    const extraMeta = [];
    if (item.last_next_steps) extraMeta.push('下一步：' + item.last_next_steps);
    if (item.reason_code === 'running_stalled' && item.stalled_sec) extraMeta.push(`已停滞 ${fmtDurLong(item.stalled_sec)}`);
    if (extraMeta.length) card.appendChild(h('div', { class: 'reason-meta', text: extraMeta.join(' · ') }));
    const thinkInput = h('input', {
      class: 'thinking-input', type: 'text', placeholder: 'thinking', list: 'thinking-options',
      title: '可选：retry 的 thinking 级别（如 low/medium/high）',
    });
    card.appendChild(h('div', { class: 'pc-actions' },
      thinkInput,
      h('button', {
        class: 'btn btn-primary btn-sm', type: 'button',
        onclick: (ev) => {
          const payload = { challenge: item.challenge_id };
          const val = thinkInput.value.trim();
          if (val) payload.thinking = val;
          runOp(ev.currentTarget, 'requeue', payload);
        },
      }, icon('refresh'), '重试'),
      h('button', {
        class: 'btn btn-ghost btn-sm', type: 'button',
        onclick: () => openNoteModal(item.challenge_id),
      }, icon('note'), '注入提示'),
      h('button', {
        class: 'btn btn-warn btn-sm', type: 'button',
        onclick: (ev) => runOp(ev.currentTarget, 'stop', { challenge: item.challenge_id },
          { confirm: `确认停止 ${item.challenge_id} 的当前 worker？`, confirmTitle: '停止 Worker', danger: false }),
      }, icon('stop'), '停止'),
      h('button', {
        class: 'btn btn-danger btn-sm', type: 'button',
        onclick: (ev) => runOp(ev.currentTarget, 'abandon', { challenge: item.challenge_id },
          { confirm: `确认放弃 ${item.challenge_id}？放弃后不会再被调度。`, confirmTitle: '放弃题目', danger: true }),
      }, icon('ban'), '放弃')
    ));
  } else {
    card.appendChild(h('div', { class: 'pc-text', text: item.summary || JSON.stringify(item.raw || item) }));
    if (item.challenge_id) {
      card.appendChild(h('div', { class: 'pc-actions' },
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', onclick: () => openDrawer(item.challenge_id) }, '查看详情')
      ));
    }
  }
  return card;
}

/* ------------------------------------------------------------------ */
/* Filters / challenge table                                          */
/* ------------------------------------------------------------------ */

function renderFilterOptions(data) {
  const challenges = data.challenges || [];
  const categories = Array.from(new Set(challenges.map((c) => c.category).filter(Boolean))).sort();
  const waves = Array.from(new Set(challenges.map((c) => c.wave).filter((w) => w !== null && w !== undefined))).sort((a, b) => Number(a) - Number(b));

  const catSel = $id('filter-category');
  const curCat = state.filters.category;
  const catKey = categories.join(',');
  if (catSel.dataset.key !== catKey) {
    catSel.dataset.key = catKey;
    clearEl(catSel);
    catSel.appendChild(h('option', { value: 'all', text: '全部类别' }));
    categories.forEach((c) => catSel.appendChild(h('option', { value: c, text: c })));
    catSel.value = categories.includes(curCat) ? curCat : 'all';
    if (catSel.value !== curCat) state.filters.category = catSel.value;
  }

  const statusSel = $id('filter-status');
  if (!statusSel.dataset.init) {
    statusSel.dataset.init = '1';
    statusSel.appendChild(h('option', { value: 'all', text: '全部状态' }));
    STATUS_ORDER.forEach((st) => statusSel.appendChild(h('option', { value: st, text: `${STATUS_LABELS[st]} (${st})` })));
  }
  statusSel.value = state.filters.status;

  const waveSel = $id('filter-wave');
  const waveKey = waves.join(',');
  if (waveSel.dataset.key !== waveKey) {
    waveSel.dataset.key = waveKey;
    clearEl(waveSel);
    waveSel.appendChild(h('option', { value: 'all', text: '全部波次' }));
    waves.forEach((w) => waveSel.appendChild(h('option', { value: String(w), text: `Wave ${w}` })));
    waveSel.value = waves.map(String).includes(state.filters.wave) ? state.filters.wave : 'all';
    if (waveSel.value !== state.filters.wave) state.filters.wave = waveSel.value;
  }

  $id('filter-sort').value = state.filters.sort;
  return true;
}

function filterAndSortChallenges(challenges) {
  const f = state.filters;
  const q = f.search.trim().toLowerCase();
  let rows = challenges.filter((c) => {
    if (f.category !== 'all' && c.category !== f.category) return false;
    if (f.status !== 'all' && c.status !== f.status) return false;
    if (f.wave !== 'all' && String(c.wave ?? '') !== String(f.wave)) return false;
    if (q) {
      const hay = [
        c.id, c.title, c.category, c.name, c.difficulty, c.status,
        c.reason_summary, c.hypothesis, c.last_activity_summary,
      ].filter(Boolean).join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const byId = (a, b) => String(a.id).localeCompare(String(b.id));
  const statusKey = (c) => STATUS_RANK[c.status] ?? 9;
  const sort = f.sort;
  rows = rows.slice();
  if (sort === 'status') {
    rows.sort((a, b) => statusKey(a) - statusKey(b) || byId(a, b));
  } else if (sort === 'elapsed_desc') {
    rows.sort((a, b) => (Number(b.elapsed_sec) || 0) - (Number(a.elapsed_sec) || 0) || byId(a, b));
  } else if (sort === 'elapsed_asc') {
    rows.sort((a, b) => (Number(a.elapsed_sec) || 0) - (Number(b.elapsed_sec) || 0) || byId(a, b));
  } else if (sort === 'notes_stale') {
    rows.sort((a, b) => {
      const ae = a.notes_updated_epoch;
      const be = b.notes_updated_epoch;
      if (ae === null || ae === undefined) return 1;
      if (be === null || be === undefined) return -1;
      return ae - be || byId(a, b);
    });
  } else if (sort === 'tokens_desc') {
    rows.sort((a, b) => (Number(b.tokens_total) || 0) - (Number(a.tokens_total) || 0) || byId(a, b));
  } else if (sort === 'wave') {
    rows.sort((a, b) => {
      const aw = a.wave === null || a.wave === undefined ? 999 : Number(a.wave);
      const bw = b.wave === null || b.wave === undefined ? 999 : Number(b.wave);
      return aw - bw || statusKey(a) - statusKey(b) || byId(a, b);
    });
  } else {
    rows.sort((a, b) =>
      statusKey(a) - statusKey(b) ||
      ((a.wave ?? 999) - (b.wave ?? 999)) ||
      byId(a, b)
    );
  }
  return rows;
}

function notesAgeInfo(ch, now) {
  const epoch = ch.notes_updated_epoch;
  if (epoch === null || epoch === undefined) return { text: '—', cls: 'notes-age muted-age' };
  const age = Math.max(0, now - epoch);
  const thresholds = state.snapshot?.thresholds || {};
  const warn = Number(thresholds.notes_warn_sec || 300);
  const stale = Number(thresholds.notes_stale_sec || 900);
  const active = ['todo', 'queued', 'running', 'stuck', 'needs_review', 'waiting_target', 'partial'].includes(ch.status);
  let cls = 'notes-age';
  if (active && age >= stale) cls += ' stale';
  else if (active && age >= warn) cls += ' warn';
  else cls += ' muted-age';
  return { text: fmtRel(epoch, now), cls, age };
}

function renderChallenges(data) {
  const challenges = data.challenges || [];
  const sig = JSON.stringify(challenges.map((c) => [c.id, c.status, c.elapsed_sec, c.detail_version, c.notes_updated_epoch, c.flag_total, c.flag_verified_count, c.tokens_total, c.reason_summary, c.wave, c.attempts]))
    + JSON.stringify(state.filters);
  if (sig === state.lastChallengesSignature) {
    $id('challenge-count').textContent = `${filterAndSortChallenges(challenges).length} / ${challenges.length}`;
    return;
  }
  state.lastChallengesSignature = sig;
  renderFilterOptions(data);

  const rows = filterAndSortChallenges(challenges);
  $id('challenge-count').textContent = `显示 ${rows.length} / ${challenges.length} 题`;
  const tbody = clearEl($id('chal-tbody'));
  const now = serverNow();

  if (!challenges.length) {
    tbody.appendChild(h('tr', null,
      h('td', { class: 'table-empty', colspan: '10' },
        h('div', { text: '还没有题目数据' }),
        h('span', { class: 'hint', text: `目录：${data.meta?.challenges_dir || 'challenges/'}` })
      )
    ));
    return;
  }
  if (!rows.length) {
    tbody.appendChild(h('tr', null,
      h('td', { class: 'table-empty', colspan: '10' },
        h('div', { text: '没有匹配当前筛选条件的题目' }),
        h('span', { class: 'hint', text: '尝试清空搜索或筛选条件' })
      )
    ));
    return;
  }

  rows.forEach((c) => {
    const notesInfo = notesAgeInfo(c, now);
    const flagTotal = Number(c.flag_total) || 0;
    const flagVerified = Number(c.flag_verified_count) || 0;
    const ratioText = flagTotal ? `${flagVerified}/${flagTotal}` : '—';
    const flagTitle = flagTotal
      ? `候选 ${flagTotal} 个，本地已验证 ${flagVerified} 个，平台确认 ${c.flag_platform_count || 0} 个`
      : '暂无候选 flag';

    const reasonText = c.reason_summary || '';
    let reasonClass = 'reason-cell';
    if (reasonText) reasonClass += ' has-reason';
    if (c.status === 'stuck') reasonClass += ' tone-danger';
    else if (c.status === 'needs_review' || c.status === 'waiting_target' || c.status === 'partial' || c.status === 'abandoned') reasonClass += ' tone-warn';

    const elapsedCell = h('td', { class: 'col-elapsed' });
    if (c.status === 'running' && c.started_epoch) {
      const live = Math.max(Number(c.elapsed_sec) || 0, now - Number(c.started_epoch));
      elapsedCell.appendChild(h('span', {
        text: fmtDur(live),
        dataset: { liveStart: String(c.started_epoch), baseElapsed: String(c.elapsed_sec || 0) },
        title: '当前 attempt 耗时（实时）',
      }));
    } else {
      elapsedCell.textContent = c.elapsed_sec ? fmtDur(c.elapsed_sec) : '—';
      if (c.elapsed_sec) elapsedCell.title = fmtDurLong(c.elapsed_sec) + (c.total_elapsed_sec && c.total_elapsed_sec !== c.elapsed_sec ? `（累计 ${fmtDurLong(c.total_elapsed_sec)}）` : '');
    }

    const tr = h('tr', {
      class: state.selectedCid === c.id ? 'selected' : '',
      dataset: { cid: c.id },
      onclick: () => openDrawer(c.id),
    },
      h('td', { class: 'col-title' },
        h('div', { class: 'cell-title', text: c.title || c.id, title: c.title || c.id }),
        h('div', { class: 'cell-id' },
          h('span', { text: c.id }),
          c.interaction && c.interaction !== 'static' ? h('span', { class: 'tag', text: c.interaction }) : null,
          c.subquestions_count ? h('span', { class: 'tag', text: `${c.subquestions_count} 子题` }) : null
        )
      ),
      h('td', { class: 'col-status' }, statusBadge(c.status)),
      h('td', { class: 'col-cat' }, h('span', { class: 'cat-tag', text: c.category || '—' })),
      h('td', { class: 'col-wave' }, c.wave !== null && c.wave !== undefined ? `W${c.wave}` : '—'),
      h('td', { class: 'col-attempt' }, `${c.attempts ?? 0}/${c.max_attempts ?? '—'}`),
      elapsedCell,
      h('td', { class: 'col-notes' },
        h('span', {
          class: notesInfo.cls,
          text: notesInfo.text,
          dataset: {
            notesTs: c.notes_updated_epoch !== null && c.notes_updated_epoch !== undefined ? String(c.notes_updated_epoch) : '',
            notesActive: ['todo', 'queued', 'running', 'stuck', 'waiting_target', 'partial'].includes(c.status) ? '1' : '0',
            notesStatus: c.status || '',
          },
          title: c.notes_updated_at ? `notes 最后更新：${c.notes_updated_at}` : '尚无 notes 更新时间',
        })
      ),
      h('td', { class: 'col-flags' },
        h('span', { class: 'flag-ratio', title: flagTitle },
          h('span', {
            class: 'ratio-text' + (flagVerified > 0 ? ' has-verified' : '') + (flagTotal > 0 && flagVerified === flagTotal ? ' all-done' : ''),
            text: ratioText,
          }),
          flagTotal ? h('span', { class: 'bar' }, h('i', { style: { width: `${Math.round((flagVerified / flagTotal) * 100)}%` } })) : null
        )
      ),
      h('td', { class: 'col-tokens', title: `${fmtNumber(c.tokens_total || 0)} tokens` }, fmtTokens(c.tokens_total || 0)),
      h('td', { class: 'col-reason' },
        h('span', { class: reasonClass, text: reasonText || '—', title: reasonText || '' })
      )
    );
    tbody.appendChild(tr);
  });
}

/* ------------------------------------------------------------------ */
/* Events feed                                                        */
/* ------------------------------------------------------------------ */

function eventToneClass(ev) {
  return 'tone-' + eventTone(ev);
}

function renderEvents(data) {
  const events = Array.isArray(data.events) ? data.events : [];
  $id('events-count').textContent = `${events.length} 条`;
  const list = clearEl($id('events-list'));
  if (!events.length) {
    list.appendChild(h('div', { class: 'event-empty', text: '暂无事件记录' }));
    return;
  }
  events.forEach((ev) => {
    const tone = eventTone(ev);
    const kindLabel = EVENT_LABELS[ev.event] || ev.event || '事件';
    const epoch = Number(ev.ts_epoch);
    const timeEl = h('div', { class: 'event-time' });
    if (epoch && isFinite(epoch)) {
      const d = new Date(epoch * 1000);
      const today = new Date();
      if (d.toDateString() !== today.toDateString()) {
        timeEl.appendChild(h('span', { class: 'date', text: `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}` }));
      }
      timeEl.appendChild(document.createTextNode(fmtClock(epoch)));
    } else {
      timeEl.textContent = '--:--:--';
    }
    const chal = ev.challenge_id
      ? h('span', {
          class: 'event-chal',
          text: ev.challenge_id,
          title: ev.title ? `${ev.challenge_id} · ${ev.title}` : ev.challenge_id,
          onclick: (e) => { e.stopPropagation(); openDrawer(ev.challenge_id); },
        })
      : null;
    const item = h('div', {
      class: 'event-item' + (state.highlightedEventIds.has(ev.id) ? ' ev-new' : ''),
      dataset: { eventId: ev.id },
    },
      timeEl,
      h('div', { class: 'event-body' },
        h('div', { class: 'event-head' },
          h('span', { class: 'event-kind ' + eventToneClass(ev), text: kindLabel }),
          chal
        ),
        h('div', { class: 'event-msg', text: ev.message || `${ev.event} ${ev.challenge_id || ''}` })
      )
    );
    list.appendChild(item);
  });
}

/* ------------------------------------------------------------------ */
/* Supervisor chat                                                     */
/* ------------------------------------------------------------------ */

function chatRoleLabel(msg) {
  if (msg.role === 'human') return (msg.from && msg.from !== 'human') ? msg.from : '队友';
  if (msg.role === 'supervisor') {
    const kindMap = { patrol: '巡检', event: '事件', human: '回复', mixed: '事件+消息' };
    return '总管' + (kindMap[msg.kind] ? ' · ' + kindMap[msg.kind] : '');
  }
  return '系统';
}

function renderChat(chat) {
  if (!chat || typeof chat !== 'object') chat = {};
  const messages = Array.isArray(chat.messages) ? chat.messages : [];
  const sup = chat.supervisor || {};
  const alive = !!chat.alive;
  const metaSig = JSON.stringify([
    chat.version, alive, sup.exists, sup.running, sup.rpc_alive, sup.busy, sup.last_error,
    chat.notice, chat.needs_human, chat.needs_human_text, chat.pending_inbox, chat.waiting_reply,
  ]);
  if (state.chatMetaSig === metaSig) return;
  const prevVersion = state.chatVersion;
  state.chatMetaSig = metaSig;
  state.chatVersion = chat.version || '';

  const statusEl = $id('chat-status');
  if (statusEl) {
    if (alive) {
      statusEl.textContent = sup.rpc_alive === false
        ? '在线 (RPC 重连中)'
        : (sup.busy ? '在线 · 处理中' : '在线');
      statusEl.className = 'badge chat-status online';
    } else if (sup.exists && sup.running) {
      statusEl.textContent = '状态异常';
      statusEl.className = 'badge chat-status error';
    } else {
      statusEl.textContent = '未启动';
      statusEl.className = 'badge chat-status offline';
    }
    statusEl.title = [
      sup.session_id ? 'session=' + sup.session_id : '',
      sup.pid ? 'pid=' + sup.pid : '',
      sup.rpc_restarts ? 'restarts=' + sup.rpc_restarts : '',
      sup.last_wake_at ? 'last_wake=' + sup.last_wake_at : '',
      sup.last_error ? 'last_error=' + sup.last_error : '',
    ].filter(Boolean).join(' · ');
  }

  const noticeEl = $id('chat-notice');
  if (noticeEl) {
    noticeEl.textContent = chat.notice || '';
    noticeEl.classList.toggle('hidden', !chat.notice);
  }
  const needsEl = $id('chat-needs-human');
  if (needsEl) {
    needsEl.textContent = chat.needs_human ? '需要人工处理：' + (chat.needs_human_text || '请查看总管最新回复') : '';
    needsEl.classList.toggle('hidden', !chat.needs_human);
  }

  const list = $id('chat-messages');
  if (!list) return;
  const wasNearBottom = (list.scrollHeight - list.scrollTop - list.clientHeight) < 90;
  clearEl(list);
  if (!messages.length) {
    list.appendChild(h('div', {
      class: 'chat-empty',
      text: alive ? '暂无对话。向总管提问或等待巡检/事件唤醒。' : '暂无对话。总管未启动时消息仍可写入 inbox，启动 supervisor.py 后处理。',
    }));
  } else {
    messages.forEach((msg) => {
      const epoch = Number(msg.ts_epoch);
      const role = msg.role || 'system';
      const meta = h('div', { class: 'chat-msg-meta' },
        h('span', { class: 'chat-role', text: chatRoleLabel(msg) }),
        h('span', {
          class: 'mono',
          text: (epoch && isFinite(epoch)) ? fmtClock(epoch) : (msg.ts || ''),
          title: (epoch && isFinite(epoch)) ? fmtClockFull(epoch) : (msg.ts || ''),
        })
      );
      const bubbleText = msg.text || '';
      const needs = role === 'supervisor' && /需要人工/.test(bubbleText) && chat.needs_human;
      const bubble = h('div', {
        class: 'chat-bubble' + (needs ? ' needs-human' : ''),
        text: bubbleText,
      });
      list.appendChild(h('div', { class: 'chat-msg ' + role, dataset: { role } }, meta, bubble));
    });
  }
  if (prevVersion !== state.chatVersion || wasNearBottom) {
    list.scrollTop = list.scrollHeight;
  }
}

async function sendChatText(text) {
  const value = String(text || '').trim();
  if (!value) { toast('消息内容不能为空', 'warn'); return false; }
  if (state.chatSending) return false;
  state.chatSending = true;
  const btn = $id('chat-send');
  if (btn) btn.disabled = true;
  try {
    const res = await fetch('/api/chat/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: value, from: '队友' }),
    });
    let data = null;
    try { data = await res.json(); } catch (e) { data = { ok: false, error: `HTTP ${res.status}` }; }
    if (!res.ok || !data.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
    toast('已发送给总管', 'success', { duration: 2500 });
    await refreshNow();
    return true;
  } catch (err) {
    toast(`发送失败：${err.message || err}`, 'error', { duration: 6000 });
    return false;
  } finally {
    state.chatSending = false;
    if (btn) btn.disabled = false;
  }
}

function bindChatControls() {
  const form = $id('chat-form');
  const input = $id('chat-input');
  if (!form || !input) return;
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const text = input.value;
    const ok = await sendChatText(text);
    if (ok) {
      input.value = '';
      input.style.height = '';
    }
  });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault();
      form.requestSubmit ? form.requestSubmit() : form.dispatchEvent(new Event('submit', { cancelable: true }));
    }
  });
  document.querySelectorAll('#chat-quick .chat-quick-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const ok = await sendChatText(btn.dataset.text || '');
      if (ok && input) input.value = '';
    });
  });
}

/* ------------------------------------------------------------------ */
/* Live ticking (clock, elapsed, TTL, relative times)                 */
/* ------------------------------------------------------------------ */

function tick() {
  updateClockAndElapsed();
  const now = serverNow();
  document.querySelectorAll('[data-rel-ts]').forEach((el) => {
    const ep = Number(el.dataset.relTs);
    if (isFinite(ep) && ep > 0) el.textContent = fmtRel(ep, now);
  });
  document.querySelectorAll('[data-notes-ts]').forEach((el) => {
    const raw = el.dataset.notesTs;
    const active = el.dataset.notesActive === '1';
    if (!raw) { el.textContent = '—'; el.className = 'notes-age muted-age'; return; }
    const epoch = Number(raw);
    if (!isFinite(epoch)) return;
    const age = Math.max(0, now - epoch);
    const th = state.snapshot?.thresholds || {};
    const warn = Number(th.notes_warn_sec || 300);
    const stale = Number(th.notes_stale_sec || 900);
    let cls = 'notes-age';
    if (active && age >= stale) cls += ' stale';
    else if (active && age >= warn) cls += ' warn';
    else cls += ' muted-age';
    el.className = cls;
    el.textContent = fmtRel(epoch, now);
  });
  document.querySelectorAll('[data-live-start]').forEach((el) => {
    const start = Number(el.dataset.liveStart);
    const base = Number(el.dataset.baseElapsed || 0);
    if (isFinite(start) && start > 0) el.textContent = fmtDur(Math.max(base, now - start));
  });
  document.querySelectorAll('.slot.occupied').forEach((slot) => {
    const exp = Number(slot.dataset.expiresEpoch);
    const ttl = Number(slot.dataset.ttlSec) || 900;
    if (!isFinite(exp)) return;
    const remain = Math.max(0, exp - now);
    const ttlEl = slot.querySelector('[data-slot-ttl]');
    if (ttlEl) {
      ttlEl.textContent = remain > 0 ? `TTL ${fmtDur(remain)}` : 'TTL 已过期';
      ttlEl.classList.toggle('expired', remain <= 0);
    }
    const bar = slot.querySelector('[data-slot-bar]');
    if (bar) bar.style.width = Math.max(0, Math.min(100, (remain / ttl) * 100)) + '%';
  });
}

/* ------------------------------------------------------------------ */
/* Modals for actions                                                 */
/* ------------------------------------------------------------------ */

function openTargetGrantModal(cid, btn) {
  openModal({
    title: '填写靶机地址',
    description: `为 ${cid} 绑定平台已申请的动态靶机地址。提交后 ops.py 会记录 target 并按需把题目重新排队。`,
    fields: [
      { name: 'host', label: 'Host / IP', placeholder: '例如 10.0.0.12 或靶机域名', value: '' },
      { name: 'port', label: 'Port', type: 'number', placeholder: '1-65535', value: '', min: 1, max: 65535 },
    ],
    submitLabel: '确认绑定',
    submitClass: 'btn-primary',
    onSubmit: async (values) => {
      const host = String(values.host || '').trim();
      const port = Number(values.port);
      if (!host) throw new Error('host 不能为空');
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('port 必须是 1-65535 的整数');
      await opsRequest('target-grant', { challenge: cid, host, port });
      toast(`已绑定靶机 ${host}:${port}`, 'success');
      await refreshNow();
    },
  });
}

function openNoteModal(cid) {
  openModal({
    title: '注入人工提示',
    description: `向 ${cid} 的 notes.md 追加人工提示（ops.py note），下次 worker 启动/重试时会读取。`,
    fields: [
      { name: 'text', label: '提示内容', type: 'textarea', placeholder: '例如：优先检查 source map；或说明附件缺失情况…', value: '' },
    ],
    submitLabel: '写入 notes',
    submitClass: 'btn-primary',
    onSubmit: async (values) => {
      const text = String(values.text || '').trim();
      if (!text) throw new Error('提示内容不能为空');
      await opsRequest('note', { challenge: cid, text });
      toast('提示已写入 notes.md', 'success');
      await refreshNow();
    },
  });
}

function openSetModal(cid, summary) {
  openModal({
    title: '修改题目配置',
    description: `更新 ${cid} 的 wave / difficulty / priority（ops.py set，仅填写要修改的项）。`,
    fields: [
      { name: 'wave', label: 'Wave', type: 'number', placeholder: '1 / 2 / 3', value: summary?.wave ?? '' },
      { name: 'difficulty', label: 'Difficulty', type: 'select', value: summary?.difficulty || '',
        options: [
          { value: '', label: '（不修改）' },
          { value: 'triage', label: 'triage' },
          { value: 'easy', label: 'easy' },
          { value: 'medium', label: 'medium' },
          { value: 'hard', label: 'hard' },
        ] },
      { name: 'priority', label: 'Priority', type: 'number', placeholder: '可选，数值越大越优先（取决于 priority_fn）', value: summary?.priority ?? '' },
    ],
    submitLabel: '保存修改',
    submitClass: 'btn-primary',
    onSubmit: async (values) => {
      const payload = { challenge: cid };
      if (values.wave !== '' && values.wave !== null && values.wave !== undefined) payload.wave = Number(values.wave);
      if (values.difficulty) payload.difficulty = values.difficulty;
      if (values.priority !== '' && values.priority !== null && values.priority !== undefined) payload.priority = Number(values.priority);
      if (Object.keys(payload).length <= 1) throw new Error('至少需要修改 wave / difficulty / priority 之一');
      if (payload.wave !== undefined && (!Number.isInteger(payload.wave) || payload.wave < 0)) throw new Error('wave 必须是非负整数');
      if (payload.priority !== undefined && !Number.isInteger(payload.priority)) throw new Error('priority 必须是整数');
      await opsRequest('set', payload);
      toast('题目配置已更新', 'success');
      await refreshNow();
    },
  });
}

/* ------------------------------------------------------------------ */
/* Detail drawer                                                      */
/* ------------------------------------------------------------------ */

function cidPath(cid) {
  return String(cid || '').split('/').map((s) => encodeURIComponent(s)).join('/');
}

function updateSelectedRow() {
  document.querySelectorAll('#chal-tbody tr[data-cid]').forEach((tr) => {
    tr.classList.toggle('selected', tr.dataset.cid === state.selectedCid);
  });
}

async function openDrawer(cid) {
  if (!cid) return;
  if (state.selectedCid !== cid) {
    state.detailRawLoaded = {};
  }
  state.selectedCid = cid;
  state.detail = null;
  state.detailVersionLoaded = null;
  state.detailLoading = true;
  updateSelectedRow();
  $id('drawer-backdrop').classList.remove('hidden');
  const drawer = $id('drawer');
  drawer.classList.remove('hidden');
  drawer.setAttribute('aria-hidden', 'false');
  $id('drawer-head-info').replaceChildren(h('div', { class: 'drawer-loading', text: '正在加载题目详情…' }));
  clearEl($id('drawer-body')).appendChild(h('div', { class: 'empty-state', text: '加载中…' }));
  await loadDetail(cid, { preserveScroll: false });
}

function closeDrawer() {
  state.selectedCid = null;
  state.detail = null;
  state.detailVersionLoaded = null;
  state.detailLoading = false;
  $id('drawer').classList.add('hidden');
  $id('drawer').setAttribute('aria-hidden', 'true');
  $id('drawer-backdrop').classList.add('hidden');
  updateSelectedRow();
}

async function loadDetail(cid, opts) {
  const options = opts || {};
  state.detailLoading = true;
  const preserve = !!(options.silent && state.detail && state.detail.challenge && state.detail.challenge.id === cid);
  try {
    const data = await apiGet('/api/challenge/' + cidPath(cid));
    if (state.selectedCid !== cid) return;
    state.detail = data;
    state.detailVersionLoaded = data.challenge.detail_version;
    renderDetail(data, { preserveScroll: preserve });
  } catch (err) {
    if (state.selectedCid !== cid) return;
    const body = clearEl($id('drawer-body'));
    body.appendChild(h('div', { class: 'detail-error' },
      h('div', { text: `加载失败：${err.message || err}` }),
      h('div', { style: { marginTop: '10px' } },
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => loadDetail(cid, {}) }, '重试')
      )
    ));
  } finally {
    state.detailLoading = false;
  }
}

function renderDetail(data, opts) {
  const ch = data.challenge || {};
  const options = opts || {};
  const head = clearEl($id('drawer-head-info'));
  head.appendChild(h('div', { class: 'drawer-title', text: ch.title || ch.id }));
  head.appendChild(h('div', { class: 'drawer-sub' },
    statusBadge(ch.status),
    h('span', { class: 'mono', text: ch.id || '' }),
    ch.category ? h('span', { class: 'tag', text: ch.category }) : null,
    ch.wave !== null && ch.wave !== undefined ? h('span', { class: 'tag', text: `Wave ${ch.wave}` }) : null,
    ch.difficulty ? h('span', { class: 'tag', text: ch.difficulty }) : null,
    ch.points !== null && ch.points !== undefined ? h('span', { class: 'tag', text: `${ch.points} pts` }) : null,
    ch.interaction ? h('span', { class: 'tag', text: ch.interaction }) : null
  ));

  const body = $id('drawer-body');
  let openStates = {};
  let prevScroll = 0;
  if (options.preserveScroll) {
    prevScroll = body.scrollTop;
    body.querySelectorAll('details[data-sec]').forEach((d) => { openStates[d.dataset.sec] = d.open; });
  }
  clearEl(body);
  const target = ch.target || null;
  const badges = data.tags || [];

  // ---- Section 1: actions + basic info ----
  const thinkInput = h('input', {
    type: 'text', placeholder: 'thinking (可选)', list: 'thinking-options', class: 'thinking-input',
    title: '重试时传给 ops.py requeue 的 thinking 级别',
  });
  const actionRow1 = h('div', { class: 'action-row' },
    thinkInput,
    h('button', {
      class: 'btn btn-primary btn-sm', type: 'button',
      onclick: (ev) => {
        const payload = { challenge: ch.id };
        const val = thinkInput.value.trim();
        if (val) payload.thinking = val;
        runOp(ev.currentTarget, 'requeue', payload);
      },
    }, icon('refresh'), '重试'),
    h('button', {
      class: 'btn btn-ghost btn-sm', type: 'button',
      onclick: () => openNoteModal(ch.id),
    }, icon('note'), '注入提示'),
    h('button', {
      class: 'btn btn-warn btn-sm', type: 'button',
      onclick: (ev) => runOp(ev.currentTarget, 'stop', { challenge: ch.id },
        { confirm: `确认停止 ${ch.id} 的当前 worker？`, confirmTitle: '停止 Worker' }),
    }, icon('stop'), '停止'),
    h('button', {
      class: 'btn btn-danger btn-sm', type: 'button',
      onclick: (ev) => runOp(ev.currentTarget, 'abandon', { challenge: ch.id },
        { confirm: `确认放弃 ${ch.id}？放弃后不再调度。`, confirmTitle: '放弃题目', danger: true }),
    }, icon('ban'), '放弃'),
    h('button', {
      class: 'btn btn-ghost btn-sm', type: 'button',
      onclick: () => openSetModal(ch.id, ch),
    }, icon('edit'), '改 wave / 优先级')
  );

  const hostInput = h('input', {
    class: 'host-input', type: 'text', placeholder: 'host / IP', value: target?.host || '',
  });
  const portInput = h('input', {
    class: 'port-input', type: 'number', placeholder: 'port', value: target?.port ?? '', min: 1, max: 65535,
  });
  const targetRow = h('div', { class: 'action-row target-form' },
    icon('target'),
    hostInput,
    portInput,
    h('button', {
      class: 'btn btn-primary btn-sm', type: 'button',
      onclick: (ev) => {
        const host = hostInput.value.trim();
        const port = Number(portInput.value);
        if (!host) { toast('请填写 host', 'warn'); return; }
        if (!Number.isInteger(port) || port < 1 || port > 65535) { toast('port 必须是 1-65535 的整数', 'warn'); return; }
        runOp(ev.currentTarget, 'target-grant', { challenge: ch.id, host, port });
      },
    }, target?.host ? '更新靶机地址' : '绑定靶机地址'),
    target?.host ? h('button', {
      class: 'btn btn-danger btn-sm', type: 'button',
      onclick: (ev) => runOp(ev.currentTarget, 'target-release', { challenge: ch.id },
        { confirm: `确认释放 ${ch.id} 的靶机地址？`, confirmTitle: '释放靶机', danger: true }),
    }, '释放') : null
  );

  const basicCard = h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' }, h('span', { text: '操作与基本信息' }),
      h('span', { class: 'sub', text: ch.last_activity_at ? `最后活动 ${fmtRel(ch.last_activity_epoch)}` : '' })),
    actionRow1,
    targetRow,
    h('div', { class: 'kv-grid', style: { marginTop: '9px' } },
      kv('状态', statusBadge(ch.status)),
      kv('类别', ch.category || '—'),
      kv('Wave', ch.wave !== null && ch.wave !== undefined ? `W${ch.wave}` : '—'),
      kv('难度 / 分值', `${ch.difficulty || '—'} · ${ch.points ?? '—'} pts`),
      kv('Interaction', ch.interaction || '—'),
      kv('Priority', ch.priority !== null && ch.priority !== undefined ? String(ch.priority) : '—'),
      kv('Attempts', `${ch.attempts ?? 0} / ${ch.max_attempts ?? '—'}`, true),
      kv('当前耗时', fmtDur(ch.elapsed_sec), true),
      kv('累计耗时', fmtDur(ch.total_elapsed_sec), true),
      kv('Tokens', `${fmtTokens(ch.tokens_total || 0)} (${fmtNumber(ch.tokens_total || 0)})`, true),
      kv('Notes 更新', ch.notes_updated_at ? fmtRel(ch.notes_updated_epoch) : '—'),
      kv('Target', ch.has_target ? `${target.host}:${target.port ?? ''}` : '未绑定', true),
      kv('开始时间', ch.started_at || '—'),
      kv('结束时间', ch.finished_at || '—'),
      kv('更新时间', ch.updated_at || '—')
    ),
    badges.length ? h('div', { class: 'pc-meta', style: { marginTop: '8px' } },
      h('span', { class: 'muted', text: 'Tags:' }),
      badges.map((t) => h('span', { class: 'tag', text: String(t) }))
    ) : null,
    data.description ? h('details', { class: 'collapsible', dataset: { sec: 'desc' }, style: { marginTop: '9px' }, open: openStates.desc === true },
      h('summary', null,
        h('span', { class: 'sum-left' }, icon('list'), '题面描述'),
        h('span', { class: 'chev' }, icon('chevron'))
      ),
      h('div', { class: 'details-body' }, h('div', { class: 'desc-box', text: data.description }))
    ) : null
  );

  // ---- Section 2: current activity ----
  const activity = Array.isArray(data.activity) ? data.activity : [];
  const activityCard = h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' }, h('span', { text: '当前在做什么' }),
      h('span', { class: 'sub', text: activity.length ? `最近 ${activity.length} 条 activity` : '暂无 activity' })));
  const lastAct = activity[0];
  if (lastAct) {
    activityCard.appendChild(h('div', { class: 'activity-now' },
      h('div', { class: 'now-head' },
        kindPill(lastAct.kind),
        lastAct.tool ? h('span', { class: 'act-tool', text: lastAct.tool }) : null,
        h('span', { class: 'mono', text: lastAct.ts ? fmtRel(lastAct.ts_epoch) : '—', dataset: lastAct.ts_epoch ? { relTs: String(lastAct.ts_epoch) } : {} }),
        lastAct.tokens ? h('span', { class: 'muted', text: `${fmtNumber(lastAct.tokens)} tok` }) : null
      ),
      h('div', { class: 'now-text', text: lastAct.summary || '(空摘要)' })
    ));
    const list = h('div', { class: 'activity-list' });
    activity.forEach((a) => {
      list.appendChild(h('div', { class: 'activity-item' },
        h('div', { class: 'act-time', title: a.ts || '', dataset: a.ts_epoch ? { relTs: String(a.ts_epoch) } : {}, text: a.ts_epoch ? fmtRel(a.ts_epoch) : (a.ts || '—') }),
        h('div', { class: 'act-kind' },
          kindPill(a.kind),
          a.tool ? h('span', { class: 'act-tool', text: a.tool }) : null
        ),
        h('div', { class: 'act-text', text: a.summary || '(空)' })
      ));
    });
    activityCard.appendChild(list);
  } else {
    activityCard.appendChild(h('div', { class: 'empty-state', text: '暂无 activity.jsonl 记录（worker 尚未写入当前步骤）' }));
  }

  // ---- Section 3: notes.md ----
  const notes = data.notes || {};
  const notesOpen = openStates.notes === undefined ? true : openStates.notes;
  const notesCard = h('details', { class: 'collapsible', dataset: { sec: 'notes' }, open: notesOpen },
    h('summary', null,
      h('span', { class: 'sum-left' }, icon('note'), 'notes.md',
        h('span', { class: 'sum-meta', text: notes.exists
          ? `${fmtNumber((notes.text || '').length)} 字符 · 更新于 ${fmtRel(notes.updated_epoch)}${notes.truncated ? ' · 已截断' : ''}`
          : '文件不存在' })),
      h('span', { class: 'chev' }, icon('chevron'))
    ),
    h('div', { class: 'details-body' },
      notes.exists
        ? h('pre', { class: 'notes-pre', text: notes.text || '(空)' })
        : h('div', { class: 'empty-state', text: '尚无 notes.md' })
    )
  );

  // ---- Section 3b: isolated parallel branches + shared knowledge ----
  const branches = Array.isArray(data.branches) ? data.branches : [];
  const branchesCard = branches.length ? h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' },
      h('span', { text: '并行分支（static fan-out）' }),
      h('span', { class: 'sub', text: `${branches.length} 个分支 · ${branches.filter((b) => b.status === 'running' || b.status === 'queued').length} 个活跃` })
    ),
    h('div', { class: 'branch-list' },
      branches.map((b) => h('div', { class: 'branch-item' },
        h('div', { class: 'branch-head' },
          h('span', { class: 'mono', text: b.branch_id || '—' }),
          statusBadge(b.status || 'queued'),
          h('span', { class: 'muted', text: `consultant=${b.consultant || '—'} · model=${b.model || '—'} · attempts=${b.attempts ?? 0}/${b.max_attempts ?? 1} · tokens=${fmtNumber(b.tokens_total || 0)} · ${fmtDur(b.elapsed_sec || 0)}` }),
          (b.status === 'running' || b.status === 'queued') ? h('button', {
            class: 'btn btn-danger btn-sm', type: 'button',
            onclick: (ev) => runOp(ev.currentTarget, 'stop', { challenge: ch.id, branch: b.branch_id },
              { confirm: `确认停止分支 ${b.branch_id}？`, confirmTitle: '停止分支', danger: true }),
          }, '停止分支') : null
        ),
        b.strategy ? h('div', { class: 'branch-strategy', text: b.strategy }) : null,
        b.last_error ? h('div', { class: 'branch-error', text: b.last_error }) : null
      ))
    )
  ) : null;

  const knowledge = data.knowledge || {};
  const knowledgeCard = knowledge.exists ? h('details', { class: 'collapsible', dataset: { sec: 'knowledge' }, open: openStates.knowledge === true },
    h('summary', null,
      h('span', { class: 'sum-left' }, icon('list'), '共享知识 knowledge.md',
        h('span', { class: 'sum-meta', text: `${knowledge.count ?? 0} 条记录` })),
      h('span', { class: 'chev' }, icon('chevron'))
    ),
    h('div', { class: 'details-body' },
      h('pre', { class: 'notes-pre', text: knowledge.text || '(空)' })
    )
  ) : null;

  // ---- Section 4: flags & subquestions ----
  const flags = Array.isArray(data.flags) ? data.flags : [];
  const flagsCard = h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' },
      h('span', { text: 'Candidate Flags' }),
      h('span', { class: 'sub', text: `${flags.filter((f) => f.flag).length} 个候选 · ${flags.filter((f) => f.verified).length} 个已验证` })
    )
  );
  if (!flags.length) {
    flagsCard.appendChild(h('div', { class: 'empty-state', text: '尚无候选 flag' }));
  } else {
    flags.forEach((f) => flagsCard.appendChild(renderFlagItem(ch, f)));
  }

  const subquestions = Array.isArray(data.subquestions) ? data.subquestions : [];
  const subsCard = subquestions.length ? h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' }, h('span', { text: '子题列表' }), h('span', { class: 'sub', text: `${subquestions.length} 个` })),
    h('div', { class: 'subq-list' },
      subquestions.map((sq) => {
        const matched = flags.find((f) => String(f.sub_id) === String(sq.id) || String(f.id) === String(sq.id));
        return h('div', { class: 'subq-item' },
          h('span', { class: 'subq-id', text: `#${sq.id}` }),
          h('span', { text: sq.name || String(sq.id) }),
          matched ? (matched.verified ? h('span', { class: 'badge badge-success' }, '已解') : h('span', { class: 'badge badge-neutral' }, '待解')) : h('span', { class: 'badge badge-neutral' }, '待解'),
          sq.points !== undefined && sq.points !== null ? h('span', { class: 'muted', text: `${sq.points} pts` }) : null
        );
      })
    )
  ) : null;

  // ---- Section 5: results summary ----
  const result = data.result || {};
  const resultCard = h('div', { class: 'detail-card' },
    h('div', { class: 'detail-card-title' }, h('span', { text: '结果与最近一次运行' }),
      h('span', { class: 'sub', text: result.exists ? `结束于 ${result.ts || '—'}` : '尚无 result 文件' }))
  );
  if (data.last_summary) {
    resultCard.appendChild(h('div', { class: 'result-block' },
      h('div', { class: 'label', text: 'last_summary' }),
      h('div', { class: 'body', text: data.last_summary })
    ));
  }
  if (data.last_next_steps) {
    resultCard.appendChild(h('div', { class: 'result-block' },
      h('div', { class: 'label', text: 'last_next_steps' }),
      h('div', { class: 'body', text: data.last_next_steps })
    ));
  }
  if (data.last_error) {
    resultCard.appendChild(h('div', { class: 'result-block' },
      h('div', { class: 'label', text: 'last_error' }),
      h('div', { class: 'body', style: { color: '#ffb6be' }, text: data.last_error })
    ));
  }
  if (result.exists) {
    const usage = result.usage || {};
    const totalTok = usage.totalTokens ?? usage.total_tokens ?? 0;
    const grid = h('div', { class: 'result-grid' },
      metric('duration_sec', fmtDur(result.duration_sec)),
      metric('totalTokens', fmtNumber(totalTok)),
      metric('input / output', `${fmtNumber(usage.input || 0)} / ${fmtNumber(usage.output || 0)}`),
      metric('cacheRead / reasoning', `${fmtNumber(usage.cacheRead || 0)} / ${fmtNumber(usage.reasoning || 0)}`),
      metric('stop_reason', result.stop_reason || '—'),
      metric('returncode / timed_out', `${result.returncode ?? '—'} / ${result.timed_out ? '是' : '否'}`),
      metric('prompt_profile', result.prompt_profile || '—'),
      metric('settled_aborted', result.settled_aborted ? '是' : '否')
    );
    resultCard.appendChild(grid);
    if (result.tool_counts && Object.keys(result.tool_counts).length) {
      resultCard.appendChild(h('div', { class: 'result-block' },
        h('div', { class: 'label', text: 'tool_counts' }),
        h('div', { class: 'tool-chips' }, Object.entries(result.tool_counts).map(([k, v]) => h('span', { class: 'tool-chip', text: `${k}×${v}` })))
      ));
    }
    if (result.error_message) {
      resultCard.appendChild(h('div', { class: 'result-block' },
        h('div', { class: 'label', text: 'error_message' }),
        h('div', { class: 'body', style: { color: '#ffb6be' }, text: result.error_message })
      ));
    }
    if (result.final_text) {
      resultCard.appendChild(h('details', { class: 'collapsible', dataset: { sec: 'final' }, style: { marginTop: '8px' }, open: openStates.final === true },
        h('summary', null, h('span', { class: 'sum-left' }, icon('terminal'), 'final_text'), h('span', { class: 'chev' }, icon('chevron'))),
        h('div', { class: 'details-body' }, h('pre', { class: 'code-block', text: result.final_text }))
      ));
    }
  } else if (!data.last_summary && !data.last_next_steps && !data.last_error) {
    resultCard.appendChild(h('div', { class: 'empty-state', text: '尚未产生 worker 结果' }));
  } else {
    resultCard.appendChild(h('div', { class: 'result-block' },
      h('div', { class: 'label', text: 'last_usage / duration（来自 status）' }),
      h('div', { class: 'body mono', text: `duration=${data.last_duration_sec ?? '—'}s · tokens=${fmtNumber((data.last_usage || {}).totalTokens || 0)} · stop=${data.last_stop_reason || '—'}` })
    ));
  }

  // ---- Section 6: raw pi events (lazy) ----
  const rawInfo = data.raw_events || {};
  const rawStatus = h('span', { class: 'muted', text: rawInfo.exists ? `文件 ${fmtBytes(rawInfo.size)} · 展开后按需加载` : '未找到 events.jsonl' });
  const rawPre = h('pre', { class: 'code-block raw-pre hidden' });
  const rawRefreshBtn = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', title: '重新读取末尾 150 行' }, icon('refresh'), '刷新 tail');
  const rawDetails = h('details', { class: 'collapsible', dataset: { sec: 'raw' }, open: openStates.raw === true },
    h('summary', null,
      h('span', { class: 'sum-left' }, icon('terminal'), '原始 pi 事件 tail', h('span', { class: 'sum-meta', text: rawInfo.exists ? `${fmtBytes(rawInfo.size)}` : '无文件' })),
      h('span', { class: 'chev' }, icon('chevron'))
    ),
    h('div', { class: 'details-body' },
      h('div', { class: 'raw-events-toolbar' }, rawStatus, rawRefreshBtn),
      rawPre
    )
  );
  const loadRaw = (force) => {
    rawRefreshBtn.onclick = () => loadRawEvents(ch.id, rawPre, rawStatus, true);
    if (!rawInfo.exists) {
      rawStatus.textContent = '未找到 raw pi 事件文件（state/logs/<slug>.events.jsonl）';
      rawRefreshBtn.disabled = true;
      return;
    }
    rawRefreshBtn.disabled = false;
    if (force) delete state.rawCache[ch.id];
    const cached = state.rawCache[ch.id];
    if (cached) {
      renderRawEvents(cached, rawPre, rawStatus);
      return;
    }
    loadRawEvents(ch.id, rawPre, rawStatus, false);
  };
  rawDetails.addEventListener('toggle', () => {
    if (rawDetails.open) loadRaw(false);
  });
  if (rawDetails.open) {
    // Will be executed after append; schedule.
    setTimeout(() => loadRaw(false), 0);
  }

  body.appendChild(basicCard);
  body.appendChild(activityCard);
  body.appendChild(notesCard);
  if (branchesCard) body.appendChild(branchesCard);
  if (knowledgeCard) body.appendChild(knowledgeCard);
  body.appendChild(flagsCard);
  if (subsCard) body.appendChild(subsCard);
  body.appendChild(resultCard);
  body.appendChild(rawDetails);
  body.appendChild(h('datalist', { id: 'thinking-options' },
    h('option', { value: 'low' }), h('option', { value: 'medium' }), h('option', { value: 'high' })
  ));
  if (options.preserveScroll) body.scrollTop = prevScroll;
  else body.scrollTop = 0;
}

function kv(k, v, mono) {
  return h('div', { class: 'kv' },
    h('div', { class: 'k', text: k }),
    h('div', { class: 'v' + (mono ? ' mono' : ''), title: typeof v === 'string' ? v : '' }, v)
  );
}

function metric(k, v) {
  return h('div', { class: 'result-metric' },
    h('div', { class: 'k', text: k }),
    h('div', { class: 'v', text: v })
  );
}

function kindPill(kind) {
  const k = String(kind || 'activity').toLowerCase();
  const allowed = ['tool', 'note', 'flag', 'status', 'consult', 'worker'];
  const cls = allowed.includes(k) ? 'kind-' + k : '';
  return h('span', { class: 'kind-pill ' + cls, text: k });
}

function fmtBytes(n) {
  const size = Number(n || 0);
  if (size >= 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  if (size >= 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${size} B`;
}

function renderFlagItem(ch, f) {
  const platform = f.platform || null;
  let cls = 'flag-item';
  if (f.verified) cls += ' verified';
  if (f.platform_rejected || (platform && platform.status === 'rejected')) cls += ' rejected';
  const item = h('div', { class: cls });
  const platformBadge = platform
    ? (platform.status === 'confirmed'
      ? h('span', { class: 'badge badge-success' }, icon('checkCircle'), '平台确认')
      : platform.status === 'rejected'
        ? h('span', { class: 'badge badge-danger' }, icon('x'), '平台失败')
        : h('span', { class: 'badge badge-neutral' }, '已提交待确认'))
    : h('span', { class: 'badge badge-neutral' }, '平台未提交');
  item.appendChild(h('div', { class: 'flag-item-head' },
    h('span', { class: 'badge badge-mono', text: `sub ${f.sub_id || f.id || 'main'}` }),
    h('span', { class: 'flag-item-name', text: f.name || f.id || 'flag' }),
    f.verified ? h('span', { class: 'badge badge-success' }, icon('checkCircle'), '本地已验证') : h('span', { class: 'badge badge-neutral' }, '候选'),
    platformBadge,
    f.confidence !== null && f.confidence !== undefined && f.confidence !== '' ? h('span', { class: 'tag', text: `置信度 ${fmtConfidence(f.confidence)}` }) : null
  ));
  item.appendChild(h('div', { class: 'flag-row' },
    h('code', { class: 'flag-code', text: f.flag || '(空)', title: f.flag || '' }),
    h('button', { class: 'icon-btn', type: 'button', title: '复制 flag', onclick: () => copyText(f.flag || '') }, icon('copy')),
    f.platform_confirmed || f.platform_rejected ? null : h('button', {
      class: 'btn btn-ok btn-sm', type: 'button',
      onclick: (ev) => runOp(ev.currentTarget, 'flag-result', { challenge: ch.id, sub: f.sub_id || f.id || 'main', flag: f.flag, ok: true }),
    }, '平台成功'),
    f.platform_confirmed || f.platform_rejected ? null : h('button', {
      class: 'btn btn-danger btn-sm', type: 'button',
      onclick: (ev) => runOp(ev.currentTarget, 'flag-result', { challenge: ch.id, sub: f.sub_id || f.id || 'main', flag: f.flag, ok: false },
        { confirm: `确认记录 ${ch.id} / sub=${f.sub_id || f.id || 'main'} 的平台提交失败？`, confirmTitle: '平台提交失败', danger: true }),
    }, '平台失败')
  ));
  const meta = [];
  if (f.verified_at) meta.push(`验证于 ${f.verified_at}`);
  if (f.source) meta.push(`来源 ${f.source}`);
  if (f.evidence) meta.push(`证据：${f.evidence}`);
  if (f.needs_review) meta.push(`待人工复核：${f.review_reason || f.reason || '低置信/疑似包装'}`);
  if (platform && platform.ts) meta.push(`平台回执 ${platform.ts}`);
  if (platform && platform.reason) meta.push(`回执：${platform.reason}`);
  if (meta.length) item.appendChild(h('div', { class: 'flag-item-meta' }, meta.map((m) => h('span', { text: m }))));
  if (f.reason && String(f.reason).toLowerCase() !== 'ok') item.appendChild(h('div', { class: 'flag-item-reason', text: `原因：${f.reason}` }));
  return item;
}

async function loadRawEvents(cid, preEl, statusEl, force) {
  statusEl.textContent = '正在读取日志末尾…';
  preEl.classList.remove('hidden');
  try {
    const data = await apiGet(`/api/challenge/${cidPath(cid)}/raw-events?lines=150`);
    state.rawCache[cid] = data;
    renderRawEvents(data, preEl, statusEl);
  } catch (err) {
    statusEl.textContent = `读取失败：${err.message || err}`;
    preEl.textContent = '';
  }
}

function renderRawEvents(data, preEl, statusEl) {
  if (!data || !data.exists) {
    statusEl.textContent = '未找到 raw pi 事件文件';
    preEl.textContent = '';
    return;
  }
  const lines = Array.isArray(data.lines) ? data.lines : [];
  statusEl.textContent = `最近 ${lines.length} 行 · 文件 ${fmtBytes(data.size)}${data.any_line_truncated ? ' · 超大单行已截断' : ''}`;
  preEl.classList.remove('hidden');
  preEl.textContent = lines.length ? lines.join('\n') : '(文件为空)';
  preEl.scrollTop = preEl.scrollHeight;
}

/* ------------------------------------------------------------------ */
/* Init / controls                                                    */
/* ------------------------------------------------------------------ */

function updateHeaderHeight() {
  const bar = $id('topbar');
  if (!bar) return;
  const rect = bar.getBoundingClientRect();
  const hgt = Math.max(0, Math.round(rect.height));
  document.documentElement.style.setProperty('--header-h', hgt + 'px');
}

function bindControls() {
  const search = $id('search-input');
  let searchTimer = null;
  search.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.filters.search = search.value;
      renderChallenges(state.snapshot);
    }, 80);
  });
  $id('filter-category').addEventListener('change', (e) => {
    state.filters.category = e.target.value;
    renderChallenges(state.snapshot);
  });
  $id('filter-status').addEventListener('change', (e) => {
    state.filters.status = e.target.value;
    renderChallenges(state.snapshot);
    if (state.snapshot) renderOverview(state.snapshot);
  });
  $id('filter-wave').addEventListener('change', (e) => {
    state.filters.wave = e.target.value;
    renderChallenges(state.snapshot);
  });
  $id('filter-sort').addEventListener('change', (e) => {
    state.filters.sort = e.target.value;
    renderChallenges(state.snapshot);
  });
  $id('clear-filters').addEventListener('click', () => {
    state.filters = { search: '', category: 'all', status: 'all', wave: 'all', sort: 'default' };
    search.value = '';
    $id('filter-category').value = 'all';
    $id('filter-status').value = 'all';
    $id('filter-wave').value = 'all';
    $id('filter-sort').value = 'default';
    renderChallenges(state.snapshot);
    if (state.snapshot) renderOverview(state.snapshot);
  });
  $id('error-banner-retry').addEventListener('click', () => { fetchSnapshot(false); });
  bindChatControls();
  $id('drawer-close').addEventListener('click', closeDrawer);
  $id('drawer-backdrop').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      const modalRoot = $id('modal-root');
      if (modalRoot && !modalRoot.classList.contains('hidden')) {
        closeModal();
        return;
      }
      if (state.selectedCid) closeDrawer();
    }
  });
  window.addEventListener('resize', updateHeaderHeight);
  if (window.ResizeObserver) {
    const ro = new ResizeObserver(updateHeaderHeight);
    ro.observe($id('topbar'));
  }
}

function injectStaticIcons() {
  $id('brand-mark').innerHTML = ICONS.shield;
  $id('pending-icon').innerHTML = ICONS.inbox;
  $id('challenges-icon').innerHTML = ICONS.list;
  $id('events-icon').innerHTML = ICONS.activity;
  $id('chat-icon').innerHTML = ICONS.chat;
  $id('search-icon').innerHTML = ICONS.search;
  $id('drawer-close').innerHTML = ICONS.x;
  $id('sound-icon').innerHTML = state.soundEnabled ? ICONS.bell : ICONS.bellOff;
  if (!$id('thinking-options')) {
    document.body.appendChild(h('datalist', { id: 'thinking-options' },
      h('option', { value: 'low' }),
      h('option', { value: 'medium' }),
      h('option', { value: 'high' })
    ));
  }
}

function showInitialLoading() {
  const pendingList = $id('pending-list');
  pendingList.appendChild(h('div', { class: 'pending-empty' },
    h('span', { class: 'skeleton', style: { width: '180px' } }),
    h('div', { class: 'muted', text: '正在加载待办队列…' })
  ));
  const tbody = $id('chal-tbody');
  tbody.appendChild(h('tr', null, h('td', { class: 'loading-row', colspan: '10', text: '正在读取题目状态…' })));
  $id('events-list').appendChild(h('div', { class: 'event-empty', text: '正在加载事件流…' }));
  const chatList = $id('chat-messages');
  if (chatList) chatList.appendChild(h('div', { class: 'chat-empty', text: '正在加载总管消息…' }));
}

function init() {
  state.rawCache = {};
  injectStaticIcons();
  setupSoundToggle();
  bindControls();
  updateHeaderHeight();
  showInitialLoading();
  tick();
  setInterval(tick, 1000);

  fetchSnapshot(false);
  connectSSE();
  setTimeout(() => {
    if (!state.sseConnected && !state.pollingTimer) startPolling();
  }, 3500);
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
