const TOKEN_KEY = 'rbac_demo_token';
// 切换后端：这里改成 PHP 后端地址
// Node 前端一般跑在 http://localhost:3000
// PHP 后端（通过 php -S）跑在 http://localhost:8000
const BACKEND_BASE = 'http://localhost:8000';

const el = {
  loginForm: document.getElementById('loginForm'),
  username: document.getElementById('username'),
  password: document.getElementById('password'),
  logoutBtn: document.getElementById('logoutBtn'),
  meBtn: document.getElementById('meBtn'),
  usersBtn: document.getElementById('usersBtn'),
  rolesBtn: document.getElementById('rolesBtn'),
  output: document.getElementById('output'),
  statusBadge: document.getElementById('statusBadge'),
};

function getToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

function setToken(token) {
  if (!token) {
    localStorage.removeItem(TOKEN_KEY);
  } else {
    localStorage.setItem(TOKEN_KEY, token);
  }
  renderStatus();
}

function renderStatus() {
  const token = getToken();
  if (token) {
    el.statusBadge.textContent = '已登录';
    el.statusBadge.classList.add('ok');
  } else {
    el.statusBadge.textContent = '未登录';
    el.statusBadge.classList.remove('ok');
  }
}

function pretty(obj) {
  return JSON.stringify(obj, null, 2);
}

function show(data) {
  el.output.textContent = typeof data === 'string' ? data : pretty(data);
}

async function api(path, options = {}) {
  const token = getToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const url = `${BACKEND_BASE}${path}`;
  const res = await fetch(url, { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  const body = isJson ? await res.json().catch(() => null) : await res.text();

  if (!res.ok) {
    const msg = isJson ? body : { message: String(body || '请求失败') };
    throw Object.assign(new Error(msg?.message || '请求失败'), {
      status: res.status,
      body: msg,
    });
  }

  return body;
}

el.loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = el.username.value.trim();
  const password = el.password.value;

  try {
    show('登录中...');
    const data = await api('/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    setToken(data.token);
    show({ ok: true, ...data });
  } catch (err) {
    setToken('');
    show({
      ok: false,
      status: err.status,
      error: err.message,
      details: err.body,
    });
  }
});

el.logoutBtn.addEventListener('click', () => {
  setToken('');
  show({ ok: true, message: '已退出登录' });
});

el.meBtn.addEventListener('click', async () => {
  try {
    show('请求中...');
    const data = await api('/me');
    show(data);
  } catch (err) {
    show({ ok: false, status: err.status, error: err.message, details: err.body });
  }
});

el.usersBtn.addEventListener('click', async () => {
  try {
    show('请求中...');
    const data = await api('/users');
    show(data);
  } catch (err) {
    show({ ok: false, status: err.status, error: err.message, details: err.body });
  }
});

el.rolesBtn.addEventListener('click', async () => {
  try {
    show('请求中...');
    const data = await api('/roles');
    show(data);
  } catch (err) {
    show({ ok: false, status: err.status, error: err.message, details: err.body });
  }
});

renderStatus();

