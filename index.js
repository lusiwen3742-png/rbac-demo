const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'a_very_secret_key_change_me';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const PERMISSIONS = {
  USER_READ: 'user.read',
  USER_CREATE: 'user.create',
  USER_DELETE: 'user.delete',
  ROLE_READ: 'role.read',
};

const roles = [
  {
    name: 'admin',
    permissions: [
      PERMISSIONS.USER_READ,
      PERMISSIONS.USER_CREATE,
      PERMISSIONS.USER_DELETE,
      PERMISSIONS.ROLE_READ,
    ],
  },
  {
    name: 'user',
    permissions: [PERMISSIONS.USER_READ],
  },
];

const users = [
  {
    id: 1,
    username: 'admin',
    passwordHash: bcrypt.hashSync('123456', 10),
    roles: ['admin'],
  },
  {
    id: 2,
    username: 'alice',
    passwordHash: bcrypt.hashSync('123456', 10),
    roles: ['user'],
  },
];

function getUserPermissions(user) {
  const perms = new Set();
  user.roles.forEach((roleName) => {
    const role = roles.find((r) => r.name === roleName);
    if (role) {
      role.permissions.forEach((p) => perms.add(p));
    }
  });
  return Array.from(perms);
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res
      .status(401)
      .json({ message: '缺少 Authorization 头，格式：Bearer <token>' });
  }

  const [type, token] = authHeader.split(' ');
  if (type !== 'Bearer' || !token) {
    return res
      .status(401)
      .json({ message: 'Authorization 格式错误，应为 Bearer <token>' });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = users.find((u) => u.id === payload.userId);
    if (!user) {
      return res.status(401).json({ message: '用户不存在或已被删除' });
    }
    req.user = user;
    req.userPermissions = getUserPermissions(user);
    next();
  } catch (err) {
    return res.status(401).json({ message: '无效或过期的 token' });
  }
}

function requirePermissions(...requiredPermissions) {
  return (req, res, next) => {
    const userPermissions = req.userPermissions || [];
    const hasAll = requiredPermissions.every((p) =>
      userPermissions.includes(p),
    );
    if (!hasAll) {
      return res.status(403).json({
        message: '权限不足',
        required: requiredPermissions,
        owned: userPermissions,
      });
    }
    next();
  };
}

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const user = users.find((u) => u.username === username);
  if (!user) {
    return res.status(400).json({ message: '用户名或密码错误' });
  }
  const ok = bcrypt.compareSync(password, user.passwordHash);
  if (!ok) {
    return res.status(400).json({ message: '用户名或密码错误' });
  }

  const token = jwt.sign(
    {
      userId: user.id,
      username: user.username,
      roles: user.roles,
    },
    JWT_SECRET,
    { expiresIn: '2h' },
  );

  res.json({
    message: '登录成功',
    token,
  });
});

app.get('/me', authMiddleware, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username,
    roles: req.user.roles,
    permissions: req.userPermissions,
  });
});

app.get(
  '/users',
  authMiddleware,
  requirePermissions(PERMISSIONS.USER_READ),
  (req, res) => {
    const simpleUsers = users.map((u) => ({
      id: u.id,
      username: u.username,
      roles: u.roles,
    }));
    res.json(simpleUsers);
  },
);

app.post(
  '/users',
  authMiddleware,
  requirePermissions(PERMISSIONS.USER_CREATE),
  (req, res) => {
    const { username, password, roles: newRoles } = req.body;
    if (!username || !password) {
      return res
        .status(400)
        .json({ message: 'username 和 password 必填' });
    }
    if (users.find((u) => u.username === username)) {
      return res.status(400).json({ message: '用户名已存在' });
    }

    const id = users.length ? users[users.length - 1].id + 1 : 1;
    const passwordHash = bcrypt.hashSync(password, 10);
    const user = {
      id,
      username,
      passwordHash,
      roles: newRoles && newRoles.length ? newRoles : ['user'],
    };
    users.push(user);

    res.status(201).json({
      id: user.id,
      username: user.username,
      roles: user.roles,
    });
  },
);

app.delete(
  '/users/:id',
  authMiddleware,
  requirePermissions(PERMISSIONS.USER_DELETE),
  (req, res) => {
    const id = Number(req.params.id);
    const index = users.findIndex((u) => u.id === id);
    if (index === -1) {
      return res.status(404).json({ message: '用户不存在' });
    }
    users.splice(index, 1);
    res.status(204).send();
  },
);

app.get(
  '/roles',
  authMiddleware,
  requirePermissions(PERMISSIONS.ROLE_READ),
  (req, res) => {
    res.json(roles);
  },
);

app.listen(PORT, () => {
  console.log(`RBAC server running at http://localhost:${PORT}`);
});

