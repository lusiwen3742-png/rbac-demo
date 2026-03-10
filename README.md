# RBAC Demo (Node.js + Browser UI)

一个最小可运行的 RBAC（基于角色的访问控制）示例：Node.js/Express 提供 API，浏览器前端页面负责登录并调用受保护接口。

## Features

- JWT 登录：`POST /login`
- 认证：`Authorization: Bearer <token>`
- 授权：按权限字符串控制接口访问（RBAC）
- 前端：静态页面 `public/`，打开浏览器即可登录测试

## Quick Start

安装依赖并启动：

```bash
npm install
npm start
```

打开浏览器：

- `http://localhost:3000/`

测试账号：

- `admin` / `123456`（拥有全部权限）
- `alice` / `123456`（只有 `user.read`）

## API

- `POST /login` -> `{ token }`
- `GET /me`（需要登录）
- `GET /users`（需要 `user.read`）
- `GET /roles`（需要 `role.read`）

