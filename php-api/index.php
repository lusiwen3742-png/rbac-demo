<?php

// 简单的 PHP 版 RBAC 后台，提供和 Node 版本类似的接口：
// POST /login
// GET  /me
// GET  /users
// GET  /roles
//
// 运行方式：
//   cd php-api
//   php -S localhost:8000
//
// 然后前端或 Postman 访问 http://localhost:8000/login 等。

header('Content-Type: application/json; charset=utf-8');

// 允许跨域，方便你从浏览器其他端口访问（比如 3000 的前端）。
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, POST, OPTIONS, DELETE');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ====== 配置与“虚拟数据库” ======

$JWT_SECRET = 'a_very_secret_key_change_me_php';

// 简单密码哈希（示例用，生产建议用 password_hash 存在数据库中）
function hashPassword($plain)
{
    return password_hash($plain, PASSWORD_BCRYPT);
}

// 用一个数组模拟数据库和表结构：
// - permissions 表：系统支持的权限
// - roles 表：角色
// - users 表：用户
// - role_permissions 表：角色与权限的关系（示例）
$DB = [
    'permissions' => [
        [
            'code' => 'user.read',
            'name' => '查看用户',
        ],
        [
            'code' => 'user.create',
            'name' => '创建用户',
        ],
        [
            'code' => 'user.delete',
            'name' => '删除用户',
        ],
        [
            'code' => 'role.read',
            'name' => '查看角色',
        ],
    ],
    'roles' => [
        [
            'id' => 1,
            'name' => 'admin',
        ],
        [
            'id' => 2,
            'name' => 'user',
        ],
    ],
    // 角色与权限的关系表
    'role_permissions' => [
        // admin 拥有全部权限
        ['role_id' => 1, 'permission_code' => 'user.read'],
        ['role_id' => 1, 'permission_code' => 'user.create'],
        ['role_id' => 1, 'permission_code' => 'user.delete'],
        ['role_id' => 1, 'permission_code' => 'role.read'],
        // 普通用户只有 user.read
        ['role_id' => 2, 'permission_code' => 'user.read'],
    ],
    // 用户表
    'users' => [
        [
            'id' => 1,
            'username' => 'admin',
            'passwordHash' => hashPassword('123456'),
            'role_id' => 1,
        ],
        [
            'id' => 2,
            'username' => 'alice',
            'passwordHash' => hashPassword('123456'),
            'role_id' => 2,
        ],
    ],
];

// 为了兼容下面已有代码，这里再导出几个“视图”变量：
// PERMISSIONS：权限常量
// roles：包含 name 和 permissions 的角色视图
// users：包含 roles（字符串数组）的用户视图

// 权限常量
$PERMISSIONS = [
    'USER_READ'   => 'user.read',
    'USER_CREATE' => 'user.create',
    'USER_DELETE' => 'user.delete',
    'ROLE_READ'   => 'role.read',
];

// 从“表”构建角色视图
$roles = [];
foreach ($DB['roles'] as $roleRow) {
    $perms = [];
    foreach ($DB['role_permissions'] as $rp) {
        if ($rp['role_id'] === $roleRow['id']) {
            $perms[] = $rp['permission_code'];
        }
    }
    $roles[] = [
        'name' => $roleRow['name'],
        'permissions' => $perms,
    ];
}

// 从“表”构建用户视图
$users = [];
foreach ($DB['users'] as $userRow) {
    $roleNames = [];
    foreach ($DB['roles'] as $roleRow) {
        if ($roleRow['id'] === $userRow['role_id']) {
            $roleNames[] = $roleRow['name'];
        }
    }
    $users[] = [
        'id' => $userRow['id'],
        'username' => $userRow['username'],
        'passwordHash' => $userRow['passwordHash'],
        'roles' => $roleNames,
    ];
}

// ====== 工具函数 ======

function json_body()
{
    $raw = file_get_contents('php://input');
    $data = json_decode($raw, true);
    return is_array($data) ? $data : [];
}

function json_response($data, $status = 200)
{
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT);
    exit;
}

function get_user_permissions($user, $roles)
{
    $perms = [];
    foreach ($user['roles'] as $roleName) {
        foreach ($roles as $r) {
            if ($r['name'] === $roleName) {
                foreach ($r['permissions'] as $p) {
                    $perms[$p] = true;
                }
            }
        }
    }
    return array_keys($perms);
}

// ====== 简单 JWT 实现（HS256） ======

function base64url_encode($data)
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function base64url_decode($data)
{
    $remainder = strlen($data) % 4;
    if ($remainder) {
        $padlen = 4 - $remainder;
        $data .= str_repeat('=', $padlen);
    }
    return base64_decode(strtr($data, '-_', '+/'));
}

function jwt_sign($payload, $secret, $expSeconds = 7200)
{
    $header = ['alg' => 'HS256', 'typ' => 'JWT'];
    $payload['exp'] = time() + $expSeconds;

    $segments = [];
    $segments[] = base64url_encode(json_encode($header));
    $segments[] = base64url_encode(json_encode($payload));
    $signing_input = implode('.', $segments);

    $signature = hash_hmac('sha256', $signing_input, $secret, true);
    $segments[] = base64url_encode($signature);

    return implode('.', $segments);
}

function jwt_verify($token, $secret)
{
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }
    list($b64_header, $b64_payload, $b64_signature) = $parts;
    $signing_input = $b64_header . '.' . $b64_payload;
    $signature = base64url_decode($b64_signature);
    $expected = hash_hmac('sha256', $signing_input, $secret, true);

    if (!hash_equals($expected, $signature)) {
        return null;
    }

    $payload = json_decode(base64url_decode($b64_payload), true);
    if (!is_array($payload)) {
        return null;
    }
    if (isset($payload['exp']) && time() >= $payload['exp']) {
        return null;
    }
    return $payload;
}

// ====== 认证 & 授权 ======

function current_user_and_permissions($JWT_SECRET, $users, $roles)
{
    $auth = isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : '';
    if (!$auth) {
        json_response(['message' => '缺少 Authorization 头，格式：Bearer <token>'], 401);
    }
    if (stripos($auth, 'Bearer ') !== 0) {
        json_response(['message' => 'Authorization 格式错误，应为 Bearer <token>'], 401);
    }
    $token = trim(substr($auth, 7));
    $payload = jwt_verify($token, $JWT_SECRET);
    if (!$payload || !isset($payload['userId'])) {
        json_response(['message' => '无效或过期的 token'], 401);
    }
    foreach ($users as $u) {
        if ($u['id'] === $payload['userId']) {
            $perms = get_user_permissions($u, $roles);
            return [$u, $perms];
        }
    }
    json_response(['message' => '用户不存在或已被删除'], 401);
}

function require_permissions($required, $owned)
{
    foreach ($required as $perm) {
        if (!in_array($perm, $owned, true)) {
            json_response([
                'message' => '权限不足',
                'required' => $required,
                'owned' => $owned,
            ], 403);
        }
    }
}

// ====== 路由分发 ======

$method = $_SERVER['REQUEST_METHOD'];
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

// 去掉可能的尾部斜杠
if (strlen($uri) > 1) {
    $uri = rtrim($uri, '/');
}

// POST /login
if ($method === 'POST' && $uri === '/login') {
    $body = json_body();
    $username = isset($body['username']) ? $body['username'] : '';
    $password = isset($body['password']) ? $body['password'] : '';

    global $users, $JWT_SECRET;

    $found = null;
    foreach ($users as $u) {
        if ($u['username'] === $username) {
            $found = $u;
            break;
        }
    }
    if (!$found || !password_verify($password, $found['passwordHash'])) {
        json_response(['message' => '用户名或密码错误'], 400);
    }

    $token = jwt_sign([
        'userId' => $found['id'],
        'username' => $found['username'],
        'roles' => $found['roles'],
    ], $JWT_SECRET, 7200);

    json_response([
        'message' => '登录成功',
        'token' => $token,
    ]);
}

// GET /me
if ($method === 'GET' && $uri === '/me') {
    global $users, $roles, $JWT_SECRET;
    list($user, $perms) = current_user_and_permissions($JWT_SECRET, $users, $roles);
    json_response([
        'id' => $user['id'],
        'username' => $user['username'],
        'roles' => $user['roles'],
        'permissions' => $perms,
    ]);
}

// GET /users
if ($method === 'GET' && $uri === '/users') {
    global $users, $roles, $JWT_SECRET, $PERMISSIONS;
    list($user, $perms) = current_user_and_permissions($JWT_SECRET, $users, $roles);
    require_permissions([$PERMISSIONS['USER_READ']], $perms);

    $simple = [];
    foreach ($users as $u) {
        $simple[] = [
            'id' => $u['id'],
            'username' => $u['username'],
            'roles' => $u['roles'],
        ];
    }
    json_response($simple);
}

// GET /roles
if ($method === 'GET' && $uri === '/roles') {
    global $users, $roles, $JWT_SECRET, $PERMISSIONS;
    list($user, $perms) = current_user_and_permissions($JWT_SECRET, $users, $roles);
    require_permissions([$PERMISSIONS['ROLE_READ']], $perms);
    json_response($roles);
}

// 未匹配的路由
json_response(['message' => 'Not Found', 'method' => $method, 'path' => $uri], 404);

