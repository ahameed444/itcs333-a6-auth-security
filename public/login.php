<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = $_POST['csrf_token'] ?? null;
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if (!csrf_validate(is_string($token) ? $token : null)) {
        http_response_code(403);
        $error = 'Invalid CSRF token.';
    } else {
        $user = user_find($username);
        if ($user === null || !password_verify($password, (string)$user['password_hash'])) {
            http_response_code(401);
            $error = 'Invalid username or password.';
        } else {
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int)$user['id'];
            $_SESSION['username'] = (string)$user['username'];
            unset($_SESSION['csrf_token']);

            header('Location: dashboard.php', true, 302);
            exit;
        }
    }
}

$csrf = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Login</title></head>
<body>
    <h1>Login</h1>
    <?php if ($error !== null): ?>
        <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
    <?php endif; ?>
    <form method="post" action="login.php">
        <input type="hidden" name="csrf_token" value="<?= $csrf ?>">
        <label>Username <input name="username" required></label><br>
        <label>Password <input type="password" name="password" required></label><br>
        <button type="submit">Login</button>
    </form>
</body>
</html>