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
    } elseif ($username === '' || $password === '') {
        http_response_code(400);
        $error = 'Username and password are required.';
    } elseif (user_find($username) !== null) {
        http_response_code(409);
        $error = 'Username already exists.';
    } elseif (!user_create($username, $password)) {
        http_response_code(500);
        $error = 'Could not register user.';
    } else {
        // Rotate CSRF token after state-changing POST
        unset($_SESSION['csrf_token']);
        header('Location: login.php', true, 302);
        exit;
    }
}

$csrf = htmlspecialchars(csrf_token(), ENT_QUOTES, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Register</title></head>
<body>
    <h1>Register</h1>
    <?php if ($error !== null): ?>
        <p><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></p>
    <?php endif; ?>
    <form method="post" action="register.php">
        <input type="hidden" name="csrf_token" value="<?= $csrf ?>">
        <label>Username <input name="username" required></label><br>
        <label>Password <input type="password" name="password" required></label><br>
        <button type="submit">Register</button>
    </form>
</body>
</html>