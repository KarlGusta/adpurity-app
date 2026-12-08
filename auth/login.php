
<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

$errors = [];
$email = '';

if (is_post()) {

    $email = strtolower(trim($_POST['email'] ?? ''));
    $password = $_POST['password'] ?? '';

    // Verify CSRF token.
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Your session has expired. Please refresh the page and try again.';
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    }

    if ($password === '') {
        $errors[] = 'Please enter your password.';
    }

    if (empty($errors)) {

        try {

            $stmt = $pdo->prepare(
                "SELECT id, name, email, password, role, status
                 FROM users
                 WHERE email = ?
                 LIMIT 1"
            );

            $stmt->execute([$email]);

            $user = $stmt->fetch();

            if (!$user || !password_verify($password, $user['password'])) {

                $errors[] = 'Invalid email address or password.';

            } elseif ($user['status'] !== 'active') {

                $errors[] = 'Your account is not active. Please contact support.';

            } else {

                // Prevent session fixation.
                session_regenerate_id(true);

                // Store authenticated user details.
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_name'] = $user['name'];
                $_SESSION['user_email'] = $user['email'];
                $_SESSION['user_role'] = $user['role'];
                $_SESSION['logged_in'] = true;

                // Generate a new CSRF token.
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                redirect('../dashboard/index.php');
            }

        } catch (PDOException $e) {

            error_log($e->getMessage());

            $errors[] = 'Something went wrong. Please try again later.';
        }
    }
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Sign In | AdPurity</title>

    <script src="https://cdn.tailwindcss.com"></script>

    <script>
        tailwind.config = {
            theme: {
                extend: {
                    colors: {
                        brand: '#635BFF',
                        ink: '#151827'
                    }
                }
            }
        }
    </script>

</head>

<body class="min-h-screen bg-slate-50 text-ink">

    <div class="min-h-screen flex flex-col">

        <!-- Navigation -->
        <header class="bg-white border-b border-slate-200">

            <div class="max-w-7xl mx-auto px-6 py-5">

                <a href="../index.php"
                   class="text-2xl font-bold tracking-tight text-ink">

                    Ad<span class="text-brand">Purity</span>

                </a>

            </div>

        </header>

        <!-- Login -->
        <main class="flex-1 flex items-center justify-center px-5 py-12">

            <div class="w-full max-w-md">

                <div class="bg-white rounded-2xl shadow-sm border border-slate-200 p-8">

                    <div class="mb-8">

                        <h1 class="text-3xl font-bold tracking-tight">
                            Welcome back
                        </h1>

                        <p class="text-slate-500 mt-2">
                            Sign in to manage your advertising protection.
                        </p>

                    </div>

                    <?php if (!empty($errors)): ?>

                        <div class="bg-red-50 border border-red-200 rounded-xl p-4 mb-6">

                            <ul class="text-sm text-red-700 space-y-2">

                                <?php foreach ($errors as $error): ?>

                                    <li><?php echo e($error); ?></li>

                                <?php endforeach; ?>

                            </ul>

                        </div>

                    <?php endif; ?>

                    <form method="POST" action="" class="space-y-5">

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?php echo e(csrf_token()); ?>"
                        >

                        <!-- Email -->
                        <div>

                            <label for="email"
                                   class="block text-sm font-medium mb-2">

                                Email address

                            </label>

                            <input
                                type="email"
                                id="email"
                                name="email"
                                value="<?php echo e($email); ?>"
                                required
                                autocomplete="email"
                                placeholder="you@example.com"
                                class="w-full px-4 py-3 rounded-xl border border-slate-300 focus:outline-none focus:ring-2 focus:ring-brand focus:border-transparent"
                            >

                        </div>

                        <!-- Password -->
                        <div>

                            <label for="password"
                                   class="block text-sm font-medium mb-2">

                                Password

                            </label>

                            <input
                                type="password"
                                id="password"
                                name="password"
                                required
                                autocomplete="current-password"
                                placeholder="Enter your password"
                                class="w-full px-4 py-3 rounded-xl border border-slate-300 focus:outline-none focus:ring-2 focus:ring-brand focus:border-transparent"
                            >

                        </div>

                        <!-- Forgot password -->
                        <div class="flex justify-end">

                            <a href="forgot-password.php"
                               class="text-sm text-brand hover:underline">

                                Forgot password?

                            </a>

                        </div>

                        <!-- Submit -->
                        <button
                            type="submit"
                            class="w-full bg-brand hover:bg-indigo-700 text-white font-semibold py-3 rounded-xl transition"
                        >

                            Sign in

                        </button>

                    </form>

                    <p class="text-center text-sm text-slate-500 mt-7">

                        Don't have an account?

                        <a href="register.php"
                           class="text-brand font-semibold hover:underline">

                            Create an account

                        </a>

                    </p>

                </div>

                <p class="text-center text-xs text-slate-400 mt-6">

                    AdPurity helps businesses identify suspicious advertising traffic.

                </p>

            </div>

        </main>

    </div>

</body>

</html>
