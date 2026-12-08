
<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

$errors = [];
$success = false;

$name = '';
$email = '';

if (is_post()) {

    $name = trim($_POST['name'] ?? '');
    $email = strtolower(trim($_POST['email'] ?? ''));

    $password = $_POST['password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    // Verify CSRF protection.
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Your session has expired. Please refresh the page and try again.';
    }

    // Validate name.
    if ($name === '') {
        $errors[] = 'Please enter your full name.';
    } elseif (strlen($name) > 150) {
        $errors[] = 'Your name cannot exceed 150 characters.';
    }

    // Validate email.
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Please enter a valid email address.';
    } elseif (strlen($email) > 190) {
        $errors[] = 'Your email address is too long.';
    }

    // Validate password.
    if (strlen($password) < 8) {
        $errors[] = 'Your password must contain at least 8 characters.';
    }

    if ($password !== $confirmPassword) {
        $errors[] = 'Your passwords do not match.';
    }

    // Create account if validation passes.
    if (empty($errors)) {

        try {
            $stmt = $pdo->prepare(
                "SELECT id FROM users WHERE email = ? LIMIT 1"
            );

            $stmt->execute([$email]);

            if ($stmt->fetch()) {
                $errors[] = 'This email address is already registered.';
            } else {

                $hashedPassword = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                $stmt = $pdo->prepare(
                    "INSERT INTO users (name, email, password)
                     VALUES (?, ?, ?)"
                );

                $stmt->execute([
                    $name,
                    $email,
                    $hashedPassword
                ]);

                // Generate a fresh CSRF token.
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

                $success = true;

                $name = '';
                $email = '';
            }

        } catch (PDOException $e) {
            error_log($e->getMessage());

            $errors[] = 'We could not create your account. Please try again.';
        }
    }
}

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Create Account | AdPurity</title>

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

        <!-- Registration -->
        <main class="flex-1 flex items-center justify-center px-5 py-12">

            <div class="w-full max-w-md">

                <div class="bg-white rounded-2xl shadow-sm border border-slate-200 p-8">

                    <div class="mb-8">
                        <h1 class="text-3xl font-bold tracking-tight">
                            Create your account
                        </h1>

                        <p class="text-slate-500 mt-2">
                            Start protecting your advertising budget.
                        </p>
                    </div>

                    <?php if ($success): ?>

                        <div class="bg-green-50 border border-green-200 rounded-xl p-5 mb-6">

                            <h2 class="font-semibold text-green-800">
                                Account created successfully!
                            </h2>

                            <p class="text-sm text-green-700 mt-2">
                                Your AdPurity account is ready.
                                You can now sign in.
                            </p>

                            <a href="login.php"
                               class="inline-block mt-4 text-sm font-semibold text-brand hover:underline">
                                Continue to login
                            </a>

                        </div>

                    <?php else: ?>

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

                            <!-- Full name -->
                            <div>
                                <label for="name"
                                       class="block text-sm font-medium mb-2">
                                    Full name
                                </label>

                                <input
                                    type="text"
                                    id="name"
                                    name="name"
                                    value="<?php echo e($name); ?>"
                                    required
                                    maxlength="150"
                                    autocomplete="name"
                                    placeholder="Enter your full name"
                                    class="w-full px-4 py-3 rounded-xl border border-slate-300 focus:outline-none focus:ring-2 focus:ring-brand focus:border-transparent"
                                >
                            </div>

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
                                    maxlength="190"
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
                                    minlength="8"
                                    autocomplete="new-password"
                                    placeholder="At least 8 characters"
                                    class="w-full px-4 py-3 rounded-xl border border-slate-300 focus:outline-none focus:ring-2 focus:ring-brand focus:border-transparent"
                                >
                            </div>

                            <!-- Confirm password -->
                            <div>
                                <label for="confirm_password"
                                       class="block text-sm font-medium mb-2">
                                    Confirm password
                                </label>

                                <input
                                    type="password"
                                    id="confirm_password"
                                    name="confirm_password"
                                    required
                                    minlength="8"
                                    autocomplete="new-password"
                                    placeholder="Enter your password again"
                                    class="w-full px-4 py-3 rounded-xl border border-slate-300 focus:outline-none focus:ring-2 focus:ring-brand focus:border-transparent"
                                >
                            </div>

                            <!-- Submit -->
                            <button
                                type="submit"
                                class="w-full bg-brand hover:bg-indigo-700 text-white font-semibold py-3 rounded-xl transition"
                            >
                                Create account
                            </button>

                        </form>

                        <p class="text-center text-sm text-slate-500 mt-7">
                            Already have an account?

                            <a href="login.php"
                               class="text-brand font-semibold hover:underline">
                                Sign in
                            </a>
                        </p>

                    <?php endif; ?>

                </div>

                <p class="text-center text-xs text-slate-400 mt-6">
                    AdPurity helps businesses identify suspicious advertising traffic.
                </p>

            </div>

        </main>

    </div>

</body>
</html>
