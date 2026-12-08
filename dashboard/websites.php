<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

// Require authentication.
if (
    empty($_SESSION['logged_in']) ||
    empty($_SESSION['user_id'])
) {
    redirect('../auth/login.php');
}

$userId = (int) $_SESSION['user_id'];
$userName = $_SESSION['user_name'] ?? 'User';
$userInitial = strtoupper(substr($userName, 0, 1));

$errors = [];
$success = '';
$domain = '';

// Register website.
if (is_post()) {

    $domain = trim($_POST['domain'] ?? '');

    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Your session has expired. Please refresh and try again.';
    }

    // Normalize the submitted domain.
    if ($domain !== '') {

        if (!preg_match('~^https?://~i', $domain)) {
            $domain = 'https://' . $domain;
        }

        $parsedUrl = parse_url($domain);
        $host = $parsedUrl['host'] ?? '';

        if (
            !$host ||
            !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
        ) {
            $errors[] = 'Please enter a valid website domain.';
        } else {
            $domain = strtolower($host);
        }

    } else {
        $errors[] = 'Please enter your website domain.';
    }

    if (strlen($domain) > 253) {
        $errors[] = 'The website domain is too long.';
    }

    if (empty($errors)) {

        try {

            $stmt = $pdo->prepare(
                "SELECT id FROM websites
                 WHERE user_id = ? AND domain = ?
                 LIMIT 1"
            );

            $stmt->execute([$userId, $domain]);

            if ($stmt->fetch()) {

                $errors[] = 'You have already registered this website.';

            } else {

                $trackingKey = bin2hex(random_bytes(24));

                $stmt = $pdo->prepare(
                    "INSERT INTO websites
                    (user_id, domain, tracking_key, status)
                    VALUES (?, ?, ?, 'active')"
                );

                $stmt->execute([
                    $userId,
                    $domain,
                    $trackingKey
                ]);

                $success = 'Your website has been registered successfully.';
                $domain = '';

                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            }

        } catch (PDOException $e) {

            error_log($e->getMessage());

            $errors[] = 'We could not register your website. Please try again.';
        }
    }
}

// Fetch websites belonging to the logged-in user.
$stmt = $pdo->prepare(
    "SELECT id, domain, tracking_key, status, created_at
     FROM websites
     WHERE user_id = ?
     ORDER BY id DESC"
);

$stmt->execute([$userId]);

$websites = $stmt->fetchAll();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Websites | AdPurity</title>

    <!-- Recursive Font -->
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Recursive:wght@300..1000&display=swap" rel="stylesheet">

    <!-- Tailwind CSS -->
    <script src="https://cdn.tailwindcss.com"></script>

    <script>
        tailwind.config = {
            theme: {
                extend: {
                    colors: {
                        brand: '#635BFF',
                        ink: '#202124',
                        canvas: '#F6F8FC'
                    },
                    fontFamily: {
                        recursive: ['Recursive', 'sans-serif']
                    }
                }
            }
        }
    </script>

    <style>
        * {
            font-family: 'Recursive', sans-serif;
        }

        body {
            font-family: 'Recursive', sans-serif;
        }

        input,
        button,
        select,
        textarea {
            font-family: 'Recursive', sans-serif;
        }

        .nav-link {
            transition: background 0.2s, color 0.2s;
        }

        .nav-link:hover {
            background: #E8EAED;
        }

        .nav-link.active {
            background: #E8EAFD;
            color: #4338CA;
            font-weight: 600;
        }

        .metric-card {
            transition: box-shadow 0.2s, transform 0.2s;
        }

        .metric-card:hover {
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.06);
            transform: translateY(-2px);
        }

        ::selection {
            background: #E0DEFF;
            color: #4338CA;
        }

        input:focus {
            outline: none;
        }

        .form-input {
            width: 100%;
            border: 1px solid #DADCE0;
            background: #FFFFFF;
            border-radius: 12px;
            padding: 13px 15px;
            font-size: 14px;
            outline: none;
            transition: all .2s ease;
        }

        .form-input:focus {
            border-color: #635BFF;
            box-shadow: 0 0 0 3px rgba(99, 91, 255, .12);
        }
    </style>

</head>

<body class="bg-canvas text-ink font-recursive">

<div class="min-h-screen flex">

    <!-- Sidebar -->
    <aside class="hidden md:flex w-64 shrink-0 bg-[#F6F8FC] flex-col">

        <!-- Brand -->
        <div class="h-20 flex items-center px-7">

            <a href="../index.php" class="text-2xl font-bold tracking-tight">
                Ad<span class="text-brand">Purity</span>
            </a>

        </div>

        <!-- Navigation -->
        <nav class="px-3 flex-1">

            <a href="index.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full mb-2 text-slate-700">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round"
                          stroke-linejoin="round"
                          d="M3 10.5 12 3l9 7.5V21H3V10.5Z"/>
                    <path stroke-width="1.8" d="M9 21v-7h6v7"/>
                </svg>

                <span>Dashboard</span>

            </a>

            <p class="text-xs font-semibold text-slate-500 uppercase tracking-wider px-5 mt-8 mb-3">
                Protection
            </p>

            <a href="websites.php"
               class="nav-link active flex items-center gap-4 px-5 py-3 rounded-full mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <rect x="3" y="4" width="18" height="16" rx="2"
                          stroke-width="1.8"/>
                    <path stroke-width="1.8" d="M3 9h18M8 4v5"/>
                </svg>

                Websites

            </a>

            <a href="traffic.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round"
                          stroke-linejoin="round"
                          d="M3 17l6-6 4 4 8-9"/>
                    <path stroke-width="1.8" stroke-linecap="round"
                          d="M15 6h6v6"/>
                </svg>

                Traffic

            </a>

            <a href="suspicious.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round"
                          stroke-linejoin="round"
                          d="M12 3 2.8 19h18.4L12 3Z"/>
                    <path stroke-width="1.8" stroke-linecap="round"
                          d="M12 9v4m0 3h.01"/>
                </svg>

                Suspicious clicks

            </a>

            <a href="blocked-ips.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round"
                          d="m5.6 5.6 12.8 12.8"/>
                </svg>

                Blocked IPs

            </a>

            <a href="reports.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round"
                          stroke-linejoin="round"
                          d="M4 19V5m0 14h16M8 15v-4m4 4V7m4 8v-6"/>
                </svg>

                Reports

            </a>

            <p class="text-xs font-semibold text-slate-500 uppercase tracking-wider px-5 mt-8 mb-3">
                Account
            </p>

            <a href="settings.php"
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="3" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round"
                          d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.7 2.9-.2-.1a1.7 1.7 0 0 0-1.8.2l-.2.1h-3.4l-.1-.2a1.7 1.7 0 0 0-1.6-1.1 1.7 1.7 0 0 0-.9.3l-.2.1-2.9-1.7.1-.2a1.7 1.7 0 0 0-.2-1.8l-.1-.2v-3.4l.2-.1a1.7 1.7 0 0 0 1.1-1.6 1.7 1.7 0 0 0-.3-.9l-.1-.2 1.7-2.9.2.1a1.7 1.7 0 0 0 1.8-.2l.2-.1h3.4l.1.2a1.7 1.7 0 0 0 1.6 1.1 1.7 1.7 0 0 0 .9-.3l.2-.1 2.9 1.7-.1.2a1.7 1.7 0 0 0 .2 1.8l.1.2v3.4l-.2.1a1.7 1.7 0 0 0-1.1 1.6"/>
                </svg>

                Settings

            </a>

        </nav>

        <!-- Sidebar footer -->
        <div class="p-4 mt-auto">

            <div class="bg-white rounded-2xl p-4 border border-slate-200">

                <p class="text-sm font-semibold">AdPurity Protection</p>

                <p class="text-xs text-slate-500 mt-1">
                    Monitor your advertising traffic and identify suspicious activity.
                </p>

            </div>

            <a href="../auth/logout.php"
               class="flex items-center gap-3 px-5 py-3 mt-3 text-sm text-red-600 rounded-full hover:bg-red-50">

                <svg class="w-5 h-5" fill="none" stroke="currentColor"
                     viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round"
                          stroke-linejoin="round"
                          d="M10 17l5-5-5-5m5 5H3m9-9h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7"/>
                </svg>

                Sign out

            </a>

        </div>

    </aside>

    <!-- Main application -->
    <main class="flex-1 min-w-0">

        <!-- Top bar -->
        <header class="bg-white border-b border-slate-200 px-4 sm:px-8 py-4">

            <div class="max-w-7xl mx-auto flex items-center gap-4">

                <!-- Mobile brand -->
                <a href="../index.php"
                   class="md:hidden text-xl font-bold shrink-0">
                    Ad<span class="text-brand">Purity</span>
                </a>

                <!-- Search area -->
                <div class="flex-1 max-w-2xl">

                    <div class="flex items-center bg-[#F1F3F4] hover:bg-[#E8EAED] rounded-full px-5 py-3 transition">

                        <svg class="w-5 h-5 text-slate-500 shrink-0"
                             fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <circle cx="11" cy="11" r="7" stroke-width="2"/>
                            <path stroke-width="2" stroke-linecap="round"
                                  d="m16 16 4 4"/>
                        </svg>

                        <input
                            type="search"
                            placeholder="Search AdPurity"
                            class="bg-transparent outline-none border-0 w-full ml-3 text-sm text-slate-700 placeholder-slate-500"
                        >

                    </div>

                </div>

                <!-- Account -->
                <div class="flex items-center gap-3 ml-auto">

                    <div class="hidden sm:block text-right">

                        <p class="text-sm font-semibold">
                            <?php echo e($userName); ?>
                        </p>

                        <p class="text-xs text-slate-500">
                            AdPurity Account
                        </p>

                    </div>

                    <div class="w-10 h-10 rounded-full bg-brand text-white flex items-center justify-center font-semibold text-lg">
                        <?php echo e($userInitial); ?>
                    </div>

                </div>

            </div>

        </header>

        <!-- Mobile navigation -->
        <div class="md:hidden bg-white border-b border-slate-200 px-3 py-3 overflow-x-auto">

            <div class="flex items-center gap-2 min-w-max text-sm">

                <a href="index.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Dashboard
                </a>

                <a href="websites.php" class="bg-indigo-50 text-brand font-semibold px-4 py-2 rounded-full">
                    Websites
                </a>

                <a href="traffic.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Traffic
                </a>

                <a href="suspicious.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Suspicious
                </a>

                <a href="blocked-ips.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Blocked IPs
                </a>

                <a href="reports.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Reports
                </a>

                <a href="settings.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Settings
                </a>

                <a href="../auth/logout.php" class="px-4 py-2 rounded-full text-red-600 hover:bg-red-50">
                    Sign out
                </a>

            </div>

        </div>

        <!-- Page content -->
        <div class="px-4 sm:px-8 py-8 max-w-7xl mx-auto">

            <!-- Page heading -->
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-8">

                <div>

                    <h1 class="text-2xl font-semibold tracking-tight">
                        Websites
                    </h1>

                    <p class="text-sm text-slate-500 mt-2">
                        Manage the websites you want AdPurity to monitor.
                    </p>

                </div>

                <div class="flex items-center gap-2 text-xs text-slate-500 bg-white border border-slate-200 rounded-full px-4 py-2 w-fit">
                    <span class="w-2 h-2 rounded-full bg-green-500"></span>
                    <?php echo count($websites); ?> registered website(s)
                </div>

            </div>

            <!-- Success message -->
            <?php if ($success): ?>

                <div class="bg-green-50 border border-green-200 text-green-800 rounded-2xl p-4 mb-6 flex items-start gap-3">

                    <svg class="w-5 h-5 flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                    </svg>

                    <p class="text-sm font-medium">
                        <?php echo e($success); ?>
                    </p>

                </div>

            <?php endif; ?>

            <!-- Errors -->
            <?php if (!empty($errors)): ?>

                <div class="bg-red-50 border border-red-200 text-red-700 rounded-2xl p-4 mb-6">

                    <div class="flex items-center gap-2 mb-2">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 3.8L2.8 17a2 2 0 001.7 3h15a2 2 0 001.7-3l-7.5-13.2a2 2 0 00-3.4 0z"/>
                        </svg>

                        <p class="font-semibold text-sm">
                            Please check the following:
                        </p>

                    </div>

                    <ul class="space-y-1 text-sm ml-7">

                        <?php foreach ($errors as $error): ?>

                            <li><?php echo e($error); ?></li>

                        <?php endforeach; ?>

                    </ul>

                </div>

            <?php endif; ?>

            <!-- Add website form -->
            <section class="bg-white border border-slate-200 rounded-2xl p-6 md:p-8 mb-8">

                <div class="flex items-start gap-4 mb-7">

                    <div class="w-12 h-12 rounded-2xl bg-indigo-50 text-brand flex items-center justify-center flex-shrink-0">

                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 5v14m-7-7h14"/>
                        </svg>

                    </div>

                    <div>

                        <h2 class="text-lg font-semibold">
                            Add a website
                        </h2>

                        <p class="text-sm text-slate-500 mt-1">
                            Connect a website to start monitoring its advertising traffic.
                        </p>

                    </div>

                </div>

                <form method="POST" action="" class="space-y-5">

                    <input
                        type="hidden"
                        name="csrf_token"
                        value="<?php echo e(csrf_token()); ?>"
                    >

                    <div class="max-w-2xl">

                        <label for="domain" class="block text-sm font-semibold mb-2">
                            Website domain
                        </label>

                        <input
                            type="text"
                            id="domain"
                            name="domain"
                            value="<?php echo e($domain); ?>"
                            required
                            maxlength="253"
                            placeholder="example.com"
                            class="form-input"
                        >

                        <p class="text-xs text-slate-400 mt-2">
                            Enter your domain, for example, example.com or www.example.com.
                        </p>

                    </div>

                    <button type="submit"
                            class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-5 py-3 rounded-full transition">
                        Register website
                    </button>

                </form>

            </section>

            <!-- Registered websites -->
            <section class="bg-white border border-slate-200 rounded-2xl overflow-hidden">

                <div class="p-6 md:p-7 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">

                    <div>

                        <h2 class="text-lg font-semibold">
                            Registered websites
                        </h2>

                        <p class="text-sm text-slate-500 mt-1">
                            Your connected domains and tracking credentials.
                        </p>

                    </div>

                    <span class="text-xs font-semibold text-slate-500 bg-slate-100 rounded-full px-4 py-2 w-fit">
                        <?php echo count($websites); ?> website(s)
                    </span>

                </div>

                <?php if (empty($websites)): ?>

                    <div class="p-10 md:p-16 text-center">

                        <div class="w-16 h-16 bg-indigo-50 text-brand rounded-2xl flex items-center justify-center mx-auto mb-5">
                            <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <rect x="3" y="4" width="18" height="16" rx="2" stroke-width="1.8"/>
                                <path stroke-width="1.8" d="M3 9h18"/>
                            </svg>
                        </div>

                        <h3 class="text-lg font-semibold mb-2">No websites yet</h3>
                        <p class="text-sm text-slate-500 max-w-md mx-auto">
                            Register your first website above to start monitoring advertising traffic with AdPurity.
                        </p>

                    </div>

                <?php else: ?>

                    <div class="overflow-x-auto">

                        <table class="w-full text-left text-sm">

                            <thead class="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">

                                <tr>

                                    <th class="px-6 py-4 font-semibold">Domain</th>
                                    <th class="px-6 py-4 font-semibold">Tracking key</th>
                                    <th class="px-6 py-4 font-semibold">Status</th>
                                    <th class="px-6 py-4 font-semibold">Date added</th>

                                </tr>

                            </thead>

                            <tbody class="divide-y divide-slate-100">

                                <?php foreach ($websites as $website): ?>

                                    <tr class="hover:bg-slate-50 transition">

                                        <td class="px-6 py-5">

                                            <div class="flex items-center gap-3">

                                                <div class="w-9 h-9 bg-slate-100 rounded-xl flex items-center justify-center text-slate-500 flex-shrink-0">

                                                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                                        <circle cx="12" cy="12" r="9" stroke-width="1.6"/>
                                                        <path stroke-width="1.6" stroke-linecap="round" d="M3 12h18M12 3a15 15 0 010 18M12 3a15 15 0 000 18"/>
                                                    </svg>

                                                </div>

                                                <span class="font-semibold text-sm text-slate-800">
                                                    <?php echo e($website['domain']); ?>
                                                </span>

                                            </div>

                                        </td>

                                        <td class="px-6 py-5">

                                            <div class="flex items-center gap-2">

                                                <code class="text-xs text-slate-500 bg-slate-100 px-2 py-1.5 rounded-lg">
                                                    <?php echo e(substr($website['tracking_key'], 0, 12)); ?>...
                                                </code>

                                                <button
                                                    type="button"
                                                    onclick="copyKey(this)"
                                                    data-key="<?php echo e($website['tracking_key']); ?>"
                                                    class="text-xs text-brand font-semibold hover:underline"
                                                >
                                                    Copy
                                                </button>

                                            </div>

                                        </td>

                                        <td class="px-6 py-5">

                                            <span class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-xs font-semibold <?php echo $website['status'] === 'active' ? 'bg-green-50 text-green-700' : 'bg-slate-100 text-slate-600'; ?>">

                                                <span class="w-1.5 h-1.5 rounded-full <?php echo $website['status'] === 'active' ? 'bg-green-500' : 'bg-slate-400'; ?>"></span>

                                                <?php echo e(ucfirst($website['status'])); ?>

                                            </span>

                                        </td>

                                        <td class="px-6 py-5 text-sm text-slate-500 whitespace-nowrap">

                                            <?php
                                            echo !empty($website['created_at'])
                                                ? e(date('d M Y', strtotime($website['created_at'])))
                                                : 'N/A';
                                            ?>

                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </section>

            <!-- Information -->
            <div class="mt-6 flex items-start gap-3 bg-indigo-50 border border-indigo-100 rounded-2xl p-5">

                <svg class="w-5 h-5 text-brand flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round" d="M12 11v5m0-8h.01"/>
                </svg>

                <div>

                    <h3 class="text-sm font-semibold text-indigo-900">
                        Keep your tracking key secure
                    </h3>

                    <p class="text-xs text-indigo-800 mt-1 leading-relaxed">
                        Each website has a unique tracking key. Use the correct key when installing AdPurity tracking on your website.
                    </p>

                </div>

            </div>

            <!-- Footer -->
            <footer class="mt-12 pt-6 border-t border-slate-200">

                <p class="text-xs text-slate-500 text-center">
                    AdPurity · Advertising Protection
                </p>

            </footer>

        </div>

    </main>

</div>

<script>

async function copyKey(button) {

    const key = button.dataset.key;
    const originalText = button.textContent;

    try {

        await navigator.clipboard.writeText(key);

        button.textContent = 'Copied';
        button.classList.add('text-green-600');

        setTimeout(function () {
            button.textContent = originalText;
            button.classList.remove('text-green-600');
        }, 2000);

    } catch (error) {

        alert('Could not copy tracking key. Please try again.');

    }

}

</script>

</body>
</html>
