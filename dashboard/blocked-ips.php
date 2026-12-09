<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

if (
    empty($_SESSION['logged_in']) ||
    empty($_SESSION['user_id'])
) {
    redirect('../auth/login.php');
}

$userId = (int) $_SESSION['user_id'];
$userName = $_SESSION['user_name'] ?? 'User';
$userInitial = strtoupper(substr($userName, 0, 1));

// Handle form submissions.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        set_flash('error', 'Your session expired. Please try again.');
        redirect('blocked-ips.php');
    }

    $action = $_POST['action'] ?? '';

    // Manually block an IP address.
    if ($action === 'block') {

        $websiteId = filter_input(
            INPUT_POST,
            'website_id',
            FILTER_VALIDATE_INT
        );

        $ipAddress = trim($_POST['ip_address'] ?? '');
        $reason = trim($_POST['reason'] ?? '');
        $duration = $_POST['duration'] ?? 'permanent';

        $allowedDurations = [
            '1hour' => 1,
            '24hours' => 24,
            '7days' => 168,
            '30days' => 720
        ];

        if (!$websiteId || !filter_var($ipAddress, FILTER_VALIDATE_IP)) {
            set_flash('error', 'Please select a website and enter a valid IP address.');
            redirect('blocked-ips.php');
        }

        // Verify that the website belongs to the logged-in user.
        $stmt = $pdo->prepare(
            "SELECT id, tracking_key
             FROM websites
             WHERE id = ?
             AND user_id = ?
             LIMIT 1"
        );

        $stmt->execute([$websiteId, $userId]);
        $website = $stmt->fetch();

        if (!$website) {
            set_flash('error', 'Selected website could not be found.');
            redirect('blocked-ips.php');
        }

        if ($reason === '') {
            set_flash('error', 'Please provide a reason for blocking this IP.');
            redirect('blocked-ips.php');
        }

        // Use the same hashing method as the tracking API.
        // The original IP address is not stored.
        $ipHash = hash_hmac(
            'sha256',
            $ipAddress,
            $website['tracking_key']
        );

        // Check for an existing active block.
        $stmt = $pdo->prepare(
            "SELECT id
             FROM blocked_ips
             WHERE website_id = ?
             AND ip_hash = ?
             AND status = 'active'
             AND (
                 blocked_until IS NULL
                 OR blocked_until > NOW()
             )
             LIMIT 1"
        );

        $stmt->execute([$websiteId, $ipHash]);

        if ($stmt->fetch()) {
            set_flash('error', 'This IP address is already actively blocked for this website.');
            redirect('blocked-ips.php');
        }

        // Calculate the block expiration.
        $blockedUntil = null;

        if ($duration !== 'permanent') {

            if (!isset($allowedDurations[$duration])) {
                set_flash('error', 'Please select a valid block duration.');
                redirect('blocked-ips.php');
            }

            $hours = $allowedDurations[$duration];

            $blockedUntil = date(
                'Y-m-d H:i:s',
                time() + ($hours * 3600)
            );
        }

        $stmt = $pdo->prepare(
            "INSERT INTO blocked_ips (
                website_id,
                ip_hash,
                reason,
                risk_score,
                block_source,
                status,
                blocked_until
            ) VALUES (?, ?, ?, 0, 'manual', 'active', ?)"
        );

        $stmt->execute([
            $websiteId,
            $ipHash,
            $reason,
            $blockedUntil
        ]);

        set_flash('success', 'IP address added to the block list.');
        redirect('blocked-ips.php');
    }

    // Remove an existing block.
    if ($action === 'remove') {

        $blockId = filter_input(
            INPUT_POST,
            'block_id',
            FILTER_VALIDATE_INT
        );

        if (!$blockId) {
            set_flash('error', 'Invalid block record.');
            redirect('blocked-ips.php');
        }

        $stmt = $pdo->prepare(
            "UPDATE blocked_ips bi
             INNER JOIN websites w
                ON w.id = bi.website_id
             SET bi.status = 'removed'
             WHERE bi.id = ?
             AND w.user_id = ?
             AND bi.status = 'active'"
        );

        $stmt->execute([$blockId, $userId]);

        if ($stmt->rowCount() > 0) {
            set_flash('success', 'The IP block has been removed.');
        } else {
            set_flash('error', 'Block record not found or already removed.');
        }

        redirect('blocked-ips.php');
    }
}

// Get the user's websites.
$stmt = $pdo->prepare(
    "SELECT id, name, domain
     FROM websites
     WHERE user_id = ?
     ORDER BY created_at DESC"
);

$stmt->execute([$userId]);
$websites = $stmt->fetchAll();

// Get blocked IP records.
$stmt = $pdo->prepare(
    "SELECT
        bi.id,
        bi.website_id,
        bi.ip_hash,
        bi.reason,
        bi.risk_score,
        bi.block_source,
        bi.status,
        bi.blocked_until,
        bi.created_at,
        w.name AS website_name,
        w.domain
     FROM blocked_ips bi
     INNER JOIN websites w
        ON w.id = bi.website_id
     WHERE w.user_id = ?
     ORDER BY bi.created_at DESC
     LIMIT 100"
);

$stmt->execute([$userId]);
$blocks = $stmt->fetchAll();

// Calculate summary metrics.
$activeCount = 0;
$removedCount = 0;
$expiredCount = 0;

foreach ($blocks as $block) {

    $isExpired = (
        $block['status'] === 'active' &&
        !empty($block['blocked_until']) &&
        strtotime($block['blocked_until']) <= time()
    );

    if ($block['status'] === 'removed') {
        $removedCount++;
    } elseif ($block['status'] === 'expired' || $isExpired) {
        $expiredCount++;
    } elseif ($block['status'] === 'active') {
        $activeCount++;
    }
}

$flash = get_flash();

function block_status_badge(array $block): string
{
    $status = $block['status'];

    if (
        $status === 'active' &&
        !empty($block['blocked_until']) &&
        strtotime($block['blocked_until']) <= time()
    ) {
        $status = 'expired';
    }

    $styles = [
        'active' => 'bg-emerald-50 text-emerald-700',
        'removed' => 'bg-gray-100 text-gray-600',
        'expired' => 'bg-amber-50 text-amber-700'
    ];

    $class = $styles[$status] ?? 'bg-gray-100 text-gray-600';

    return '<span class="inline-flex items-center rounded-full px-3 py-1 text-xs font-semibold '
        . $class . '">'
        . e(ucfirst($status))
        . '</span>';
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Blocked IPs | AdPurity</title>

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

        input:focus, select:focus {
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
               class="nav-link flex items-center gap-4 px-5 py-3 rounded-full text-slate-700 mb-1">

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
               class="nav-link active flex items-center gap-4 px-5 py-3 rounded-full mb-1">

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
                            <?= e($userName) ?>
                        </p>

                        <p class="text-xs text-slate-500">
                            AdPurity Account
                        </p>

                    </div>

                    <div class="w-10 h-10 rounded-full bg-brand text-white flex items-center justify-center font-semibold text-lg">
                        <?= e($userInitial) ?>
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

                <a href="websites.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Websites
                </a>

                <a href="traffic.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Traffic
                </a>

                <a href="suspicious.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Suspicious
                </a>

                <a href="blocked-ips.php" class="bg-indigo-50 text-brand font-semibold px-4 py-2 rounded-full">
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
                        Blocked IPs
                    </h1>

                    <p class="text-sm text-slate-500 mt-2">
                        Manage manually blocked IP addresses for your websites.
                    </p>

                </div>

                <a href="traffic.php"
                   class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-5 py-3 rounded-full transition">
                    View traffic
                </a>

            </div>

            <!-- Flash message -->
            <?php if ($flash): ?>

                <div class="mb-6 p-4 rounded-2xl border flex items-start gap-3
                    <?= $flash['type'] === 'success'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                        : 'bg-red-50 border-red-200 text-red-700' ?>">

                    <p class="text-sm font-medium">
                        <?= e($flash['message']) ?>
                    </p>

                </div>

            <?php endif; ?>

            <!-- Summary cards -->
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-5 mb-8">

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Active blocks
                        </p>

                        <div class="w-10 h-10 bg-emerald-50 text-emerald-600 rounded-xl flex items-center justify-center">
                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                                <path stroke-width="1.8" stroke-linecap="round" d="m5.6 5.6 12.8 12.8"/>
                            </svg>
                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5 text-emerald-600">
                        <?= number_format($activeCount) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Currently active block records
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Expired blocks
                        </p>

                        <div class="w-10 h-10 bg-amber-50 text-amber-600 rounded-xl flex items-center justify-center">
                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                                <path stroke-width="1.8" stroke-linecap="round" d="M12 7v5l3 2"/>
                            </svg>
                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5 text-amber-600">
                        <?= number_format($expiredCount) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Blocks that have reached their expiry
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Removed blocks
                        </p>

                        <div class="w-10 h-10 bg-slate-100 text-slate-600 rounded-xl flex items-center justify-center">
                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" d="M6 6l12 12M18 6L6 18"/>
                            </svg>
                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?= number_format($removedCount) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Blocks that were removed
                    </p>

                </div>

            </div>

            <!-- Manual block form -->
            <section class="bg-white border border-slate-200 rounded-2xl p-6 md:p-8 mb-8">

                <div class="flex items-start gap-4 mb-7">

                    <div class="w-12 h-12 rounded-2xl bg-indigo-50 text-brand flex items-center justify-center flex-shrink-0">
                        <svg class="w-6 h-6" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                            <path stroke-width="1.8" stroke-linecap="round" d="m5.6 5.6 12.8 12.8"/>
                        </svg>
                    </div>

                    <div>
                        <h2 class="text-lg font-semibold">
                            Block an IP address
                        </h2>
                        <p class="text-sm text-slate-500 mt-1">
                            Add an IP address to the block list for a selected website.
                        </p>
                    </div>

                </div>

                <?php if (empty($websites)): ?>

                    <div class="bg-slate-50 rounded-2xl p-6 text-center">
                        <h3 class="font-semibold text-slate-800">No websites registered</h3>
                        <p class="text-sm text-slate-500 mt-2">
                            You need to register a website before blocking IP addresses.
                        </p>
                        <a href="websites.php"
                           class="inline-flex mt-5 bg-brand hover:bg-indigo-700 text-white px-6 py-3 rounded-full text-sm font-semibold transition">
                            Add website
                        </a>
                    </div>

                <?php else: ?>

                    <form method="POST" class="space-y-5">

                        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                        <input type="hidden" name="action" value="block">

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-5">

                            <div>
                                <label class="block text-sm font-semibold mb-2">Website</label>
                                <select name="website_id" required class="form-input">
                                    <option value="">Select website</option>
                                    <?php foreach ($websites as $website): ?>
                                        <option value="<?= (int) $website['id'] ?>">
                                            <?= e($website['name'] ?? $website['domain']) ?> (<?= e($website['domain']) ?>)
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>

                            <div>
                                <label class="block text-sm font-semibold mb-2">IP address</label>
                                <input type="text" name="ip_address" required
                                       placeholder="Example: 192.168.1.100" autocomplete="off"
                                       class="form-input">
                            </div>

                            <div>
                                <label class="block text-sm font-semibold mb-2">Block duration</label>
                                <select name="duration" class="form-input">
                                    <option value="permanent">Permanent</option>
                                    <option value="1hour">1 hour</option>
                                    <option value="24hours">24 hours</option>
                                    <option value="7days">7 days</option>
                                    <option value="30days">30 days</option>
                                </select>
                            </div>

                            <div>
                                <label class="block text-sm font-semibold mb-2">Reason</label>
                                <input type="text" name="reason" required maxlength="1000"
                                       placeholder="Explain why this IP is being blocked"
                                       class="form-input">
                            </div>

                        </div>

                        <button type="submit"
                                class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-5 py-3 rounded-full transition">
                            Block IP address
                        </button>

                    </form>

                <?php endif; ?>

            </section>

            <!-- Blocked list -->
            <section class="bg-white border border-slate-200 rounded-2xl overflow-hidden">

                <div class="p-6 md:p-7 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">

                    <div>
                        <h2 class="text-lg font-semibold">Blocked IP records</h2>
                        <p class="text-sm text-slate-500 mt-1">
                            Review and manage IP addresses currently blocked for your websites.
                        </p>
                    </div>

                    <span class="text-xs font-semibold text-slate-500 bg-slate-100 rounded-full px-4 py-2 w-fit">
                        <?= number_format(count($blocks)) ?> records
                    </span>

                </div>

                <?php if (empty($blocks)): ?>

                    <div class="text-center py-16 px-6">
                        <div class="w-16 h-16 bg-indigo-50 text-brand rounded-2xl flex items-center justify-center mx-auto mb-5">
                            <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                                <path stroke-width="1.8" stroke-linecap="round" d="m5.6 5.6 12.8 12.8"/>
                            </svg>
                        </div>
                        <h3 class="text-lg font-semibold text-slate-800">No blocked IPs yet</h3>
                        <p class="text-sm text-slate-500 mt-2 max-w-md mx-auto">
                            Manually blocked IP addresses will appear here.
                        </p>
                    </div>

                <?php else: ?>

                    <div class="overflow-x-auto">

                        <table class="w-full text-sm text-left">

                            <thead class="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">
                                <tr>
                                    <th class="px-5 py-4 font-semibold whitespace-nowrap">IP reference</th>
                                    <th class="px-5 py-4 font-semibold whitespace-nowrap">Website</th>
                                    <th class="px-5 py-4 font-semibold">Reason</th>
                                    <th class="px-5 py-4 font-semibold whitespace-nowrap">Risk score</th>
                                    <th class="px-5 py-4 font-semibold">Source</th>
                                    <th class="px-5 py-4 font-semibold">Status</th>
                                    <th class="px-5 py-4 font-semibold whitespace-nowrap">Expiration</th>
                                    <th class="px-5 py-4 font-semibold">Action</th>
                                </tr>
                            </thead>

                            <tbody class="divide-y divide-slate-100">

                                <?php foreach ($blocks as $block): ?>

                                    <tr class="hover:bg-slate-50 transition">

                                        <td class="px-5 py-4 whitespace-nowrap">
                                            <span class="font-mono text-xs text-slate-600 bg-slate-100 px-2.5 py-1.5 rounded-lg">
                                                <?= e(substr($block['ip_hash'], 0, 12)) ?>...
                                            </span>
                                        </td>

                                        <td class="px-5 py-4 min-w-40">
                                            <p class="font-semibold text-slate-800">
                                                <?= e($block['website_name'] ?? $block['domain']) ?>
                                            </p>
                                            <p class="text-xs text-slate-500 mt-1">
                                                <?= e($block['domain']) ?>
                                            </p>
                                        </td>

                                        <td class="px-5 py-4 max-w-xs">
                                            <p class="text-slate-600 leading-5">
                                                <?= e($block['reason'] ?? '') ?>
                                            </p>
                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap">
                                            <span class="font-semibold text-slate-700">
                                                <?= (int) $block['risk_score'] ?>/100
                                            </span>
                                        </td>

                                        <td class="px-5 py-4">
                                            <span class="text-slate-600">
                                                <?= e(ucfirst($block['block_source'])) ?>
                                            </span>
                                        </td>

                                        <td class="px-5 py-4">
                                            <?= block_status_badge($block) ?>
                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap text-slate-600">
                                            <?php
                                            if (empty($block['blocked_until'])) {
                                                echo 'Permanent';
                                            } else {
                                                echo e(date('d M Y H:i', strtotime($block['blocked_until'])));
                                            }
                                            ?>
                                        </td>

                                        <td class="px-5 py-4">
                                            <?php
                                            $isActive = $block['status'] === 'active' &&
                                                (empty($block['blocked_until']) || strtotime($block['blocked_until']) > time());
                                            if ($isActive):
                                            ?>
                                                <form method="POST" class="inline" onsubmit="return confirm('Remove this IP block?');">
                                                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                                                    <input type="hidden" name="action" value="remove">
                                                    <input type="hidden" name="block_id" value="<?= (int) $block['id'] ?>">
                                                    <button type="submit" class="text-xs text-red-600 font-semibold hover:underline">
                                                        Remove
                                                    </button>
                                                </form>
                                            <?php else: ?>
                                                <span class="text-slate-400 text-xs">No action</span>
                                            <?php endif; ?>
                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </section>

            <!-- Info -->
            <div class="mt-6 flex items-start gap-3 bg-indigo-50 border border-indigo-100 rounded-2xl p-5">

                <svg class="w-5 h-5 text-brand flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round" d="M12 11v5m0-8h.01"/>
                </svg>

                <div>
                    <h3 class="text-sm font-semibold text-indigo-900">
                        Privacy and block enforcement
                    </h3>
                    <p class="text-xs text-indigo-800 mt-1 leading-relaxed">
                        IP addresses are stored as hashes rather than readable addresses.
                        This page records manual block decisions. It does not yet enforce
                        blocks against incoming website traffic or automatically exclude
                        addresses from advertising platforms.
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

</body>
</html>
