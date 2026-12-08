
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

    <script src="https://cdn.tailwindcss.com"></script>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Recursive:wght@300..1000&display=swap" rel="stylesheet">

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
            background: #F6F8FC;
        }

        .sidebar-link {
            transition: background 0.2s ease, color 0.2s ease;
        }

        .sidebar-link:hover {
            background: #F1F3F4;
        }

        .sidebar-link.active {
            background: #E8EAFD;
            color: #635BFF;
            font-weight: 700;
        }

        .card {
            background: #FFFFFF;
            border: 1px solid #E8EAED;
            border-radius: 18px;
        }

        input:focus,
        select:focus {
            outline: none;
            border-color: #635BFF;
            box-shadow: 0 0 0 3px rgba(99, 91, 255, 0.10);
        }

        .table-row:hover {
            background: #F8F9FC;
        }

        .mobile-nav {
            scrollbar-width: none;
        }

        .mobile-nav::-webkit-scrollbar {
            display: none;
        }
    </style>
</head>

<body class="text-gray-800">

<div class="min-h-screen flex">

    <!-- Desktop sidebar -->
    <aside class="hidden lg:flex w-64 shrink-0 bg-white border-r border-gray-200 flex-col">

        <div class="px-6 py-7">
            <a href="index.php" class="text-2xl font-bold tracking-tight text-ink">
                Ad<span class="text-brand">Purity</span>
            </a>

            <p class="text-xs text-gray-400 mt-1">
                Click fraud protection
            </p>
        </div>

        <div class="px-5 mb-3">
            <p class="text-xs font-bold uppercase tracking-wider text-gray-400 px-3">
                Workspace
            </p>
        </div>

        <nav class="flex-1 px-3 space-y-1">

            <a href="index.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">◫</span>
                Overview
            </a>

            <a href="websites.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">▣</span>
                Websites
            </a>

            <a href="traffic.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">⌁</span>
                Traffic
            </a>

            <a href="suspicious.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">⚑</span>
                Suspicious clicks
            </a>

            <a href="blocked-ips.php"
               class="sidebar-link active flex items-center gap-3 px-4 py-3 rounded-full text-sm">
                <span class="w-5 text-center">⊘</span>
                Blocked IPs
            </a>

            <a href="reports.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">▤</span>
                Reports
            </a>

            <a href="settings.php"
               class="sidebar-link flex items-center gap-3 px-4 py-3 rounded-full text-sm text-gray-600">
                <span class="w-5 text-center">⚙</span>
                Settings
            </a>

        </nav>

        <div class="p-5 border-t border-gray-100">

            <div class="flex items-center gap-3">

                <div class="w-10 h-10 rounded-full bg-indigo-100 text-brand flex items-center justify-center font-bold">
                    <?= e(strtoupper(substr($userName, 0, 1))) ?>
                </div>

                <div class="min-w-0 flex-1">
                    <p class="text-sm font-semibold text-gray-800 truncate">
                        <?= e($userName) ?>
                    </p>

                    <a href="../auth/logout.php"
                       class="text-xs text-gray-500 hover:text-red-600">
                        Sign out
                    </a>
                </div>

            </div>

        </div>

    </aside>

    <!-- Main content -->
    <main class="flex-1 min-w-0">

        <!-- Top header -->
        <header class="bg-white border-b border-gray-200 sticky top-0 z-20">

            <div class="px-5 lg:px-8 py-4 flex items-center justify-between gap-4">

                <div class="flex items-center gap-3">

                    <div class="lg:hidden text-xl font-bold text-ink">
                        Ad<span class="text-brand">Purity</span>
                    </div>

                    <div class="hidden sm:block">
                        <h1 class="text-lg font-bold text-ink">
                            Blocked IP addresses
                        </h1>

                        <p class="text-xs text-gray-500 mt-1">
                            Manage manually blocked IP addresses.
                        </p>
                    </div>

                </div>

                <div class="flex items-center gap-3">

                    <a href="traffic.php"
                       class="hidden sm:inline-flex items-center gap-2 bg-brand text-white px-5 py-2.5 rounded-full text-sm font-semibold hover:opacity-90 transition">
                        View traffic
                    </a>

                    <div class="w-10 h-10 rounded-full bg-indigo-100 text-brand flex items-center justify-center font-bold">
                        <?= e(strtoupper(substr($userName, 0, 1))) ?>
                    </div>

                </div>

            </div>

            <!-- Mobile navigation -->
            <nav class="mobile-nav lg:hidden flex gap-2 overflow-x-auto px-4 pb-3">

                <a href="index.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Overview
                </a>

                <a href="websites.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Websites
                </a>

                <a href="traffic.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Traffic
                </a>

                <a href="suspicious.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Suspicious
                </a>

                <a href="blocked-ips.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm bg-indigo-50 text-brand font-semibold">
                    Blocked IPs
                </a>

                <a href="reports.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Reports
                </a>

                <a href="settings.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-gray-600">
                    Settings
                </a>

                <a href="../auth/logout.php"
                   class="whitespace-nowrap px-4 py-2 rounded-full text-sm text-red-600">
                    Sign out
                </a>

            </nav>

        </header>

        <div class="max-w-7xl mx-auto p-5 lg:p-8">

            <!-- Page introduction -->
            <div class="mb-7 sm:hidden">
                <h1 class="text-xl font-bold text-ink">
                    Blocked IP addresses
                </h1>

                <p class="text-sm text-gray-500 mt-1">
                    Manage IP addresses blocked for your websites.
                </p>
            </div>

            <!-- Flash message -->
            <?php if ($flash): ?>

                <div class="mb-6 p-4 rounded-2xl border flex items-start gap-3
                    <?= $flash['type'] === 'success'
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                        : 'bg-red-50 border-red-200 text-red-700' ?>">

                    <div class="font-bold">
                        <?= $flash['type'] === 'success' ? 'Success' : 'Notice' ?>
                    </div>

                    <p class="text-sm">
                        <?= e($flash['message']) ?>
                    </p>

                </div>

            <?php endif; ?>

            <!-- Summary cards -->
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mb-7">

                <div class="card p-5">

                    <div class="flex items-center justify-between">
                        <p class="text-sm font-medium text-gray-500">
                            Active blocks
                        </p>

                        <span class="w-9 h-9 rounded-xl bg-emerald-50 text-emerald-600 flex items-center justify-center">
                            ⊘
                        </span>
                    </div>

                    <h2 class="text-3xl font-bold text-gray-900 mt-4">
                        <?= number_format($activeCount) ?>
                    </h2>

                    <p class="text-xs text-gray-400 mt-2">
                        Currently active block records
                    </p>

                </div>

                <div class="card p-5">

                    <div class="flex items-center justify-between">
                        <p class="text-sm font-medium text-gray-500">
                            Expired blocks
                        </p>

                        <span class="w-9 h-9 rounded-xl bg-amber-50 text-amber-600 flex items-center justify-center">
                            ◷
                        </span>
                    </div>

                    <h2 class="text-3xl font-bold text-gray-900 mt-4">
                        <?= number_format($expiredCount) ?>
                    </h2>

                    <p class="text-xs text-gray-400 mt-2">
                        Blocks that have reached their expiry
                    </p>

                </div>

                <div class="card p-5">

                    <div class="flex items-center justify-between">
                        <p class="text-sm font-medium text-gray-500">
                            Removed blocks
                        </p>

                        <span class="w-9 h-9 rounded-xl bg-gray-100 text-gray-600 flex items-center justify-center">
                            ×
                        </span>
                    </div>

                    <h2 class="text-3xl font-bold text-gray-900 mt-4">
                        <?= number_format($removedCount) ?>
                    </h2>

                    <p class="text-xs text-gray-400 mt-2">
                        Previously removed block records
                    </p>

                </div>

            </div>

            <!-- Manual block form -->
            <div class="card p-5 sm:p-7 mb-7">

                <div class="flex items-start gap-3 mb-6">

                    <div class="w-11 h-11 rounded-xl bg-indigo-50 text-brand flex items-center justify-center text-xl shrink-0">
                        ⊘
                    </div>

                    <div>
                        <h2 class="text-lg font-bold text-ink">
                            Block an IP address
                        </h2>

                        <p class="text-sm text-gray-500 mt-1">
                            Add an IP address to the block list for a selected website.
                        </p>
                    </div>

                </div>

                <?php if (empty($websites)): ?>

                    <div class="bg-gray-50 rounded-2xl p-6 text-center">

                        <h3 class="font-semibold text-gray-800">
                            No websites registered
                        </h3>

                        <p class="text-sm text-gray-500 mt-2">
                            You need to register a website before blocking IP addresses.
                        </p>

                        <a href="websites.php"
                           class="inline-flex mt-5 bg-brand text-white px-6 py-3 rounded-full text-sm font-semibold hover:opacity-90">
                            Add website
                        </a>

                    </div>

                <?php else: ?>

                    <form method="POST" class="space-y-5">

                        <input type="hidden" name="csrf_token"
                               value="<?= e(csrf_token()) ?>">

                        <input type="hidden" name="action" value="block">

                        <div class="grid grid-cols-1 md:grid-cols-2 gap-5">

                            <div>
                                <label class="block text-sm font-semibold text-gray-700 mb-2">
                                    Website
                                </label>

                                <select name="website_id" required
                                        class="w-full bg-white border border-gray-200 rounded-xl px-4 py-3 text-sm transition">

                                    <option value="">Select website</option>

                                    <?php foreach ($websites as $website): ?>

                                        <option value="<?= (int) $website['id'] ?>">
                                            <?= e($website['name']) ?> (<?= e($website['domain']) ?>)
                                        </option>

                                    <?php endforeach; ?>

                                </select>
                            </div>

                            <div>
                                <label class="block text-sm font-semibold text-gray-700 mb-2">
                                    IP address
                                </label>

                                <input
                                    type="text"
                                    name="ip_address"
                                    required
                                    placeholder="Example: 192.168.1.100"
                                    autocomplete="off"
                                    class="w-full bg-white border border-gray-200 rounded-xl px-4 py-3 text-sm transition"
                                >
                            </div>

                            <div>
                                <label class="block text-sm font-semibold text-gray-700 mb-2">
                                    Block duration
                                </label>

                                <select name="duration"
                                        class="w-full bg-white border border-gray-200 rounded-xl px-4 py-3 text-sm transition">

                                    <option value="permanent">Permanent</option>
                                    <option value="1hour">1 hour</option>
                                    <option value="24hours">24 hours</option>
                                    <option value="7days">7 days</option>
                                    <option value="30days">30 days</option>

                                </select>
                            </div>

                            <div>
                                <label class="block text-sm font-semibold text-gray-700 mb-2">
                                    Reason
                                </label>

                                <input
                                    type="text"
                                    name="reason"
                                    required
                                    maxlength="1000"
                                    placeholder="Explain why this IP is being blocked"
                                    class="w-full bg-white border border-gray-200 rounded-xl px-4 py-3 text-sm transition"
                                >
                            </div>

                        </div>

                        <div class="pt-2">

                            <button
                                type="submit"
                                class="inline-flex items-center justify-center gap-2 bg-brand text-white px-7 py-3 rounded-full text-sm font-semibold hover:opacity-90 transition">
                                Add to block list
                            </button>

                        </div>

                    </form>

                <?php endif; ?>

            </div>

            <!-- Block history -->
            <div class="card overflow-hidden">

                <div class="p-5 sm:p-6 border-b border-gray-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">

                    <div>
                        <h2 class="font-bold text-ink">
                            Block history
                        </h2>

                        <p class="text-sm text-gray-500 mt-1">
                            Review IP addresses previously added to your block list.
                        </p>
                    </div>

                    <span class="text-xs text-gray-500 bg-gray-100 px-3 py-2 rounded-full w-fit">
                        Latest 100 records
                    </span>

                </div>

                <?php if (empty($blocks)): ?>

                    <div class="text-center py-16 px-6">

                        <div class="w-14 h-14 rounded-2xl bg-gray-100 text-gray-400 flex items-center justify-center text-2xl mx-auto mb-4">
                            ⊘
                        </div>

                        <h3 class="text-lg font-semibold text-gray-800">
                            No blocked IP addresses
                        </h3>

                        <p class="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                            IP addresses you manually block will appear here.
                            Your block history will be available in this section.
                        </p>

                    </div>

                <?php else: ?>

                    <div class="overflow-x-auto">

                        <table class="w-full text-sm text-left">

                            <thead class="bg-gray-50 text-gray-500">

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

                            <tbody class="divide-y divide-gray-100">

                                <?php foreach ($blocks as $block): ?>

                                    <tr class="table-row transition">

                                        <td class="px-5 py-4 whitespace-nowrap">
                                            <span class="font-mono text-xs text-gray-600 bg-gray-100 px-2.5 py-1.5 rounded-lg">
                                                <?= e(substr($block['ip_hash'], 0, 12)) ?>...
                                            </span>
                                        </td>

                                        <td class="px-5 py-4 min-w-40">
                                            <p class="font-semibold text-gray-800">
                                                <?= e($block['website_name']) ?>
                                            </p>

                                            <p class="text-xs text-gray-500 mt-1">
                                                <?= e($block['domain']) ?>
                                            </p>
                                        </td>

                                        <td class="px-5 py-4 max-w-xs">
                                            <p class="text-gray-600 leading-5">
                                                <?= e($block['reason'] ?? '') ?>
                                            </p>
                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap">
                                            <span class="font-semibold text-gray-700">
                                                <?= (int) $block['risk_score'] ?>/100
                                            </span>
                                        </td>

                                        <td class="px-5 py-4">
                                            <span class="text-gray-600">
                                                <?= e(ucfirst($block['block_source'])) ?>
                                            </span>
                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap">
                                            <?= block_status_badge($block) ?>
                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap text-gray-600">

                                            <?php if ($block['blocked_until']): ?>

                                                <?= e(date(
                                                    'd M Y H:i',
                                                    strtotime($block['blocked_until'])
                                                )) ?>

                                            <?php else: ?>

                                                <span class="text-gray-500">
                                                    Permanent
                                                </span>

                                            <?php endif; ?>

                                        </td>

                                        <td class="px-5 py-4 whitespace-nowrap">

                                            <?php
                                            $isExpired = (
                                                !empty($block['blocked_until']) &&
                                                strtotime($block['blocked_until']) <= time()
                                            );
                                            ?>

                                            <?php if (
                                                $block['status'] === 'active' &&
                                                !$isExpired
                                            ): ?>

                                                <form method="POST"
                                                      onsubmit="return confirm('Remove this IP block?');">

                                                    <input type="hidden" name="csrf_token"
                                                           value="<?= e(csrf_token()) ?>">

                                                    <input type="hidden" name="action"
                                                           value="remove">

                                                    <input type="hidden" name="block_id"
                                                           value="<?= (int) $block['id'] ?>">

                                                    <button type="submit"
                                                            class="text-red-600 hover:text-red-800 font-semibold text-xs">
                                                        Remove
                                                    </button>

                                                </form>

                                            <?php else: ?>

                                                <span class="text-gray-400 text-xs">
                                                    No action
                                                </span>

                                            <?php endif; ?>

                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </div>

            <!-- Security information -->
            <div class="mt-6 bg-indigo-50 border border-indigo-100 rounded-2xl p-5">

                <div class="flex items-start gap-3">

                    <div class="text-brand text-lg font-bold">
                        i
                    </div>

                    <div>
                        <h3 class="text-sm font-bold text-gray-800">
                            Privacy and block enforcement
                        </h3>

                        <p class="text-xs text-gray-600 leading-6 mt-2">
                            IP addresses are stored as hashes rather than readable addresses.
                            This page records manual block decisions. It does not yet enforce
                            blocks against incoming website traffic or automatically exclude
                            addresses from advertising platforms.
                        </p>
                    </div>

                </div>

            </div>

            <footer class="mt-8 pb-4 text-center text-xs text-gray-400">
                AdPurity Dashboard
            </footer>

        </div>

    </main>

</div>

</body>
</html>
