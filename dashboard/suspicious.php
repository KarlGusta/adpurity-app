<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

// Protect the page.
if (
    empty($_SESSION['logged_in']) ||
    empty($_SESSION['user_id'])
) {
    redirect('../auth/login.php');
}

$userId = (int) $_SESSION['user_id'];
$userName = $_SESSION['user_name'] ?? 'User';
$userInitial = strtoupper(substr($userName, 0, 1));

// Fetch suspicious and invalid visits with their fraud signals.
$stmt = $pdo->prepare(
    "SELECT
        tc.id,
        tc.visitor_id,
        tc.device_type,
        tc.browser,
        tc.operating_system,
        tc.landing_page,
        tc.risk_score,
        tc.traffic_status,
        tc.engagement_seconds,
        tc.created_at,
        w.name AS website_name,
        w.domain,
        GROUP_CONCAT(
            DISTINCT fs.signal_type
            ORDER BY fs.signal_type
            SEPARATOR ', '
        ) AS signal_types,
        GROUP_CONCAT(
            DISTINCT fs.description
            SEPARATOR ' | '
        ) AS signal_descriptions,
        MAX(
            CASE fs.severity
                WHEN 'critical' THEN 4
                WHEN 'high' THEN 3
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 1
                ELSE 0
            END
        ) AS severity_level
    FROM tracked_clicks tc
    INNER JOIN websites w
        ON w.id = tc.website_id
    LEFT JOIN fraud_signals fs
        ON fs.click_id = tc.id
    WHERE w.user_id = ?
      AND tc.traffic_status IN ('suspicious', 'invalid')
    GROUP BY
        tc.id,
        tc.visitor_id,
        tc.device_type,
        tc.browser,
        tc.operating_system,
        tc.landing_page,
        tc.risk_score,
        tc.traffic_status,
        tc.engagement_seconds,
        tc.created_at,
        w.name,
        w.domain
    ORDER BY tc.created_at DESC
    LIMIT 100"
);

$stmt->execute([$userId]);
$visits = $stmt->fetchAll();

// Summary metrics.
$suspiciousCount = 0;
$invalidCount = 0;
$totalSignals = 0;

foreach ($visits as $visit) {
    if ($visit['traffic_status'] === 'suspicious') {
        $suspiciousCount++;
    }

    if ($visit['traffic_status'] === 'invalid') {
        $invalidCount++;
    }

    if (!empty($visit['signal_types'])) {
        $totalSignals += count(
            explode(', ', $visit['signal_types'])
        );
    }
}

function severity_badge(int $level): string
{
    $levels = [
        0 => ['Unknown', 'bg-gray-100 text-gray-600'],
        1 => ['Low', 'bg-blue-50 text-blue-700'],
        2 => ['Medium', 'bg-yellow-50 text-yellow-700'],
        3 => ['High', 'bg-orange-50 text-orange-700'],
        4 => ['Critical', 'bg-red-50 text-red-700']
    ];

    [$label, $class] = $levels[$level] ?? $levels[0];

    return '<span class="inline-flex rounded-full px-3 py-1.5 text-xs font-semibold '
        . $class . '">'
        . e($label)
        . '</span>';
}

function suspicious_status_badge(string $status): string
{
    $styles = [
        'suspicious' => 'bg-yellow-50 text-yellow-700',
        'invalid' => 'bg-red-50 text-red-700'
    ];

    $class = $styles[$status] ?? 'bg-gray-100 text-gray-600';

    return '<span class="inline-flex rounded-full px-3 py-1.5 text-xs font-semibold '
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

    <title>Suspicious Clicks | AdPurity</title>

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
               class="nav-link active flex items-center gap-4 px-5 py-3 rounded-full mb-1">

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

                <a href="websites.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Websites
                </a>

                <a href="traffic.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Traffic
                </a>

                <a href="suspicious.php" class="bg-indigo-50 text-brand font-semibold px-4 py-2 rounded-full">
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
                        Suspicious clicks
                    </h1>

                    <p class="text-sm text-slate-500 mt-2">
                        Investigate visits flagged by AdPurity's detection rules.
                    </p>

                </div>

                <a href="traffic.php"
                   class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-5 py-3 rounded-full transition">

                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M15 18l-6-6 6-6M9 12h12"/>
                    </svg>

                    View all traffic

                </a>

            </div>

            <!-- Summary cards -->
            <div class="grid grid-cols-1 sm:grid-cols-3 gap-5 mb-8">

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Suspicious visits
                        </p>

                        <div class="w-10 h-10 bg-amber-50 text-amber-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 3 2.8 19h18.4L12 3Z"/>
                                <path stroke-width="1.8" stroke-linecap="round" d="M12 9v4m0 3h.01"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5 text-amber-600">
                        <?= number_format($suspiciousCount) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Flagged for further investigation
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Invalid visits
                        </p>

                        <div class="w-10 h-10 bg-red-50 text-red-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M6 6l12 12M18 6L6 18"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5 text-red-600">
                        <?= number_format($invalidCount) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Classified as invalid
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Detected signals
                        </p>

                        <div class="w-10 h-10 bg-indigo-50 text-brand rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6l2.1 2.1m0-12.8l-2.1 2.1m-8.6 8.6l-2.1 2.1M12 8a4 4 0 100 8 4 4 0 000-8z"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?= number_format($totalSignals) ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Recorded fraud indicators
                    </p>

                </div>

            </div>

            <!-- Information -->
            <div class="bg-indigo-50 border border-indigo-100 rounded-2xl p-5 mb-8">

                <div class="flex items-start gap-3">

                    <svg class="w-5 h-5 text-brand flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                        <path stroke-width="1.8" stroke-linecap="round" d="M12 11v5m0-8h.01"/>
                    </svg>

                    <div>

                        <h3 class="font-semibold text-indigo-900 text-sm">
                            How AdPurity identifies suspicious traffic
                        </h3>

                        <p class="text-sm text-indigo-800 mt-2 leading-6">
                            AdPurity evaluates signals such as repeated visits, rapid activity, automated user-agent patterns and unusually short engagement. A flagged visit is an indication for investigation, not definitive proof of advertising fraud.
                        </p>

                    </div>

                </div>

            </div>

            <!-- Flagged visits -->
            <section class="bg-white border border-slate-200 rounded-2xl overflow-hidden">

                <div class="p-6 md:p-7 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">

                    <div>

                        <h2 class="text-lg font-semibold">
                            Flagged visits
                        </h2>

                        <p class="text-sm text-slate-500 mt-1">
                            Review suspicious and invalid activity detected across your websites.
                        </p>

                    </div>

                    <span class="text-xs font-semibold text-slate-500 bg-slate-100 rounded-full px-4 py-2 w-fit">
                        <?= number_format(count($visits)) ?> records
                    </span>

                </div>

                <?php if (empty($visits)): ?>

                    <div class="text-center py-16 px-6">

                        <div class="w-16 h-16 bg-green-50 text-green-600 rounded-2xl flex items-center justify-center mx-auto mb-5">

                            <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                            </svg>

                        </div>

                        <h3 class="text-lg font-semibold text-slate-800">
                            No suspicious visits detected
                        </h3>

                        <p class="text-sm text-slate-500 mt-2 max-w-md mx-auto">
                            Your monitored traffic will appear here when a visit triggers the detection rules.
                        </p>

                        <a href="traffic.php"
                           class="inline-flex items-center justify-center mt-6 bg-brand hover:bg-indigo-700 text-white px-5 py-3 rounded-full text-sm font-semibold transition">
                            View traffic
                        </a>

                    </div>

                <?php else: ?>

                    <div class="overflow-x-auto">

                        <table class="w-full text-sm text-left">

                            <thead class="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">

                                <tr>

                                    <th class="px-5 py-4 font-semibold">Website</th>
                                    <th class="px-5 py-4 font-semibold">Visitor</th>
                                    <th class="px-5 py-4 font-semibold">Risk score</th>
                                    <th class="px-5 py-4 font-semibold">Status</th>
                                    <th class="px-5 py-4 font-semibold">Severity</th>
                                    <th class="px-5 py-4 font-semibold">Detected signals</th>
                                    <th class="px-5 py-4 font-semibold">Engagement</th>
                                    <th class="px-5 py-4 font-semibold">Date</th>

                                </tr>

                            </thead>

                            <tbody class="divide-y divide-slate-100">

                                <?php foreach ($visits as $visit): ?>

                                    <tr class="hover:bg-slate-50 align-top transition">

                                        <td class="px-5 py-5">

                                            <p class="font-semibold text-slate-800 whitespace-nowrap">
                                                <?= e($visit['website_name'] ?? $visit['domain']) ?>
                                            </p>

                                            <p class="text-xs text-slate-400 mt-1">
                                                <?= e($visit['domain']) ?>
                                            </p>

                                        </td>

                                        <td class="px-5 py-5">

                                            <span class="font-mono text-xs text-slate-500">
                                                <?= e(substr($visit['visitor_id'] ?? '', 0, 12)) ?>
                                            </span>

                                        </td>

                                        <td class="px-5 py-5">

                                            <span class="font-semibold text-slate-700">
                                                <?= (int) $visit['risk_score'] ?>/100
                                            </span>

                                        </td>

                                        <td class="px-5 py-5">
                                            <?= suspicious_status_badge($visit['traffic_status'] ?? 'suspicious') ?>
                                        </td>

                                        <td class="px-5 py-5">
                                            <?= severity_badge((int) ($visit['severity_level'] ?? 0)) ?>
                                        </td>

                                        <td class="px-5 py-5 max-w-xs">

                                            <?php if (!empty($visit['signal_types'])): ?>

                                                <div class="flex flex-wrap gap-1.5">

                                                    <?php foreach (explode(', ', $visit['signal_types']) as $signal): ?>

                                                        <span class="inline-block bg-slate-100 text-slate-700 rounded-lg px-2.5 py-1.5 text-xs">
                                                            <?= e(ucwords(str_replace('_', ' ', $signal))) ?>
                                                        </span>

                                                    <?php endforeach; ?>

                                                </div>

                                                <?php if (!empty($visit['signal_descriptions'])): ?>

                                                    <p class="text-xs text-slate-500 leading-5 mt-2">
                                                        <?= e($visit['signal_descriptions']) ?>
                                                    </p>

                                                <?php endif; ?>

                                            <?php else: ?>

                                                <span class="text-slate-400 text-xs">
                                                    No signal details recorded
                                                </span>

                                            <?php endif; ?>

                                        </td>

                                        <td class="px-5 py-5 text-slate-600 whitespace-nowrap">
                                            <?= number_format((int) $visit['engagement_seconds']) ?> sec
                                        </td>

                                        <td class="px-5 py-5 whitespace-nowrap">

                                            <p class="text-slate-700">
                                                <?= e(date('d M Y', strtotime($visit['created_at']))) ?>
                                            </p>

                                            <p class="text-xs text-slate-400 mt-1">
                                                <?= e(date('H:i', strtotime($visit['created_at']))) ?>
                                            </p>

                                        </td>

                                    </tr>

                                <?php endforeach; ?>

                            </tbody>

                        </table>

                    </div>

                <?php endif; ?>

            </section>

            <!-- About note -->
            <div class="mt-6 flex items-start gap-3 bg-slate-100 border border-slate-200 rounded-2xl p-5">

                <svg class="w-5 h-5 text-slate-500 flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round" d="M12 11v5m0-8h.01"/>
                </svg>

                <div>

                    <h3 class="text-sm font-semibold text-slate-700">
                        About detection results
                    </h3>

                    <p class="text-xs text-slate-600 mt-1 leading-relaxed">
                        Only visits classified as suspicious or invalid are shown. Detection results are based on configured heuristic rules and should be reviewed in context.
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
