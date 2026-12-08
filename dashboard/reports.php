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

// Fetch user's websites.
$stmt = $pdo->prepare("
    SELECT id, name, domain
    FROM websites
    WHERE user_id = ?
    ORDER BY created_at DESC
");

$stmt->execute([$userId]);
$websites = $stmt->fetchAll(PDO::FETCH_ASSOC);

$websiteIds = array_map(
    'intval',
    array_column($websites, 'id')
);

$totalVisits = 0;
$cleanVisits = 0;
$suspiciousVisits = 0;
$invalidVisits = 0;
$blockedIps = 0;
$invalidRate = 0;

$dailyReports = [];
$campaignReports = [];

if (!empty($websiteIds)) {

    $placeholders = implode(
        ',',
        array_fill(0, count($websiteIds), '?')
    );

    // Traffic statistics for the last 30 days.
    $stmt = $pdo->prepare("
        SELECT
            COUNT(*) AS total_visits,
            SUM(CASE WHEN traffic_status = 'clean' THEN 1 ELSE 0 END) AS clean_visits,
            SUM(CASE WHEN traffic_status = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_visits,
            SUM(CASE WHEN traffic_status = 'invalid' THEN 1 ELSE 0 END) AS invalid_visits
        FROM tracked_clicks
        WHERE website_id IN ($placeholders)
        AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
    ");

    $stmt->execute($websiteIds);
    $stats = $stmt->fetch(PDO::FETCH_ASSOC);

    $totalVisits = (int) ($stats['total_visits'] ?? 0);
    $cleanVisits = (int) ($stats['clean_visits'] ?? 0);
    $suspiciousVisits = (int) ($stats['suspicious_visits'] ?? 0);
    $invalidVisits = (int) ($stats['invalid_visits'] ?? 0);

    if ($totalVisits > 0) {
        $invalidRate = round(
            ($invalidVisits / $totalVisits) * 100,
            1
        );
    }

    // Count active IP blocks.
    $stmt = $pdo->prepare("
    SELECT COUNT(*)
    FROM blocked_ips
    WHERE website_id IN ($placeholders)
    AND status = 'active'
    AND (
        blocked_until IS NULL
        OR blocked_until > NOW()
    )
");

    $stmt->execute($websiteIds);
    $blockedIps = (int) $stmt->fetchColumn();

    // Daily traffic report.
    $stmt = $pdo->prepare("
        SELECT
            DATE(created_at) AS report_date,
            COUNT(*) AS total_visits,
            SUM(CASE WHEN traffic_status = 'clean' THEN 1 ELSE 0 END) AS clean_visits,
            SUM(CASE WHEN traffic_status = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_visits,
            SUM(CASE WHEN traffic_status = 'invalid' THEN 1 ELSE 0 END) AS invalid_visits
        FROM tracked_clicks
        WHERE website_id IN ($placeholders)
        AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
        GROUP BY DATE(created_at)
        ORDER BY report_date DESC
    ");

    $stmt->execute($websiteIds);
    $dailyReports = $stmt->fetchAll(PDO::FETCH_ASSOC);

    // Campaign performance report.
    $stmt = $pdo->prepare("
        SELECT
            campaign_id,
            COUNT(*) AS total_visits,
            SUM(CASE WHEN traffic_status = 'clean' THEN 1 ELSE 0 END) AS clean_visits,
            SUM(CASE WHEN traffic_status = 'suspicious' THEN 1 ELSE 0 END) AS suspicious_visits,
            SUM(CASE WHEN traffic_status = 'invalid' THEN 1 ELSE 0 END) AS invalid_visits
        FROM tracked_clicks
        WHERE website_id IN ($placeholders)
        AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
        AND campaign_id IS NOT NULL
        AND campaign_id != ''
        GROUP BY campaign_id
        ORDER BY total_visits DESC
        LIMIT 10
    ");

    $stmt->execute($websiteIds);
    $campaignReports = $stmt->fetchAll(PDO::FETCH_ASSOC);
}

function report_number($number): string
{
    return number_format((int) $number);
}

function report_percentage($number, $total): float
{
    if ((int) $total === 0) {
        return 0;
    }

    return round(((int) $number / (int) $total) * 100, 1);
}

?>

<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Reports | AdPurity</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Recursive:wght@300..1000&display=swap" rel="stylesheet">

    <script src="https://cdn.tailwindcss.com"></script>

    <style>
        * {
            font-family: 'Recursive', sans-serif;
        }

        body {
            background: #F6F8FC;
            color: #202124;
        }

        .sidebar {
            width: 250px;
            background: #F6F8FC;
        }

        .nav-link {
            display: flex;
            align-items: center;
            gap: 13px;
            padding: 11px 18px;
            margin: 3px 10px;
            border-radius: 0 24px 24px 0;
            color: #444746;
            font-size: 13px;
            transition: 0.2s;
        }

        .nav-link:hover {
            background: #E8EAED;
        }

        .nav-link.active {
            background: #D3E3FD;
            color: #0842A0;
            font-weight: 700;
        }

        .main-content {
            margin-left: 250px;
        }

        .surface {
            background: #FFFFFF;
            border: 1px solid #E8EAED;
            border-radius: 18px;
        }

        .stat-card {
            background: #FFFFFF;
            border: 1px solid #E8EAED;
            border-radius: 18px;
            padding: 22px;
        }

        .table-wrap {
            overflow-x: auto;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            white-space: nowrap;
        }

        th {
            background: #F8FAFD;
            color: #70757A;
            font-size: 11px;
            font-weight: 700;
            text-align: left;
            padding: 14px 18px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
        }

        td {
            padding: 15px 18px;
            border-top: 1px solid #F0F1F3;
            font-size: 12px;
            color: #3C4043;
        }

        .mobile-nav {
            display: none;
        }

        @media (max-width: 900px) {
            .sidebar {
                display: none;
            }

            .main-content {
                margin-left: 0;
            }

            .mobile-nav {
                display: flex;
            }
        }
    </style>
</head>

<body>

    <div class="min-h-screen">

        <!-- Sidebar -->
        <aside class="sidebar fixed left-0 top-0 h-screen overflow-y-auto border-r border-gray-200">

            <div class="px-7 py-7">
                <a href="index.php" class="flex items-center gap-3">
                    <div class="w-10 h-10 rounded-xl bg-indigo-600 text-white flex items-center justify-center font-bold text-lg">
                        A
                    </div>

                    <div>
                        <div class="text-lg font-bold text-gray-900">AdPurity</div>
                        <div class="text-xs text-gray-500">Click fraud protection</div>
                    </div>
                </a>
            </div>

            <div class="px-6 mb-3 text-xs font-bold uppercase tracking-wider text-gray-400">
                Workspace
            </div>

            <nav class="pb-6">

                <a href="index.php" class="nav-link">
                    <span>▦</span> Overview
                </a>

                <a href="websites.php" class="nav-link">
                    <span>▤</span> Websites
                </a>

                <a href="traffic.php" class="nav-link">
                    <span>⌁</span> Traffic
                </a>

                <a href="suspicious.php" class="nav-link">
                    <span>⚠</span> Suspicious clicks
                </a>

                <a href="blocked-ips.php" class="nav-link">
                    <span>⊘</span> Blocked IPs
                </a>

                <a href="reports.php" class="nav-link active">
                    <span>▥</span> Reports
                </a>

                <a href="settings.php" class="nav-link">
                    <span>⚙</span> Settings
                </a>

            </nav>

            <div class="mx-5 border-t border-gray-200 pt-5">
                <div class="text-xs text-gray-400 mb-3">ACCOUNT</div>

                <div class="flex items-center gap-3 px-2">
                    <div class="w-9 h-9 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold">
                        <?= htmlspecialchars(strtoupper(substr($userName, 0, 1))) ?>
                    </div>

                    <div class="min-w-0">
                        <div class="text-sm font-semibold truncate">
                            <?= htmlspecialchars($userName) ?>
                        </div>
                        <div class="text-xs text-gray-500">Workspace account</div>
                    </div>
                </div>
            </div>

        </aside>

        <!-- Main content -->
        <main class="main-content min-h-screen">

            <!-- Top bar -->
            <header class="h-20 bg-white border-b border-gray-200 flex items-center justify-between px-5 md:px-9">

                <div>
                    <div class="text-lg font-bold text-gray-900">Reports</div>
                    <div class="text-xs text-gray-500 mt-1">
                        Your advertising traffic performance
                    </div>
                </div>

                <div class="flex items-center gap-3">
                    <div class="hidden sm:block text-xs text-gray-500">
                        Last 30 days
                    </div>

                    <div class="w-10 h-10 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold">
                        <?= htmlspecialchars(strtoupper(substr($userName, 0, 1))) ?>
                    </div>
                </div>

            </header>

            <!-- Mobile navigation -->
            <nav class="mobile-nav bg-white border-b border-gray-200 overflow-x-auto py-3 px-3 gap-2">

                <a href="index.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Overview</a>
                <a href="websites.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Websites</a>
                <a href="traffic.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Traffic</a>
                <a href="suspicious.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Suspicious</a>
                <a href="blocked-ips.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Blocked IPs</a>
                <a href="reports.php" class="px-4 py-2 rounded-full bg-indigo-100 text-indigo-800 text-xs font-bold whitespace-nowrap">Reports</a>
                <a href="settings.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Settings</a>

            </nav>

            <div class="p-5 md:p-9 max-w-7xl mx-auto">

                <div class="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-7">

                    <div>
                        <h1 class="text-2xl font-bold text-gray-900">Traffic reports</h1>
                        <p class="text-sm text-gray-500 mt-2">
                            Understand your traffic quality and advertising performance.
                        </p>
                    </div>

                    <div class="text-xs text-gray-500 bg-white border border-gray-200 rounded-full px-4 py-2 w-fit">
                        Reporting period: Last 30 days
                    </div>

                </div>

                <?php if (empty($websites)): ?>

                    <div class="surface p-10 text-center">

                        <div class="w-16 h-16 rounded-2xl bg-indigo-50 text-indigo-600 flex items-center justify-center mx-auto text-2xl mb-5">
                            ▥
                        </div>

                        <h2 class="text-lg font-bold text-gray-900">
                            No reports available yet
                        </h2>

                        <p class="text-sm text-gray-500 max-w-md mx-auto mt-2">
                            Add your first website and install the AdPurity tracking code to start collecting traffic data.
                        </p>

                        <a href="websites.php" class="inline-block mt-6 bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-semibold px-6 py-3 rounded-xl">
                            Add a website
                        </a>

                    </div>

                <?php else: ?>

                    <!-- Statistics -->
                    <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4 mb-7">

                        <div class="stat-card">
                            <div class="text-xs text-gray-500 font-semibold">Total visits</div>
                            <div class="text-3xl font-bold text-gray-900 mt-3">
                                <?= report_number($totalVisits) ?>
                            </div>
                            <div class="text-xs text-gray-400 mt-2">Last 30 days</div>
                        </div>

                        <div class="stat-card">
                            <div class="text-xs text-gray-500 font-semibold">Clean traffic</div>
                            <div class="text-3xl font-bold text-green-600 mt-3">
                                <?= report_number($cleanVisits) ?>
                            </div>
                            <div class="text-xs text-gray-400 mt-2">
                                <?= report_percentage($cleanVisits, $totalVisits) ?>% of visits
                            </div>
                        </div>

                        <div class="stat-card">
                            <div class="text-xs text-gray-500 font-semibold">Suspicious traffic</div>
                            <div class="text-3xl font-bold text-amber-600 mt-3">
                                <?= report_number($suspiciousVisits) ?>
                            </div>
                            <div class="text-xs text-gray-400 mt-2">
                                <?= report_percentage($suspiciousVisits, $totalVisits) ?>% of visits
                            </div>
                        </div>

                        <div class="stat-card">
                            <div class="text-xs text-gray-500 font-semibold">Invalid traffic</div>
                            <div class="text-3xl font-bold text-red-600 mt-3">
                                <?= report_number($invalidVisits) ?>
                            </div>
                            <div class="text-xs text-gray-400 mt-2">
                                <?= $invalidRate ?>% of visits
                            </div>
                        </div>

                        <div class="stat-card">
                            <div class="text-xs text-gray-500 font-semibold">Active IP blocks</div>
                            <div class="text-3xl font-bold text-indigo-600 mt-3">
                                <?= report_number($blockedIps) ?>
                            </div>
                            <div class="text-xs text-gray-400 mt-2">Currently active</div>
                        </div>

                    </div>

                    <!-- Traffic quality -->
                    <section class="surface p-6 mb-7">

                        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-5">

                            <div>
                                <h2 class="font-bold text-gray-900">Traffic quality overview</h2>
                                <p class="text-xs text-gray-500 mt-1">
                                    Breakdown of visits detected during the reporting period.
                                </p>
                            </div>

                            <span class="text-xs text-gray-500">30-day summary</span>

                        </div>

                        <?php if ($totalVisits > 0): ?>

                            <div class="flex h-4 rounded-full overflow-hidden bg-gray-100">

                                <div class="bg-green-500"
                                    style="width: <?= report_percentage($cleanVisits, $totalVisits) ?>%">
                                </div>

                                <div class="bg-amber-400"
                                    style="width: <?= report_percentage($suspiciousVisits, $totalVisits) ?>%">
                                </div>

                                <div class="bg-red-500"
                                    style="width: <?= report_percentage($invalidVisits, $totalVisits) ?>%">
                                </div>

                            </div>

                            <div class="grid grid-cols-1 sm:grid-cols-3 gap-4 mt-6">

                                <div class="flex items-center gap-3">
                                    <div class="w-3 h-3 rounded-full bg-green-500"></div>
                                    <div>
                                        <div class="text-xs text-gray-500">Clean</div>
                                        <div class="font-bold text-gray-900">
                                            <?= report_percentage($cleanVisits, $totalVisits) ?>%
                                        </div>
                                    </div>
                                </div>

                                <div class="flex items-center gap-3">
                                    <div class="w-3 h-3 rounded-full bg-amber-400"></div>
                                    <div>
                                        <div class="text-xs text-gray-500">Suspicious</div>
                                        <div class="font-bold text-gray-900">
                                            <?= report_percentage($suspiciousVisits, $totalVisits) ?>%
                                        </div>
                                    </div>
                                </div>

                                <div class="flex items-center gap-3">
                                    <div class="w-3 h-3 rounded-full bg-red-500"></div>
                                    <div>
                                        <div class="text-xs text-gray-500">Invalid</div>
                                        <div class="font-bold text-gray-900">
                                            <?= report_percentage($invalidVisits, $totalVisits) ?>%
                                        </div>
                                    </div>
                                </div>

                            </div>

                        <?php else: ?>

                            <div class="bg-gray-50 rounded-xl p-6 text-center">
                                <p class="text-sm text-gray-500">
                                    No traffic data has been recorded during the last 30 days.
                                </p>
                            </div>

                        <?php endif; ?>

                    </section>

                    <!-- Daily traffic -->
                    <section class="surface mb-7">

                        <div class="p-6 border-b border-gray-100">
                            <h2 class="font-bold text-gray-900">Daily traffic report</h2>
                            <p class="text-xs text-gray-500 mt-1">
                                Daily breakdown of your website traffic.
                            </p>
                        </div>

                        <?php if (!empty($dailyReports)): ?>

                            <div class="table-wrap">

                                <table>
                                    <thead>
                                        <tr>
                                            <th>Date</th>
                                            <th>Total visits</th>
                                            <th>Clean</th>
                                            <th>Suspicious</th>
                                            <th>Invalid</th>
                                        </tr>
                                    </thead>

                                    <tbody>

                                        <?php foreach ($dailyReports as $report): ?>

                                            <tr>
                                                <td class="font-semibold">
                                                    <?= htmlspecialchars(date('d M Y', strtotime($report['report_date']))) ?>
                                                </td>

                                                <td class="font-bold text-gray-900">
                                                    <?= report_number($report['total_visits']) ?>
                                                </td>

                                                <td class="text-green-600 font-semibold">
                                                    <?= report_number($report['clean_visits']) ?>
                                                </td>

                                                <td class="text-amber-600 font-semibold">
                                                    <?= report_number($report['suspicious_visits']) ?>
                                                </td>

                                                <td class="text-red-600 font-semibold">
                                                    <?= report_number($report['invalid_visits']) ?>
                                                </td>
                                            </tr>

                                        <?php endforeach; ?>

                                    </tbody>
                                </table>

                            </div>

                        <?php else: ?>

                            <div class="p-10 text-center">
                                <p class="text-sm text-gray-500">
                                    Daily traffic reports will appear here once your website receives visits.
                                </p>
                            </div>

                        <?php endif; ?>

                    </section>

                    <!-- Campaign performance -->
                    <section class="surface">

                        <div class="p-6 border-b border-gray-100">
                            <h2 class="font-bold text-gray-900">Campaign performance</h2>
                            <p class="text-xs text-gray-500 mt-1">
                                Traffic quality grouped by advertising campaign.
                            </p>
                        </div>

                        <?php if (!empty($campaignReports)): ?>

                            <div class="table-wrap">

                                <table>
                                    <thead>
                                        <tr>
                                            <th>Campaign ID</th>
                                            <th>Total visits</th>
                                            <th>Clean</th>
                                            <th>Suspicious</th>
                                            <th>Invalid</th>
                                        </tr>
                                    </thead>

                                    <tbody>

                                        <?php foreach ($campaignReports as $campaign): ?>

                                            <tr>
                                                <td class="font-semibold text-gray-900">
                                                    <?= htmlspecialchars($campaign['campaign_id']) ?>
                                                </td>

                                                <td class="font-bold">
                                                    <?= report_number($campaign['total_visits']) ?>
                                                </td>

                                                <td class="text-green-600 font-semibold">
                                                    <?= report_number($campaign['clean_visits']) ?>
                                                </td>

                                                <td class="text-amber-600 font-semibold">
                                                    <?= report_number($campaign['suspicious_visits']) ?>
                                                </td>

                                                <td class="text-red-600 font-semibold">
                                                    <?= report_number($campaign['invalid_visits']) ?>
                                                </td>
                                            </tr>

                                        <?php endforeach; ?>

                                    </tbody>
                                </table>

                            </div>

                        <?php else: ?>

                            <div class="p-10 text-center">
                                <p class="text-sm text-gray-500">
                                    Campaign performance will appear here when tracked visits contain campaign IDs.
                                </p>
                            </div>

                        <?php endif; ?>

                    </section>

                <?php endif; ?>

                <div class="text-center text-xs text-gray-400 mt-10 pb-5">
                    AdPurity. Protect your advertising investment.
                </div>

            </div>

        </main>

    </div>

</body>

</html>