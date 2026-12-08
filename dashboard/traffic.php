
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

// Fetch the latest 100 tracked visits belonging to this user.
$stmt = $pdo->prepare(
    "SELECT
        tc.id,
        tc.visitor_id,
        tc.device_type,
        tc.browser,
        tc.operating_system,
        tc.landing_page,
        tc.referrer,
        tc.risk_score,
        tc.traffic_status,
        tc.engagement_seconds,
        tc.converted,
        tc.created_at,
        w.name AS website_name,
        w.domain
    FROM tracked_clicks tc
    INNER JOIN websites w ON w.id = tc.website_id
    WHERE w.user_id = ?
    ORDER BY tc.created_at DESC
    LIMIT 100"
);

$stmt->execute([$userId]);
$visits = $stmt->fetchAll();

// Calculate summary metrics from the displayed visits.
$totalVisits = count($visits);
$cleanVisits = 0;
$suspiciousVisits = 0;
$invalidVisits = 0;

foreach ($visits as $visit) {
    if ($visit['traffic_status'] === 'clean') {
        $cleanVisits++;
    } elseif ($visit['traffic_status'] === 'suspicious') {
        $suspiciousVisits++;
    } elseif ($visit['traffic_status'] === 'invalid') {
        $invalidVisits++;
    }
}

function traffic_badge(string $status): string
{
    $styles = [
        'clean' => 'bg-green-50 text-green-700',
        'suspicious' => 'bg-yellow-50 text-yellow-700',
        'invalid' => 'bg-red-50 text-red-700',
        'pending' => 'bg-gray-100 text-gray-600'
    ];

    $class = $styles[$status] ?? $styles['pending'];

    return '<span class="inline-flex items-center rounded-full px-3 py-1.5 text-xs font-semibold '
        . $class . '">'
        . htmlspecialchars(ucfirst($status), ENT_QUOTES, 'UTF-8')
        . '</span>';
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Traffic | AdPurity</title>

    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Recursive:wght@300..1000&display=swap" rel="stylesheet">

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
            background: #F6F8FC;
            color: #202124;
        }

        .nav-link {
            display: flex;
            align-items: center;
            gap: 13px;
            padding: 11px 16px;
            border-radius: 0 24px 24px 0;
            color: #5F6368;
            font-size: 13px;
            font-weight: 500;
            transition: all .2s ease;
        }

        .nav-link:hover {
            background: #EAEFF8;
        }

        .nav-link.active {
            background: #E8EAFF;
            color: #4338CA;
            font-weight: 700;
        }

        .nav-icon {
            width: 19px;
            height: 19px;
            flex-shrink: 0;
        }

        .surface {
            background: #FFFFFF;
            border: 1px solid #E5E7EB;
            border-radius: 18px;
        }

        .mobile-link {
            white-space: nowrap;
            padding: 9px 14px;
            border-radius: 20px;
            font-size: 12px;
            color: #5F6368;
        }

        .mobile-link.active {
            background: #E8EAFF;
            color: #4338CA;
            font-weight: 700;
        }

        .table-row:hover {
            background: #FAFBFF;
        }

        .stat-card {
            background: #FFFFFF;
            border: 1px solid #E5E7EB;
            border-radius: 18px;
            padding: 22px;
        }

        @media (max-width: 767px) {
            .main-content {
                padding: 20px 15px;
            }
        }
    </style>

</head>

<body>

<div class="min-h-screen flex">

    <!-- Desktop sidebar -->
    <aside class="hidden md:flex w-64 bg-white border-r border-slate-200 flex-col flex-shrink-0">

        <div class="px-6 py-7">

            <a href="../index.php" class="text-2xl font-bold tracking-tight">
                Ad<span class="text-brand">Purity</span>
            </a>

            <p class="text-xs text-slate-400 mt-1">
                Advertising Protection
            </p>

        </div>

        <nav class="flex-1 pr-4 py-3">

            <p class="text-xs font-bold uppercase tracking-wider text-slate-400 px-6 mb-4">
                Workspace
            </p>

            <a href="index.php" class="nav-link">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M3 10.5L12 3l9 7.5M5 9v11h14V9M9 20v-7h6v7"/>
                </svg>
                Dashboard
            </a>

            <a href="websites.php" class="nav-link">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <rect x="3" y="4" width="18" height="16" rx="2" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round" d="M3 9h18M7 6.5h.01M10 6.5h.01"/>
                </svg>
                Websites
            </a>

            <a href="traffic.php" class="nav-link active">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M3 17l6-6 4 4 8-9M15 6h6v6"/>
                </svg>
                Traffic
            </a>

            <a href="suspicious.php" class="nav-link">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 3.8L2.8 17a2 2 0 001.7 3h15a2 2 0 001.7-3l-7.5-13.2a2 2 0 00-3.4 0z"/>
                </svg>
                Suspicious clicks
            </a>

            <a href="blocked-ips.php" class="nav-link">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 3l8 3v5c0 5-3.4 8-8 10-4.6-2-8-5-8-10V6l8-3zM9 9l6 6m0-6l-6 6"/>
                </svg>
                Blocked IPs
            </a>

            <a href="reports.php" class="nav-link">
                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M6 3h9l4 4v14H6a2 2 0 01-2-2V5a2 2 0 012-2zM14 3v5h5M8 13h8M8 17h8"/>
                </svg>
                Reports
            </a>

            <div class="mt-9">

                <p class="text-xs font-bold uppercase tracking-wider text-slate-400 px-6 mb-4">
                    Account
                </p>

                <a href="settings.php" class="nav-link">
                    <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <circle cx="12" cy="12" r="3" stroke-width="1.8"/>
                        <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M19.4 15a1.7 1.7 0 00.3 1.9l.1.1-1.8 3.1-.2-.1a1.7 1.7 0 00-1.8.1l-.2.1h-3.6l-.1-.2a1.7 1.7 0 00-1.7-.8l-.2.1-3.1-1.8.1-.2a1.7 1.7 0 00-.1-1.8l-.1-.2v-3.6l.2-.1a1.7 1.7 0 00.8-1.7l-.1-.2 1.8-3.1.2.1a1.7 1.7 0 001.8-.1l.2-.1h3.6l.1.2a1.7 1.7 0 001.7.8l.2-.1 3.1 1.8-.1.2a1.7 1.7 0 00.1 1.8l.1.2V15z"/>
                    </svg>
                    Settings
                </a>

            </div>

        </nav>

        <div class="p-4 border-t border-slate-100">

            <div class="flex items-center gap-3 px-3 py-3 mb-2">

                <div class="w-9 h-9 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold text-sm">
                    <?= e($userInitial) ?>
                </div>

                <div class="min-w-0">
                    <p class="text-sm font-semibold truncate">
                        <?= e($userName) ?>
                    </p>

                    <p class="text-xs text-slate-400">
                        Account
                    </p>
                </div>

            </div>

            <a href="../auth/logout.php" class="nav-link text-red-600 hover:bg-red-50">

                <svg class="nav-icon" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M10 17l5-5-5-5m5 5H3m10-9h6a2 2 0 012 2v14a2 2 0 01-2 2h-6"/>
                </svg>

                Sign out

            </a>

        </div>

    </aside>

    <!-- Main content -->
    <main class="flex-1 min-w-0">

        <!-- Top header -->
        <header class="bg-white border-b border-slate-200 px-5 md:px-8 py-4">

            <div class="flex items-center justify-between gap-4">

                <div class="flex-1 max-w-xl">

                    <div class="relative">

                        <svg class="w-5 h-5 absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <circle cx="11" cy="11" r="7" stroke-width="2"/>
                            <path stroke-width="2" stroke-linecap="round" d="M16 16l5 5"/>
                        </svg>

                        <input
                            type="search"
                            placeholder="Search AdPurity"
                            class="w-full bg-slate-100 hover:bg-slate-50 focus:bg-white border border-transparent focus:border-slate-200 rounded-full py-3 pl-12 pr-5 text-sm outline-none transition"
                        >

                    </div>

                </div>

                <div class="flex items-center gap-3">

                    <span class="hidden sm:block text-sm font-medium text-slate-600">
                        <?= e($userName) ?>
                    </span>

                    <div class="w-10 h-10 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold">
                        <?= e($userInitial) ?>
                    </div>

                </div>

            </div>

        </header>

        <!-- Mobile navigation -->
        <div class="md:hidden bg-white border-b border-slate-200 px-4 py-3 overflow-x-auto">

            <div class="flex items-center gap-2">

                <a href="index.php" class="mobile-link">Dashboard</a>
                <a href="websites.php" class="mobile-link">Websites</a>
                <a href="traffic.php" class="mobile-link active">Traffic</a>
                <a href="suspicious.php" class="mobile-link">Suspicious</a>
                <a href="blocked-ips.php" class="mobile-link">Blocked IPs</a>
                <a href="reports.php" class="mobile-link">Reports</a>
                <a href="settings.php" class="mobile-link">Settings</a>
                <a href="../auth/logout.php" class="mobile-link text-red-600">Sign out</a>

            </div>

        </div>

        <!-- Page content -->
        <div class="main-content max-w-7xl mx-auto p-6 lg:p-8">

            <!-- Heading -->
            <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 mb-8">

                <div>

                    <p class="text-xs font-bold uppercase tracking-wider text-brand mb-2">
                        Monitoring
                    </p>

                    <h1 class="text-2xl md:text-3xl font-bold tracking-tight">
                        Traffic monitoring
                    </h1>

                    <p class="text-sm text-slate-500 mt-2">
                        Monitor visits and identify potentially invalid traffic.
                    </p>

                </div>

                <a href="websites.php"
                   class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white px-5 py-3 rounded-full text-sm font-bold transition w-fit">

                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M12 5v14m-7-7h14"/>
                    </svg>

                    Manage websites

                </a>

            </div>

            <!-- Summary cards -->
            <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5 mb-8">

                <div class="stat-card">

                    <div class="flex items-center justify-between">

                        <p class="text-sm font-medium text-slate-500">
                            Total visits
                        </p>

                        <div class="w-10 h-10 bg-indigo-50 text-brand rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M3 17l6-6 4 4 8-9M15 6h6v6"/>
                            </svg>

                        </div>

                    </div>

                    <h2 class="text-3xl font-bold text-ink mt-4">
                        <?= number_format($totalVisits) ?>
                    </h2>

                    <p class="text-xs text-slate-400 mt-2">
                        Latest recorded visits
                    </p>

                </div>

                <div class="stat-card">

                    <div class="flex items-center justify-between">

                        <p class="text-sm font-medium text-slate-500">
                            Clean visits
                        </p>

                        <div class="w-10 h-10 bg-green-50 text-green-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/>
                            </svg>

                        </div>

                    </div>

                    <h2 class="text-3xl font-bold text-green-600 mt-4">
                        <?= number_format($cleanVisits) ?>
                    </h2>

                    <p class="text-xs text-slate-400 mt-2">
                        Classified as legitimate
                    </p>

                </div>

                <div class="stat-card">

                    <div class="flex items-center justify-between">

                        <p class="text-sm font-medium text-slate-500">
                            Suspicious visits
                        </p>

                        <div class="w-10 h-10 bg-yellow-50 text-yellow-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M12 9v4m0 4h.01M10.3 3.8L2.8 17a2 2 0 001.7 3h15a2 2 0 001.7-3l-7.5-13.2a2 2 0 00-3.4 0z"/>
                            </svg>

                        </div>

                    </div>

                    <h2 class="text-3xl font-bold text-yellow-600 mt-4">
                        <?= number_format($suspiciousVisits) ?>
                    </h2>

                    <p class="text-xs text-slate-400 mt-2">
                        Require further attention
                    </p>

                </div>

                <div class="stat-card">

                    <div class="flex items-center justify-between">

                        <p class="text-sm font-medium text-slate-500">
                            Invalid visits
                        </p>

                        <div class="w-10 h-10 bg-red-50 text-red-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M6 6l12 12M18 6L6 18"/>
                            </svg>

                        </div>

                    </div>

                    <h2 class="text-3xl font-bold text-red-600 mt-4">
                        <?= number_format($invalidVisits) ?>
                    </h2>

                    <p class="text-xs text-slate-400 mt-2">
                        Classified as invalid
                    </p>

                </div>

            </div>

            <!-- Traffic table -->
            <section class="surface overflow-hidden">

                <div class="p-6 md:p-7 border-b border-slate-100 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">

                    <div>

                        <h2 class="text-lg font-bold">
                            Recent traffic
                        </h2>

                        <p class="text-sm text-slate-500 mt-1">
                            Review the latest visitor activity across your websites.
                        </p>

                    </div>

                    <span class="text-xs font-semibold text-slate-500 bg-slate-100 rounded-full px-4 py-2 w-fit">
                        <?= number_format($totalVisits) ?> records
                    </span>

                </div>

                <?php if (empty($visits)): ?>

                    <div class="text-center py-16 px-6">

                        <div class="w-16 h-16 bg-indigo-50 text-brand rounded-2xl flex items-center justify-center mx-auto mb-5">

                            <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" d="M3 17l6-6 4 4 8-9M15 6h6v6"/>
                            </svg>

                        </div>

                        <h3 class="text-lg font-bold text-slate-800">
                            No traffic recorded yet
                        </h3>

                        <p class="text-sm text-slate-500 mt-2 max-w-md mx-auto">
                            Once your tracking script receives visits, they will appear here.
                        </p>

                        <a href="websites.php"
                           class="inline-flex items-center justify-center mt-6 bg-brand hover:bg-indigo-700 text-white px-5 py-3 rounded-full text-sm font-bold transition">
                            View websites
                        </a>

                    </div>

                <?php else: ?>

                    <div class="overflow-x-auto">

                        <table class="w-full text-sm text-left">

                            <thead class="bg-slate-50 text-xs uppercase tracking-wider text-slate-500">

                                <tr>

                                    <th class="px-5 py-4 font-bold">Website</th>
                                    <th class="px-5 py-4 font-bold">Visitor</th>
                                    <th class="px-5 py-4 font-bold">Device</th>
                                    <th class="px-5 py-4 font-bold">Browser</th>
                                    <th class="px-5 py-4 font-bold">Risk score</th>
                                    <th class="px-5 py-4 font-bold">Status</th>
                                    <th class="px-5 py-4 font-bold">Engagement</th>
                                    <th class="px-5 py-4 font-bold">Date</th>

                                </tr>

                            </thead>

                            <tbody class="divide-y divide-slate-100">

                                <?php foreach ($visits as $visit): ?>

                                    <tr class="table-row transition">

                                        <td class="px-5 py-5">

                                            <p class="font-semibold text-slate-800 whitespace-nowrap">
                                                <?= e($visit['website_name']) ?>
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

                                        <td class="px-5 py-5 text-slate-600">
                                            <?= e(ucfirst($visit['device_type'] ?? 'Unknown')) ?>
                                        </td>

                                        <td class="px-5 py-5">

                                            <p class="text-slate-700 whitespace-nowrap">
                                                <?= e($visit['browser'] ?? 'Unknown') ?>
                                            </p>

                                            <p class="text-xs text-slate-400 mt-1">
                                                <?= e($visit['operating_system'] ?? 'Unknown') ?>
                                            </p>

                                        </td>

                                        <td class="px-5 py-5">

                                            <span class="font-bold text-slate-700">
                                                <?= (int) $visit['risk_score'] ?>/100
                                            </span>

                                        </td>

                                        <td class="px-5 py-5">
                                            <?= traffic_badge($visit['traffic_status'] ?? 'pending') ?>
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

            <div class="mt-5 flex items-start gap-3 bg-indigo-50 border border-indigo-100 rounded-2xl p-5">

                <svg class="w-5 h-5 text-brand flex-shrink-0 mt-0.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                    <path stroke-width="1.8" stroke-linecap="round" d="M12 11v5m0-8h.01"/>
                </svg>

                <div>

                    <h3 class="text-sm font-bold text-indigo-900">
                        Understanding your traffic
                    </h3>

                    <p class="text-xs text-indigo-800 mt-1 leading-relaxed">
                        Traffic records are based on the latest 100 visits. Risk scores are generated using AdPurity's current detection rules.
                    </p>

                </div>

            </div>

            <footer class="text-center text-xs text-slate-400 py-8">
                AdPurity · Advertising Protection
            </footer>

        </div>

    </main>

</div>

</body>
</html>
