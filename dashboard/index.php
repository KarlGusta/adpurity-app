
<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';

// Protect the dashboard.
if (
    empty($_SESSION['logged_in']) ||
    empty($_SESSION['user_id'])
) {
    redirect('../auth/login.php');
}

$userId = (int) $_SESSION['user_id'];
$userName = $_SESSION['user_name'] ?? 'User';
$userInitial = strtoupper(substr($userName, 0, 1));

$stats = [
    'websites' => 0,
    'clicks' => 0,
    'suspicious' => 0,
    'blocked' => 0
];

try {
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) FROM websites WHERE user_id = ?"
    );
    $stmt->execute([$userId]);
    $stats['websites'] = (int) $stmt->fetchColumn();

    $stmt = $pdo->prepare(
        "SELECT COUNT(*)
         FROM tracked_clicks tc
         INNER JOIN websites w ON w.id = tc.website_id
         WHERE w.user_id = ?"
    );
    $stmt->execute([$userId]);
    $stats['clicks'] = (int) $stmt->fetchColumn();

    $stmt = $pdo->prepare(
        "SELECT COUNT(*)
         FROM tracked_clicks tc
         INNER JOIN websites w ON w.id = tc.website_id
         WHERE w.user_id = ?
         AND tc.traffic_status IN ('suspicious', 'invalid')"
    );
    $stmt->execute([$userId]);
    $stats['suspicious'] = (int) $stmt->fetchColumn();

    $stmt = $pdo->prepare(
        "SELECT COUNT(*)
         FROM blocked_ips bi
         INNER JOIN websites w ON w.id = bi.website_id
         WHERE w.user_id = ?
         AND bi.status = 'active'
         AND (bi.blocked_until IS NULL OR bi.blocked_until > NOW())"
    );
    $stmt->execute([$userId]);
    $stats['blocked'] = (int) $stmt->fetchColumn();

} catch (PDOException $e) {
    error_log('Dashboard statistics error: ' . $e->getMessage());
}

$hasWebsites = $stats['websites'] > 0;

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Dashboard | AdPurity</title>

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
               class="nav-link active flex items-center gap-4 px-5 py-3 rounded-full mb-2">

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

            <a href="suspicious-clicks.php"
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

                <a href="index.php" class="bg-indigo-50 text-brand font-semibold px-4 py-2 rounded-full">
                    Dashboard
                </a>

                <a href="websites.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Websites
                </a>

                <a href="traffic.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
                    Traffic
                </a>

                <a href="suspicious-clicks.php" class="px-4 py-2 rounded-full hover:bg-slate-100">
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
                        Dashboard
                    </h1>

                    <p class="text-sm text-slate-500 mt-2">
                        Welcome back, <?php echo e($userName); ?>. Here's your protection overview.
                    </p>

                </div>

                <a href="websites.php"
                   class="inline-flex items-center justify-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-5 py-3 rounded-full transition">

                    <span class="text-lg leading-none">+</span>
                    Add website

                </a>

            </div>

            <!-- Metrics -->
            <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-5 mb-8">

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Websites
                        </p>

                        <div class="w-10 h-10 bg-indigo-50 text-brand rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor"
                                 viewBox="0 0 24 24">
                                <rect x="3" y="4" width="18" height="16" rx="2"
                                      stroke-width="1.8"/>
                                <path stroke-width="1.8" d="M3 9h18"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?php echo number_format($stats['websites']); ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Registered websites
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Clicks monitored
                        </p>

                        <div class="w-10 h-10 bg-blue-50 text-blue-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor"
                                 viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round"
                                      stroke-linejoin="round"
                                      d="M5 4v16l5-5 4 5 2-1-4-6h7L5 4Z"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?php echo number_format($stats['clicks']); ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Recorded tracking events
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Suspicious clicks
                        </p>

                        <div class="w-10 h-10 bg-amber-50 text-amber-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor"
                                 viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round"
                                      stroke-linejoin="round"
                                      d="M12 3 2.8 19h18.4L12 3Z"/>
                                <path stroke-width="1.8" stroke-linecap="round"
                                      d="M12 9v4m0 3h.01"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?php echo number_format($stats['suspicious']); ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Suspicious and invalid traffic
                    </p>

                </div>

                <div class="metric-card bg-white border border-slate-200 rounded-2xl p-6">

                    <div class="flex items-center justify-between">

                        <p class="text-sm text-slate-500 font-medium">
                            Blocked IPs
                        </p>

                        <div class="w-10 h-10 bg-red-50 text-red-600 rounded-xl flex items-center justify-center">

                            <svg class="w-5 h-5" fill="none" stroke="currentColor"
                                 viewBox="0 0 24 24">
                                <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                                <path stroke-width="1.8" stroke-linecap="round"
                                      d="m5.6 5.6 12.8 12.8"/>
                            </svg>

                        </div>

                    </div>

                    <p class="text-3xl font-semibold mt-5">
                        <?php echo number_format($stats['blocked']); ?>
                    </p>

                    <p class="text-xs text-slate-500 mt-2">
                        Active IP blocks
                    </p>

                </div>

            </div>

            <?php if (!$hasWebsites): ?>

                <!-- Getting started -->
                <div class="bg-white border border-slate-200 rounded-2xl p-6 sm:p-10 mb-8">

                    <div class="max-w-2xl">

                        <div class="w-14 h-14 bg-indigo-50 text-brand rounded-2xl flex items-center justify-center mb-5">

                            <svg class="w-7 h-7" fill="none" stroke="currentColor"
                                 viewBox="0 0 24 24">
                                <path stroke-width="1.8" stroke-linecap="round"
                                      stroke-linejoin="round"
                                      d="M12 3 3 7.5V12c0 5 3.8 8 9 9 5.2-1 9-4 9-9V7.5L12 3Z"/>
                                <path stroke-width="1.8" stroke-linecap="round"
                                      stroke-linejoin="round"
                                      d="m8.5 12 2.2 2.2 4.8-5"/>
                            </svg>

                        </div>

                        <h2 class="text-xl font-semibold">
                            Let's protect your advertising budget
                        </h2>

                        <p class="text-sm text-slate-500 mt-2 leading-6">
                            Start by registering your website. Install the tracking script and AdPurity will begin monitoring incoming traffic for suspicious activity.
                        </p>

                        <a href="websites.php"
                           class="inline-flex items-center gap-2 bg-brand hover:bg-indigo-700 text-white text-sm font-semibold px-6 py-3 rounded-full mt-6 transition">
                            Register your website
                        </a>

                    </div>

                </div>

            <?php endif; ?>

            <!-- Quick access -->
            <div class="mb-4">

                <h2 class="text-lg font-semibold">
                    Protection workspace
                </h2>

                <p class="text-sm text-slate-500 mt-1">
                    Access your traffic monitoring and protection tools.
                </p>

            </div>

            <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">

                <a href="websites.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-indigo-50 text-brand flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <rect x="3" y="4" width="18" height="16" rx="2"
                                  stroke-width="1.8"/>
                            <path stroke-width="1.8" d="M3 9h18"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">Manage websites</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Register websites, manage tracking keys and configure your tracking setup.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        View websites →
                    </span>

                </a>

                <a href="traffic.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-blue-50 text-blue-600 flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <path stroke-width="1.8" stroke-linecap="round"
                                  stroke-linejoin="round"
                                  d="M3 17l6-6 4 4 8-9"/>
                            <path stroke-width="1.8" stroke-linecap="round"
                                  d="M15 6h6v6"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">Traffic monitoring</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Review recorded visits, visitor information and traffic quality.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        View traffic →
                    </span>

                </a>

                <a href="suspicious-clicks.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-amber-50 text-amber-600 flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <path stroke-width="1.8" stroke-linecap="round"
                                  stroke-linejoin="round"
                                  d="M12 3 2.8 19h18.4L12 3Z"/>
                            <path stroke-width="1.8" stroke-linecap="round"
                                  d="M12 9v4m0 3h.01"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">Suspicious activity</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Investigate suspicious and invalid clicks detected by your fraud rules.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        Review activity →
                    </span>

                </a>

                <a href="blocked-ips.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-red-50 text-red-600 flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="9" stroke-width="1.8"/>
                            <path stroke-width="1.8" stroke-linecap="round"
                                  d="m5.6 5.6 12.8 12.8"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">IP protection</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Manage blocked IP addresses and review your blocking records.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        Manage blocked IPs →
                    </span>

                </a>

                <a href="reports.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-emerald-50 text-emerald-600 flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <path stroke-width="1.8" stroke-linecap="round"
                                  stroke-linejoin="round"
                                  d="M4 19V5m0 14h16M8 15v-4m4 4V7m4 8v-6"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">Reports and analytics</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Understand your traffic patterns and review fraud detection statistics.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        View reports →
                    </span>

                </a>

                <a href="settings.php"
                   class="metric-card bg-white border border-slate-200 rounded-2xl p-6 block">

                    <div class="w-11 h-11 rounded-xl bg-slate-100 text-slate-600 flex items-center justify-center mb-4">

                        <svg class="w-5 h-5" fill="none" stroke="currentColor"
                             viewBox="0 0 24 24">
                            <circle cx="12" cy="12" r="3" stroke-width="1.8"/>
                            <path stroke-width="1.8" stroke-linecap="round"
                                  d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-1.7 2.9-.2-.1a1.7 1.7 0 0 0-1.8.2l-.2.1h-3.4l-.1-.2a1.7 1.7 0 0 0-1.6-1.1 1.7 1.7 0 0 0-.9.3l-.2.1-2.9-1.7.1-.2a1.7 1.7 0 0 0-.2-1.8l-.1-.2v-3.4l.2-.1a1.7 1.7 0 0 0 1.1-1.6 1.7 1.7 0 0 0-.3-.9l-.1-.2 1.7-2.9.2.1a1.7 1.7 0 0 0 1.8-.2l.2-.1h3.4l.1.2a1.7 1.7 0 0 0 1.6 1.1 1.7 1.7 0 0 0 .9-.3l.2-.1 2.9 1.7-.1.2a1.7 1.7 0 0 0 .2 1.8l.1.2v3.4l-.2.1a1.7 1.7 0 0 0-1.1 1.6"/>
                        </svg>

                    </div>

                    <h3 class="font-semibold">Settings</h3>

                    <p class="text-sm text-slate-500 mt-2 leading-6">
                        Update your account information and customize fraud detection rules.
                    </p>

                    <span class="text-sm text-brand font-semibold inline-block mt-4">
                        Open settings →
                    </span>

                </a>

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
