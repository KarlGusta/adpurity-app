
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

$successMessage = '';
$errorMessage = '';

// Fetch current account details.
$stmt = $pdo->prepare(
    "SELECT id, name, email, password
     FROM users
     WHERE id = ?
     LIMIT 1"
);

$stmt->execute([$userId]);
$user = $stmt->fetch();

if (!$user) {
    redirect('../auth/logout.php');
}

// Fetch the user's websites.
$stmt = $pdo->prepare(
    "SELECT id, name, domain
     FROM websites
     WHERE user_id = ?
     ORDER BY created_at DESC"
);

$stmt->execute([$userId]);
$websites = $stmt->fetchAll();

$selectedWebsiteId = filter_input(
    INPUT_GET,
    'website',
    FILTER_VALIDATE_INT
);

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $selectedWebsiteId = filter_input(
        INPUT_POST,
        'website_id',
        FILTER_VALIDATE_INT
    );
}

// Verify that the selected website belongs to this user.
$selectedWebsite = null;

foreach ($websites as $website) {
    if ((int) $website['id'] === (int) $selectedWebsiteId) {
        $selectedWebsite = $website;
        break;
    }
}

if (!$selectedWebsite && !empty($websites)) {
    $selectedWebsite = $websites[0];
    $selectedWebsiteId = (int) $selectedWebsite['id'];
}

// Handle form submissions.
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        $errorMessage = 'Your session expired. Please refresh the page and try again.';

    } else {

        $action = $_POST['action'] ?? '';

        // Update account details.
        if ($action === 'update_profile') {

            $name = trim($_POST['name'] ?? '');
            $email = strtolower(trim($_POST['email'] ?? ''));

            if ($name === '' || strlen($name) > 150) {
                $errorMessage = 'Please enter a valid name.';

            } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 190) {
                $errorMessage = 'Please enter a valid email address.';

            } else {

                $check = $pdo->prepare(
                    "SELECT id
                     FROM users
                     WHERE email = ?
                     AND id != ?
                     LIMIT 1"
                );

                $check->execute([$email, $userId]);

                if ($check->fetch()) {
                    $errorMessage = 'This email address is already registered.';

                } else {

                    $update = $pdo->prepare(
                        "UPDATE users
                         SET name = ?, email = ?, updated_at = NOW()
                         WHERE id = ?"
                    );

                    $update->execute([
                        $name,
                        $email,
                        $userId
                    ]);

                    $_SESSION['user_name'] = $name;
                    $_SESSION['user_email'] = $email;

                    $successMessage = 'Your account details have been updated.';

                    $user['name'] = $name;
                    $user['email'] = $email;
                    $userName = $name;
                }
            }
        }

        // Change account password.
        elseif ($action === 'update_password') {

            $currentPassword = $_POST['current_password'] ?? '';
            $newPassword = $_POST['new_password'] ?? '';
            $confirmPassword = $_POST['confirm_password'] ?? '';

            if (
                $currentPassword === '' ||
                $newPassword === '' ||
                $confirmPassword === ''
            ) {
                $errorMessage = 'Please complete all password fields.';

            } elseif (!password_verify($currentPassword, $user['password'])) {
                $errorMessage = 'Your current password is incorrect.';

            } elseif (strlen($newPassword) < 8) {
                $errorMessage = 'Your new password must contain at least 8 characters.';

            } elseif ($newPassword !== $confirmPassword) {
                $errorMessage = 'Your new passwords do not match.';

            } elseif (password_verify($newPassword, $user['password'])) {
                $errorMessage = 'Your new password must be different from your current password.';

            } else {

                $hashedPassword = password_hash(
                    $newPassword,
                    PASSWORD_DEFAULT
                );

                $update = $pdo->prepare(
                    "UPDATE users
                     SET password = ?, updated_at = NOW()
                     WHERE id = ?"
                );

                $update->execute([
                    $hashedPassword,
                    $userId
                ]);

                $user['password'] = $hashedPassword;

                $successMessage = 'Your password has been changed successfully.';
            }
        }

        // Update fraud detection rules.
        elseif ($action === 'update_rules') {

            $websiteId = (int) ($_POST['website_id'] ?? 0);

            $websiteCheck = $pdo->prepare(
                "SELECT id
                 FROM websites
                 WHERE id = ?
                 AND user_id = ?
                 LIMIT 1"
            );

            $websiteCheck->execute([
                $websiteId,
                $userId
            ]);

            if (!$websiteCheck->fetch()) {
                $errorMessage = 'The selected website could not be found.';

            } else {

                $submittedRules = $_POST['rules'] ?? [];

                if (!is_array($submittedRules)) {
                    $submittedRules = [];
                }

                try {
                    $pdo->beginTransaction();

                    $ruleQuery = $pdo->prepare(
                        "SELECT id
                         FROM fraud_rules
                         WHERE id = ?
                         AND website_id = ?
                         LIMIT 1"
                    );

                    $ruleUpdate = $pdo->prepare(
                        "UPDATE fraud_rules
                         SET threshold_value = ?,
                             risk_points = ?,
                             enabled = ?,
                             updated_at = NOW()
                         WHERE id = ?
                         AND website_id = ?"
                    );

                    foreach ($submittedRules as $ruleId => $values) {

                        if (!is_array($values)) {
                            continue;
                        }

                        $ruleId = (int) $ruleId;

                        $threshold = filter_var(
                            $values['threshold_value'] ?? null,
                            FILTER_VALIDATE_INT
                        );

                        $riskPoints = filter_var(
                            $values['risk_points'] ?? null,
                            FILTER_VALIDATE_INT
                        );

                        $enabled = isset($values['enabled']) ? 1 : 0;

                        if (
                            $threshold === false ||
                            $threshold < 1 ||
                            $threshold > 1000
                        ) {
                            throw new RuntimeException(
                                'Threshold values must be between 1 and 1000.'
                            );
                        }

                        if (
                            $riskPoints === false ||
                            $riskPoints < 1 ||
                            $riskPoints > 100
                        ) {
                            throw new RuntimeException(
                                'Risk scores must be between 1 and 100.'
                            );
                        }

                        $ruleQuery->execute([
                            $ruleId,
                            $websiteId
                        ]);

                        if (!$ruleQuery->fetch()) {
                            throw new RuntimeException(
                                'One of the selected fraud rules is invalid.'
                            );
                        }

                        $ruleUpdate->execute([
                            $threshold,
                            $riskPoints,
                            $enabled,
                            $ruleId,
                            $websiteId
                        ]);
                    }

                    $pdo->commit();

                    $successMessage = 'Fraud detection rules have been updated.';

                } catch (Throwable $e) {

                    if ($pdo->inTransaction()) {
                        $pdo->rollBack();
                    }

                    error_log($e->getMessage());

                    $errorMessage = $e instanceof RuntimeException
                        ? $e->getMessage()
                        : 'Unable to update fraud detection rules. Please try again.';
                }
            }

            $selectedWebsiteId = $websiteId;
        }
    }
}

// Refresh the selected website after a form submission.
$selectedWebsite = null;

foreach ($websites as $website) {
    if ((int) $website['id'] === (int) $selectedWebsiteId) {
        $selectedWebsite = $website;
        break;
    }
}

// Fetch fraud rules for the selected website.
$fraudRules = [];

if ($selectedWebsite) {

    $stmt = $pdo->prepare(
        "SELECT id, rule_name, rule_type, threshold_value,
                risk_points, enabled
         FROM fraud_rules
         WHERE website_id = ?
         ORDER BY id ASC"
    );

    $stmt->execute([$selectedWebsite['id']]);
    $fraudRules = $stmt->fetchAll();
}

$csrfToken = csrf_token();

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Settings | AdPurity</title>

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

        .main-content {
            margin-left: 250px;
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

        .surface {
            background: #FFFFFF;
            border: 1px solid #E8EAED;
            border-radius: 18px;
        }

        .field {
            width: 100%;
            background: #FFFFFF;
            border: 1px solid #DADCE0;
            border-radius: 10px;
            padding: 12px 14px;
            font-size: 13px;
            outline: none;
            transition: 0.2s;
        }

        .field:focus {
            border-color: #635BFF;
            box-shadow: 0 0 0 3px rgba(99, 91, 255, 0.10);
        }

        .primary-button {
            background: #635BFF;
            color: white;
            padding: 12px 19px;
            border-radius: 10px;
            font-size: 13px;
            font-weight: 700;
            transition: 0.2s;
        }

        .primary-button:hover {
            background: #5148E5;
        }

        .secondary-button {
            background: #F1F3F4;
            color: #3C4043;
            padding: 12px 19px;
            border-radius: 10px;
            font-size: 13px;
            font-weight: 600;
        }

        .secondary-button:hover {
            background: #E8EAED;
        }

        .mobile-nav {
            display: none;
        }

        .settings-table {
            width: 100%;
            border-collapse: collapse;
            white-space: nowrap;
        }

        .settings-table th {
            padding: 14px 16px;
            background: #F8FAFD;
            color: #70757A;
            text-align: left;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            font-weight: 700;
        }

        .settings-table td {
            padding: 16px;
            border-top: 1px solid #F0F1F3;
            font-size: 12px;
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

            <a href="reports.php" class="nav-link">
                <span>▥</span> Reports
            </a>

            <a href="settings.php" class="nav-link active">
                <span>⚙</span> Settings
            </a>

        </nav>

        <div class="mx-5 border-t border-gray-200 pt-5">

            <div class="text-xs text-gray-400 mb-3">ACCOUNT</div>

            <div class="flex items-center gap-3 px-2">

                <div class="w-9 h-9 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold">
                    <?= e(strtoupper(substr($userName, 0, 1))) ?>
                </div>

                <div class="min-w-0">
                    <div class="text-sm font-semibold truncate">
                        <?= e($userName) ?>
                    </div>
                    <div class="text-xs text-gray-500">Workspace account</div>
                </div>

            </div>

            <a href="../auth/logout.php" class="block mt-5 px-2 text-sm text-red-600 hover:text-red-700">
                Sign out
            </a>

        </div>

    </aside>

    <!-- Main content -->
    <main class="main-content min-h-screen">

        <!-- Header -->
        <header class="h-20 bg-white border-b border-gray-200 flex items-center justify-between px-5 md:px-9">

            <div>
                <div class="text-lg font-bold text-gray-900">Settings</div>
                <div class="text-xs text-gray-500 mt-1">
                    Manage your account and protection preferences
                </div>
            </div>

            <div class="w-10 h-10 rounded-full bg-indigo-100 text-indigo-700 flex items-center justify-center font-bold">
                <?= e(strtoupper(substr($userName, 0, 1))) ?>
            </div>

        </header>

        <!-- Mobile navigation -->
        <nav class="mobile-nav bg-white border-b border-gray-200 overflow-x-auto py-3 px-3 gap-2">

            <a href="index.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Overview</a>
            <a href="websites.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Websites</a>
            <a href="traffic.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Traffic</a>
            <a href="suspicious.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Suspicious</a>
            <a href="blocked-ips.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Blocked IPs</a>
            <a href="reports.php" class="px-4 py-2 rounded-full text-xs text-gray-600 whitespace-nowrap">Reports</a>
            <a href="settings.php" class="px-4 py-2 rounded-full bg-indigo-100 text-indigo-800 text-xs font-bold whitespace-nowrap">Settings</a>

        </nav>

        <div class="p-5 md:p-9 max-w-7xl mx-auto">

            <div class="mb-7">
                <h1 class="text-2xl font-bold text-gray-900">Account settings</h1>
                <p class="text-sm text-gray-500 mt-2">
                    Manage your personal information, security and website fraud detection rules.
                </p>
            </div>

            <!-- Feedback messages -->
            <?php if ($successMessage): ?>

                <div class="mb-6 rounded-xl border border-green-200 bg-green-50 px-5 py-4 text-sm text-green-700">
                    <div class="font-semibold">Changes saved</div>
                    <div class="mt-1"><?= e($successMessage) ?></div>
                </div>

            <?php endif; ?>

            <?php if ($errorMessage): ?>

                <div class="mb-6 rounded-xl border border-red-200 bg-red-50 px-5 py-4 text-sm text-red-700">
                    <div class="font-semibold">Unable to complete your request</div>
                    <div class="mt-1"><?= e($errorMessage) ?></div>
                </div>

            <?php endif; ?>

            <!-- Account overview -->
            <section class="surface p-6 mb-7">

                <div class="flex flex-col sm:flex-row sm:items-center gap-4">

                    <div class="w-16 h-16 rounded-2xl bg-indigo-100 text-indigo-700 flex items-center justify-center text-2xl font-bold">
                        <?= e(strtoupper(substr($user['name'], 0, 1))) ?>
                    </div>

                    <div class="flex-1 min-w-0">

                        <h2 class="text-lg font-bold text-gray-900">
                            <?= e($user['name']) ?>
                        </h2>

                        <p class="text-sm text-gray-500 mt-1 break-all">
                            <?= e($user['email']) ?>
                        </p>

                        <div class="flex flex-wrap items-center gap-2 mt-3">

                            <span class="px-3 py-1 rounded-full bg-green-50 text-green-700 text-xs font-semibold">
                                Active account
                            </span>

                            <span class="px-3 py-1 rounded-full bg-gray-100 text-gray-600 text-xs font-semibold">
                                <?= count($websites) ?> registered website<?= count($websites) === 1 ? '' : 's' ?>
                            </span>

                        </div>

                    </div>

                </div>

            </section>

            <!-- Account details and password -->
            <div class="grid grid-cols-1 xl:grid-cols-2 gap-6 mb-7">

                <!-- Account details -->
                <section class="surface p-6">

                    <div class="mb-6">
                        <div class="flex items-center gap-3">

                            <div class="w-10 h-10 rounded-xl bg-blue-50 text-blue-700 flex items-center justify-center text-lg">
                                ◉
                            </div>

                            <div>
                                <h2 class="font-bold text-gray-900">Personal information</h2>
                                <p class="text-xs text-gray-500 mt-1">
                                    Update your account details.
                                </p>
                            </div>

                        </div>
                    </div>

                    <form method="POST" class="space-y-5">

                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <input type="hidden" name="action" value="update_profile">

                        <div>
                            <label class="block text-sm font-semibold text-gray-700 mb-2">
                                Full name
                            </label>

                            <input
                                type="text"
                                name="name"
                                value="<?= e($user['name']) ?>"
                                required
                                maxlength="150"
                                class="field"
                                placeholder="Your full name"
                            >
                        </div>

                        <div>
                            <label class="block text-sm font-semibold text-gray-700 mb-2">
                                Email address
                            </label>

                            <input
                                type="email"
                                name="email"
                                value="<?= e($user['email']) ?>"
                                required
                                maxlength="190"
                                class="field"
                                placeholder="you@example.com"
                            >
                        </div>

                        <div class="pt-2">
                            <button type="submit" class="primary-button">
                                Save account details
                            </button>
                        </div>

                    </form>

                </section>

                <!-- Password settings -->
                <section class="surface p-6">

                    <div class="mb-6">
                        <div class="flex items-center gap-3">

                            <div class="w-10 h-10 rounded-xl bg-purple-50 text-purple-700 flex items-center justify-center text-lg">
                                ◈
                            </div>

                            <div>
                                <h2 class="font-bold text-gray-900">Password and security</h2>
                                <p class="text-xs text-gray-500 mt-1">
                                    Keep your account secure.
                                </p>
                            </div>

                        </div>
                    </div>

                    <form method="POST" class="space-y-4">

                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <input type="hidden" name="action" value="update_password">

                        <div>
                            <label class="block text-sm font-semibold text-gray-700 mb-2">
                                Current password
                            </label>

                            <input
                                type="password"
                                name="current_password"
                                required
                                autocomplete="current-password"
                                class="field"
                                placeholder="Enter current password"
                            >
                        </div>

                        <div>
                            <label class="block text-sm font-semibold text-gray-700 mb-2">
                                New password
                            </label>

                            <input
                                type="password"
                                name="new_password"
                                required
                                minlength="8"
                                autocomplete="new-password"
                                class="field"
                                placeholder="At least 8 characters"
                            >
                        </div>

                        <div>
                            <label class="block text-sm font-semibold text-gray-700 mb-2">
                                Confirm new password
                            </label>

                            <input
                                type="password"
                                name="confirm_password"
                                required
                                minlength="8"
                                autocomplete="new-password"
                                class="field"
                                placeholder="Enter new password again"
                            >
                        </div>

                        <div class="pt-2">
                            <button type="submit" class="primary-button">
                                Update password
                            </button>
                        </div>

                    </form>

                </section>

            </div>

            <!-- Fraud detection rules -->
            <section class="surface overflow-hidden">

                <div class="p-6 border-b border-gray-100">

                    <div class="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-5">

                        <div class="flex items-center gap-3">

                            <div class="w-11 h-11 rounded-xl bg-indigo-50 text-indigo-700 flex items-center justify-center text-xl">
                                ⚙
                            </div>

                            <div>
                                <h2 class="font-bold text-gray-900">
                                    Fraud detection rules
                                </h2>

                                <p class="text-xs text-gray-500 mt-1">
                                    Configure how AdPurity evaluates website traffic.
                                </p>
                            </div>

                        </div>

                        <?php if ($websites): ?>

                            <form method="GET" class="w-full lg:w-auto">

                                <label class="block text-xs font-semibold text-gray-600 mb-2">
                                    Select website
                                </label>

                                <select
                                    name="website"
                                    onchange="this.form.submit()"
                                    class="field lg:min-w-72"
                                >

                                    <?php foreach ($websites as $website): ?>

                                        <option
                                            value="<?= (int) $website['id'] ?>"
                                            <?= ((int) $selectedWebsiteId === (int) $website['id']) ? 'selected' : '' ?>
                                        >
                                            <?= e($website['name']) ?> (<?= e($website['domain']) ?>)
                                        </option>

                                    <?php endforeach; ?>

                                </select>

                            </form>

                        <?php endif; ?>

                    </div>

                </div>

                <?php if (!$websites): ?>

                    <div class="p-10 text-center">

                        <div class="w-14 h-14 rounded-2xl bg-indigo-50 text-indigo-600 flex items-center justify-center mx-auto text-2xl mb-4">
                            ▤
                        </div>

                        <h3 class="font-bold text-gray-900">
                            No websites registered
                        </h3>

                        <p class="text-sm text-gray-500 mt-2 max-w-md mx-auto">
                            Register a website before configuring its fraud detection rules.
                        </p>

                        <a href="websites.php" class="inline-block mt-5 primary-button">
                            Add a website
                        </a>

                    </div>

                <?php elseif (!$fraudRules): ?>

                    <div class="p-8">

                        <div class="rounded-xl bg-amber-50 border border-amber-200 p-5 text-sm text-amber-800">
                            No fraud detection rules were found for this website.
                        </div>

                    </div>

                <?php else: ?>

                    <form method="POST">

                        <input type="hidden" name="csrf_token" value="<?= e($csrfToken) ?>">
                        <input type="hidden" name="action" value="update_rules">
                        <input type="hidden" name="website_id" value="<?= (int) $selectedWebsite['id'] ?>">

                        <div class="p-6 bg-gray-50 border-b border-gray-100">

                            <div class="font-semibold text-sm text-gray-900">
                                <?= e($selectedWebsite['name']) ?>
                            </div>

                            <div class="text-xs text-gray-500 mt-1">
                                <?= e($selectedWebsite['domain']) ?>
                            </div>

                        </div>

                        <div class="overflow-x-auto">

                            <table class="settings-table">

                                <thead>
                                    <tr>
                                        <th>Detection rule</th>
                                        <th>Threshold</th>
                                        <th>Risk points</th>
                                        <th>Status</th>
                                    </tr>
                                </thead>

                                <tbody>

                                    <?php foreach ($fraudRules as $rule): ?>

                                        <tr>

                                            <td>
                                                <div class="font-semibold text-gray-900">
                                                    <?= e(ucwords(str_replace('_', ' ', $rule['rule_name']))) ?>
                                                </div>

                                                <div class="text-xs text-gray-400 mt-1">
                                                    <?= e($rule['rule_type']) ?>
                                                </div>
                                            </td>

                                            <td>

                                                <input
                                                    type="number"
                                                    name="rules[<?= (int) $rule['id'] ?>][threshold_value]"
                                                    value="<?= (int) $rule['threshold_value'] ?>"
                                                    min="1"
                                                    max="1000"
                                                    required
                                                    class="field"
                                                    style="width: 100px;"
                                                >

                                            </td>

                                            <td>

                                                <input
                                                    type="number"
                                                    name="rules[<?= (int) $rule['id'] ?>][risk_points]"
                                                    value="<?= (int) $rule['risk_points'] ?>"
                                                    min="1"
                                                    max="100"
                                                    required
                                                    class="field"
                                                    style="width: 100px;"
                                                >

                                            </td>

                                            <td>

                                                <label class="inline-flex items-center gap-3 cursor-pointer">

                                                    <input
                                                        type="checkbox"
                                                        name="rules[<?= (int) $rule['id'] ?>][enabled]"
                                                        value="1"
                                                        <?= $rule['enabled'] ? 'checked' : '' ?>
                                                        class="w-4 h-4 accent-indigo-600"
                                                    >

                                                    <span class="text-xs font-semibold <?= $rule['enabled'] ? 'text-green-700' : 'text-gray-500' ?>">
                                                        <?= $rule['enabled'] ? 'Enabled' : 'Disabled' ?>
                                                    </span>

                                                </label>

                                            </td>

                                        </tr>

                                    <?php endforeach; ?>

                                </tbody>

                            </table>

                        </div>

                        <div class="p-6 border-t border-gray-100 flex flex-col md:flex-row md:items-center md:justify-between gap-4">

                            <p class="text-xs text-gray-500 leading-relaxed max-w-xl">
                                Thresholds determine when a rule is triggered. Risk points contribute to the overall fraud score. Disabled rules are excluded from detection.
                            </p>

                            <button type="submit" class="primary-button whitespace-nowrap">
                                Save fraud detection rules
                            </button>

                        </div>

                    </form>

                <?php endif; ?>

            </section>

            <div class="text-center text-xs text-gray-400 mt-10 pb-5">
                AdPurity. Protect your advertising investment.
            </div>

        </div>

    </main>

</div>

</body>
</html>
