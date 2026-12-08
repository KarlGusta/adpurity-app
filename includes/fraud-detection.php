
<?php

/**
 * AdPurity Fraud Detection Engine
 *
 * Analyses a tracked click, records fraud signals,
 * calculates a risk score and updates traffic status.
 */

function adpurity_analyze_click(PDO $pdo, int $clickId): array
{
    // Load the tracked click.
    $stmt = $pdo->prepare(
        "SELECT *
         FROM tracked_clicks
         WHERE id = ?
         LIMIT 1"
    );

    $stmt->execute([$clickId]);

    $click = $stmt->fetch();

    if (!$click) {
        return [
            'success' => false,
            'message' => 'Tracked click not found.'
        ];
    }

    $websiteId = (int) $click['website_id'];

    // Default detection rules.
    $rules = [
        'repeat_ip' => [
            'threshold' => 5,
            'risk_points' => 25,
            'enabled' => true
        ],

        'rapid_clicks' => [
            'threshold' => 4,
            'risk_points' => 30,
            'enabled' => true
        ],

        'bot_user_agent' => [
            'threshold' => 1,
            'risk_points' => 40,
            'enabled' => true
        ],

        'short_engagement' => [
            'threshold' => 2,
            'risk_points' => 15,
            'enabled' => true
        ]
    ];

    // Load website-specific settings.
    $stmt = $pdo->prepare(
        "SELECT rule_type, threshold_value, risk_points, enabled
         FROM fraud_rules
         WHERE website_id = ?"
    );

    $stmt->execute([$websiteId]);

    foreach ($stmt->fetchAll() as $customRule) {

        $type = $customRule['rule_type'];

        if (!isset($rules[$type])) {
            continue;
        }

        $rules[$type] = [
            'threshold' => (int) $customRule['threshold_value'],
            'risk_points' => (int) $customRule['risk_points'],
            'enabled' => (bool) $customRule['enabled']
        ];
    }

    $detectedSignals = [];

    // Helper to record a signal only once per click.
    $addSignal = function (
        string $type,
        string $severity,
        string $description,
        int $points
    ) use ($pdo, $clickId, &$detectedSignals) {

        $check = $pdo->prepare(
            "SELECT id
             FROM fraud_signals
             WHERE click_id = ?
             AND signal_type = ?
             LIMIT 1"
        );

        $check->execute([$clickId, $type]);

        if ($check->fetch()) {
            return;
        }

        $insert = $pdo->prepare(
            "INSERT INTO fraud_signals (
                click_id,
                signal_type,
                severity,
                description,
                score_contribution
            ) VALUES (?, ?, ?, ?, ?)"
        );

        $insert->execute([
            $clickId,
            $type,
            $severity,
            $description,
            $points
        ]);

        $detectedSignals[] = [
            'type' => $type,
            'severity' => $severity,
            'description' => $description,
            'points' => $points
        ];
    };

    // 1. Detect repeated activity from the same IP.
    if (
        $rules['repeat_ip']['enabled'] &&
        !empty($click['ip_hash'])
    ) {

        $stmt = $pdo->prepare(
            "SELECT COUNT(*)
             FROM tracked_clicks
             WHERE website_id = ?
             AND ip_hash = ?
             AND created_at >= DATE_SUB(NOW(), INTERVAL 10 MINUTE)"
        );

        $stmt->execute([
            $websiteId,
            $click['ip_hash']
        ]);

        $count = (int) $stmt->fetchColumn();

        if ($count >= $rules['repeat_ip']['threshold']) {

            $addSignal(
                'repeat_ip',
                'high',
                'Repeated visits detected from the same IP address within 10 minutes.',
                $rules['repeat_ip']['risk_points']
            );
        }
    }

    // 2. Detect unusually rapid visits.
    if (
        $rules['rapid_clicks']['enabled'] &&
        !empty($click['visitor_id'])
    ) {

        $stmt = $pdo->prepare(
            "SELECT COUNT(*)
             FROM tracked_clicks
             WHERE website_id = ?
             AND visitor_id = ?
             AND created_at >= DATE_SUB(NOW(), INTERVAL 60 SECOND)"
        );

        $stmt->execute([
            $websiteId,
            $click['visitor_id']
        ]);

        $count = (int) $stmt->fetchColumn();

        if ($count >= $rules['rapid_clicks']['threshold']) {

            $addSignal(
                'rapid_clicks',
                'high',
                'Unusually frequent visits detected from the same browser session.',
                $rules['rapid_clicks']['risk_points']
            );
        }
    }

    // 3. Detect suspicious automated user agents.
    if (
        $rules['bot_user_agent']['enabled'] &&
        !empty($click['user_agent'])
    ) {

        $botPatterns = [
            '/bot/i',
            '/crawler/i',
            '/spider/i',
            '/headless/i',
            '/phantomjs/i',
            '/selenium/i',
            '/playwright/i',
            '/puppeteer/i',
            '/python-requests/i',
            '/curl\//i',
            '/wget\//i',
            '/scrapy/i'
        ];

        foreach ($botPatterns as $pattern) {

            if (preg_match($pattern, $click['user_agent'])) {

                $addSignal(
                    'bot_user_agent',
                    'high',
                    'The visitor user agent matches a known automated browser or crawler pattern.',
                    $rules['bot_user_agent']['risk_points']
                );

                break;
            }
        }
    }

    // 4. Detect extremely short engagement.
    $engagement = (int) ($click['engagement_seconds'] ?? 0);

    if (
        $rules['short_engagement']['enabled'] &&
        $engagement > 0 &&
        $engagement <= $rules['short_engagement']['threshold']
    ) {

        $addSignal(
            'short_engagement',
            'medium',
            'The visitor left the page after an unusually short engagement period.',
            $rules['short_engagement']['risk_points']
        );
    }

    /*
     * Calculate risk using only signals whose rules
     * are currently enabled.
     *
     * This prevents disabled rules from contributing
     * to the risk score.
     */

    $enabledTypes = [];

    foreach ($rules as $type => $rule) {

        if ($rule['enabled']) {
            $enabledTypes[] = $type;
        }
    }

    $riskScore = 0;

    if (!empty($enabledTypes)) {

        $placeholders = implode(
            ',',
            array_fill(0, count($enabledTypes), '?')
        );

        $sql = "
            SELECT COALESCE(SUM(score_contribution), 0)
            FROM fraud_signals
            WHERE click_id = ?
            AND signal_type IN ($placeholders)
        ";

        $stmt = $pdo->prepare($sql);

        $stmt->execute(
            array_merge(
                [$clickId],
                $enabledTypes
            )
        );

        $riskScore = (int) $stmt->fetchColumn();
    }

    $riskScore = min(100, max(0, $riskScore));

    // Classify traffic.
    if ($riskScore >= 75) {

        $trafficStatus = 'invalid';

    } elseif ($riskScore >= 40) {

        $trafficStatus = 'suspicious';

    } else {

        $trafficStatus = 'clean';
    }

    // Update the tracked click.
    $stmt = $pdo->prepare(
        "UPDATE tracked_clicks
         SET risk_score = ?,
             traffic_status = ?
         WHERE id = ?"
    );

    $stmt->execute([
        $riskScore,
        $trafficStatus,
        $clickId
    ]);

    return [
        'success' => true,
        'click_id' => $clickId,
        'risk_score' => $riskScore,
        'traffic_status' => $trafficStatus,
        'signals' => $detectedSignals
    ];
}
