
<?php

require_once __DIR__ . '/../includes/database.php';
require_once __DIR__ . '/../includes/functions.php';
require_once __DIR__ . '/../includes/fraud-detection.php';

header('Content-Type: application/json; charset=utf-8');

function api_response(int $status, array $data): void
{
    http_response_code($status);
    echo json_encode($data);
    exit;
}

function normalize_host(?string $host): string
{
    $host = strtolower(trim((string) $host));
    return preg_replace('/^www\./', '', $host);
}

function get_request_host(): ?string
{
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';

    if ($origin) {
        return parse_url($origin, PHP_URL_HOST) ?: null;
    }

    $referer = $_SERVER['HTTP_REFERER'] ?? '';

    if ($referer) {
        return parse_url($referer, PHP_URL_HOST) ?: null;
    }

    return null;
}

// Read the request body.
$rawInput = file_get_contents('php://input');
$data = json_decode($rawInput, true);

// Handle browser preflight requests.
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {

    $requestHost = get_request_host();

    if (!$requestHost) {
        api_response(403, ['error' => 'Origin not allowed.']);
    }

    $stmt = $pdo->query(
        "SELECT domain FROM websites WHERE status = 'active'"
    );

    $allowed = false;

    foreach ($stmt->fetchAll() as $website) {
        if (
            normalize_host($website['domain']) ===
            normalize_host($requestHost)
        ) {
            $allowed = true;
            break;
        }
    }

    if (!$allowed) {
        api_response(403, ['error' => 'Origin not allowed.']);
    }

    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type');
    header('Access-Control-Max-Age: 86400');

    http_response_code(204);
    exit;
}

// Accept only POST requests.
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    api_response(405, ['error' => 'Method not allowed.']);
}

$contentLength = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);

if ($contentLength > 16384) {
    api_response(413, ['error' => 'Request too large.']);
}

if (!is_array($data)) {
    api_response(400, ['error' => 'Invalid request data.']);
}

// Validate tracking key.
$trackingKey = $data['tracking_key'] ?? '';

if (
    !is_string($trackingKey) ||
    !preg_match('/^[a-f0-9]{48}$/', $trackingKey)
) {
    api_response(400, ['error' => 'Invalid tracking key.']);
}

// Validate event.
$event = $data['event'] ?? '';

if (!in_array($event, ['pageview', 'engagement'], true)) {
    api_response(400, ['error' => 'Unsupported tracking event.']);
}

// Validate visitor ID.
$visitorId = $data['visitor_id'] ?? '';

if (
    !is_string($visitorId) ||
    !preg_match(
        '/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i',
        $visitorId
    )
) {
    api_response(400, ['error' => 'Invalid visitor ID.']);
}

// Find the registered website.
$stmt = $pdo->prepare(
    "SELECT id, domain
     FROM websites
     WHERE tracking_key = ?
     AND status = 'active'
     LIMIT 1"
);

$stmt->execute([$trackingKey]);

$website = $stmt->fetch();

if (!$website) {
    api_response(404, ['error' => 'Website not found or inactive.']);
}

// Verify the request origin and page URL.
$requestHost = get_request_host();
$pageUrl = $data['page_url'] ?? '';

if (
    !$requestHost ||
    !is_string($pageUrl) ||
    strlen($pageUrl) > 2000
) {
    api_response(400, ['error' => 'Invalid website information.']);
}

$pageHost = parse_url($pageUrl, PHP_URL_HOST);

$pageScheme = strtolower(
    parse_url($pageUrl, PHP_URL_SCHEME) ?? ''
);

if (!$pageHost || !in_array($pageScheme, ['http', 'https'], true)) {
    api_response(400, ['error' => 'Invalid page URL.']);
}

$registeredHost = normalize_host($website['domain']);

if (
    normalize_host($requestHost) !== $registeredHost ||
    normalize_host($pageHost) !== $registeredHost
) {
    api_response(403, ['error' => 'Unregistered domain.']);
}

// Allow requests from the verified website.
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';

if ($origin) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Vary: Origin');
}

// Identify the visitor IP.
$ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

if (!$ipAddress || !filter_var($ipAddress, FILTER_VALIDATE_IP)) {
    api_response(400, ['error' => 'Unable to identify visitor.']);
}

// Hash the IP address using the current tracking key method.
$ipHash = hash_hmac('sha256', $ipAddress, $trackingKey);

try {

    // Check whether this IP is actively blocked for this website.
    $blockCheck = $pdo->prepare(
        "SELECT id, reason, blocked_until
         FROM blocked_ips
         WHERE website_id = ?
         AND ip_hash = ?
         AND status = 'active'
         AND (
             blocked_until IS NULL
             OR blocked_until > NOW()
         )
         ORDER BY id DESC
         LIMIT 1"
    );

    $blockCheck->execute([
        $website['id'],
        $ipHash
    ]);

    $blockedIp = $blockCheck->fetch();

    // Stop processing tracking events from blocked IP addresses.
    if ($blockedIp) {

        api_response(200, [
            'success' => true,
            'blocked' => true,
            'message' => 'Tracking event ignored because this IP address is blocked.'
        ]);

    }

    // Browser information.
    $userAgent = substr(
        $_SERVER['HTTP_USER_AGENT'] ?? '',
        0,
        500
    );

    $deviceType = 'desktop';

    if (preg_match('/tablet|ipad/i', $userAgent)) {
        $deviceType = 'tablet';
    } elseif (preg_match('/mobile|android|iphone/i', $userAgent)) {
        $deviceType = 'mobile';
    }

    $browser = 'Other';

    if (stripos($userAgent, 'Edg/') !== false) {
        $browser = 'Edge';
    } elseif (stripos($userAgent, 'Chrome/') !== false) {
        $browser = 'Chrome';
    } elseif (stripos($userAgent, 'Firefox/') !== false) {
        $browser = 'Firefox';
    } elseif (stripos($userAgent, 'Safari/') !== false) {
        $browser = 'Safari';
    }

    $operatingSystem = 'Other';

    if (stripos($userAgent, 'Windows') !== false) {
        $operatingSystem = 'Windows';
    } elseif (stripos($userAgent, 'Android') !== false) {
        $operatingSystem = 'Android';
    } elseif (
        stripos($userAgent, 'iPhone') !== false ||
        stripos($userAgent, 'iPad') !== false
    ) {
        $operatingSystem = 'iOS';
    } elseif (stripos($userAgent, 'Mac OS') !== false) {
        $operatingSystem = 'macOS';
    } elseif (stripos($userAgent, 'Linux') !== false) {
        $operatingSystem = 'Linux';
    }

    // Validate referrer.
    $referrer = $data['referrer'] ?? null;

    if (!is_string($referrer) || strlen($referrer) > 2000) {
        $referrer = null;
    }

    // Extract advertising click IDs.
    $clickIds = $data['click_ids'] ?? [];

    if (!is_array($clickIds)) {
        $clickIds = [];
    }

    $clickId = null;

    foreach (['gclid', 'gbraid', 'wbraid', 'fbclid', 'msclkid'] as $key) {

        $value = $clickIds[$key] ?? null;

        if (is_string($value) && $value !== '') {
            $clickId = substr($value, 0, 255);
            break;
        }
    }

    // Extract campaign ID.
    $queryString = parse_url($pageUrl, PHP_URL_QUERY) ?? '';

    parse_str($queryString, $urlParams);

    $campaignId = $urlParams['utm_campaign'] ?? null;

    if (!is_string($campaignId) || $campaignId === '') {
        $campaignId = null;
    } else {
        $campaignId = substr($campaignId, 0, 190);
    }

    if ($event === 'pageview') {

        // Record the page visit.
        $stmt = $pdo->prepare(
            "INSERT INTO tracked_clicks (
                website_id,
                visitor_id,
                ip_hash,
                user_agent,
                device_type,
                browser,
                operating_system,
                landing_page,
                referrer,
                campaign_id,
                click_id,
                risk_score,
                traffic_status
            ) VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending'
            )"
        );

        $stmt->execute([
            $website['id'],
            $visitorId,
            $ipHash,
            $userAgent,
            $deviceType,
            $browser,
            $operatingSystem,
            $pageUrl,
            $referrer,
            $campaignId,
            $clickId
        ]);

        // Get the newly created click ID.
        $newClickId = (int) $pdo->lastInsertId();

        // Analyse the new visit.
        $analysis = adpurity_analyze_click(
            $pdo,
            $newClickId
        );

    } else {

        // Record engagement duration.
        $duration = (int) ($data['duration_seconds'] ?? 0);

        $duration = max(0, min($duration, 86400));

        $stmt = $pdo->prepare(
            "UPDATE tracked_clicks
             SET engagement_seconds = GREATEST(
                 engagement_seconds,
                 ?
             )
             WHERE website_id = ?
             AND visitor_id = ?
             AND ip_hash = ?
             AND landing_page = ?
             AND created_at >= DATE_SUB(NOW(), INTERVAL 30 MINUTE)
             ORDER BY id DESC
             LIMIT 1"
        );

        $stmt->execute([
            $duration,
            $website['id'],
            $visitorId,
            $ipHash,
            $pageUrl
        ]);

        // Find the visit that received the engagement update.
        $findClick = $pdo->prepare(
            "SELECT id
             FROM tracked_clicks
             WHERE website_id = ?
             AND visitor_id = ?
             AND ip_hash = ?
             AND landing_page = ?
             AND created_at >= DATE_SUB(NOW(), INTERVAL 30 MINUTE)
             ORDER BY id DESC
             LIMIT 1"
        );

        $findClick->execute([
            $website['id'],
            $visitorId,
            $ipHash,
            $pageUrl
        ]);

        $trackedClickId = $findClick->fetchColumn();

        // Reanalyse the visit after engagement is recorded.
        if ($trackedClickId) {

            $analysis = adpurity_analyze_click(
                $pdo,
                (int) $trackedClickId
            );

        } else {

            $analysis = null;

        }

    }

    api_response(200, [
        'success' => true,
        'blocked' => false,
        'message' => 'Tracking event received.',
        'analysis' => $analysis
    ]);

} catch (Throwable $e) {

    error_log('AdPurity tracking error: ' . $e->getMessage());

    api_response(500, [
        'error' => 'Unable to process tracking event.'
    ]);

}
