<?php
declare(strict_types=1);

/*
 * Install as ITFlow /agent/mcp_oauth.php (additive file, no core replacement).
 * Requires the reviewed ITFlow 26.12-era agent-session and user-bound API schema.
 * Native login, MFA, CSRF and API keys remain ITFlow's responsibility.
 */

function mcpBridgeFail(int $status, string $message = 'Authorization unavailable.'): never {
    http_response_code($status);
    header('Content-Type: text/plain; charset=utf-8');
    echo $message;
    exit;
}
function mcpBridgeB64(string $raw): string {
    return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
}
function mcpBridgeDecode(string $value): string {
    if (!preg_match('/^[A-Za-z0-9_-]+$/D', $value)) {
        throw new RuntimeException('Invalid base64url');
    }
    $raw = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
    if ($raw === false || mcpBridgeB64($raw) !== $value) {
        throw new RuntimeException('Invalid base64url');
    }
    return $raw;
}
function mcpBridgeVerify(string $jwt, array $cfg, string $purpose): array {
    if (strlen($jwt) > 8192 || substr_count($jwt, '.') !== 2) {
        throw new RuntimeException('Invalid assertion');
    }
    [$h, $p, $s] = explode('.', $jwt);
    $header = json_decode(mcpBridgeDecode($h), true, 8, JSON_THROW_ON_ERROR);
    if (($header['alg'] ?? '') !== 'HS256' ||
        !hash_equals(mcpBridgeB64(hash_hmac('sha256', "$h.$p", $cfg['secret'], true)), $s)) {
        throw new RuntimeException('Invalid signature');
    }
    $claims = json_decode(mcpBridgeDecode($p), true, 12, JSON_THROW_ON_ERROR);
    $now = time();
    if (($claims['iss'] ?? '') !== $cfg['issuer'] ||
        ($claims['aud'] ?? '') !== $cfg['itflow_origin'] ||
        ($claims['purpose'] ?? '') !== $purpose ||
        !is_int($claims['iat'] ?? null) || !is_int($claims['exp'] ?? null) ||
        $claims['iat'] > $now + 5 || $claims['exp'] <= $now ||
        $claims['exp'] - $claims['iat'] > ($purpose === 'authorize' ? 600 : 45)) {
        throw new RuntimeException('Invalid claims');
    }
    return $claims;
}
function mcpBridgeSign(array $claims, array $cfg): string {
    $header = mcpBridgeB64('{"alg":"HS256","typ":"JWT"}');
    $payload = mcpBridgeB64(json_encode(array_merge([
        'iss' => $cfg['itflow_origin'], 'aud' => $cfg['issuer'],
        'iat' => time(), 'exp' => time() + 45, 'purpose' => 'consent'
    ], $claims), JSON_THROW_ON_ERROR));
    return "$header.$payload." . mcpBridgeB64(hash_hmac('sha256', "$header.$payload", $cfg['secret'], true));
}
function mcpBridgeEpoch(string $id, string $stamp, int $forceMfa, string $mfaToken, array $cfg): string {
    // Changes to the password or MFA enrollment/policy invalidate existing grants.
    // The MFA secret itself is never returned or logged.
    $mfaDigest = hash_hmac('sha256', $mfaToken, $cfg['secret']);
    return hash_hmac('sha256', "epoch:$id:$stamp:$forceMfa:$mfaDigest", $cfg['secret']);
}

header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; form-action 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'");

// Configuration lives outside the document root and is never served to browsers.
try {
    $path = getenv('ITFLOW_MCP_BRIDGE_CONFIG') ?: '/etc/itflow-mcp/bridge.json';
    $resolved = realpath($path);
    $root = realpath(__DIR__ . '/..');
    if (!$resolved || !$root || str_starts_with($resolved, $root . DIRECTORY_SEPARATOR)
        || $resolved === $root || !is_file($resolved) || (fileperms($resolved) & 0027) || is_writable($resolved)) {
        throw new RuntimeException('Invalid bridge configuration');
    }
    $raw = file_get_contents($resolved, false, null, 0, 4097);
    if ($raw === false || strlen($raw) > 4096) {
        throw new RuntimeException('Invalid bridge configuration');
    }
    $cfg = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
    foreach (['issuer', 'itflow_origin'] as $name) {
        $url = parse_url($cfg[$name] ?? '');
        if (($url['scheme'] ?? '') !== 'https' || empty($url['host'])
            || isset($url['path']) || isset($url['query']) || isset($url['fragment'])
            || isset($url['user']) || isset($url['pass'])) {
            throw new RuntimeException('Invalid origin');
        }
    }
    if (!preg_match('/^[A-Za-z0-9_-]{43}$/D', $cfg['secret'] ?? '')
        || !preg_match('/^[A-Za-z0-9._-]{8,128}$/D', $cfg['client_id'] ?? '')) {
        throw new RuntimeException('Invalid bridge secret or client');
    }
    $origin = parse_url($cfg['itflow_origin']);
    $expectedHost = strtolower($origin['host'] . (isset($origin['port']) ? ':' . $origin['port'] : ''));
    $host = strtolower($_SERVER['HTTP_HOST'] ?? '');
    if ($host !== $expectedHost && $host !== $expectedHost . ':443') {
        mcpBridgeFail(421);
    }
} catch (Throwable $e) {
    mcpBridgeFail(503);
}

$method = $_SERVER['REQUEST_METHOD'] ?? '';
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
$isIdentity = $method === 'POST' && str_starts_with($auth, 'Bearer ');
if ($isIdentity) {
    // Signed server-to-server identity check. Never accepts browser credentials.
    try {
        $claims = mcpBridgeVerify(substr($auth, 7), $cfg, 'identity');
        $id = $claims['sub'] ?? '';
        $key = $_SERVER['HTTP_X_API_KEY'] ?? '';
        if (!is_string($id) || !preg_match('/^[1-9][0-9]{0,9}$/D', $id)
            || !preg_match('/^[A-Za-z0-9_-]{32,128}$/D', $key)) {
            mcpBridgeFail(403);
        }
        require_once __DIR__ . '/../config.php';
        require_once __DIR__ . '/../functions.php';
        require_once __DIR__ . '/../includes/inc_set_timezone.php';
        managedRequestGuard('api');
        // Read-only verification within ITFlow. The normal v1 API performs its
        // own RBAC on every subsequent tool call. No key creation or DB writes.
        if (!function_exists('serviceAccountsReady') || !function_exists('userSessionStamp')) {
            mcpBridgeFail(503);
        }
        $serviceCondition = serviceAccountsReady() ? ' AND u.user_service_account = 0' : '';
        $stmt = $mysqli->prepare("SELECT u.user_id, u.user_password, u.user_token, COALESCE(us.user_config_force_mfa, 0) AS force_mfa
            FROM api_keys k JOIN users u ON u.user_id = k.api_key_user_id
            JOIN user_roles r ON r.role_id = u.user_role_id
            LEFT JOIN user_settings us ON us.user_id = u.user_id
            WHERE BINARY k.api_key_secret = BINARY ? AND k.api_key_expire > NOW()
            AND u.user_id = ? AND u.user_type = 1 AND u.user_status = 1
            AND u.user_archived_at IS NULL AND r.role_type = 1
            AND r.role_archived_at IS NULL" . $serviceCondition . " LIMIT 2");
        $agentId = (int) $id;
        $stmt->bind_param('si', $key, $agentId);
        $stmt->execute();
        $result = $stmt->get_result();
        if ($result->num_rows !== 1) {
            mcpBridgeFail(403);
        }
        $row = $result->fetch_assoc();
        $epoch = mcpBridgeEpoch($id, userSessionStamp($row['user_password']), (int) $row['force_mfa'], (string) ($row['user_token'] ?? ''), $cfg);
        $stmt->close();
        header('Content-Type: application/json');
        echo json_encode(['subject' => $id, 'epoch' => $epoch], JSON_THROW_ON_ERROR);
        exit;
    } catch (Throwable $e) {
        // Do not log the JWT, API key, query body or exception context.
        mcpBridgeFail(403);
    }
}

if ($method !== 'GET' && $method !== 'POST') {
    mcpBridgeFail(405);
}
try {
    $request = $method === 'GET' ? ($_GET['request'] ?? '') : ($_POST['request'] ?? '');
    if (!is_string($request)) {
        throw new RuntimeException('Invalid request');
    }
    $claims = mcpBridgeVerify($request, $cfg, 'authorize');
    $tx = $claims['tx'] ?? '';
    $scopes = $claims['scopes'] ?? [];
    if (!is_string($tx) || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $tx)
        || !is_array($scopes) || !in_array('itflow.read', $scopes, true)
        || array_diff($scopes, ['itflow.read', 'itflow.write'])
        || ($claims['resource'] ?? '') !== $cfg['issuer'] . '/mcp'
        || ($claims['client_id'] ?? '') !== $cfg['client_id']) {
        throw new RuntimeException('Invalid request');
    }
} catch (Throwable $e) {
    mcpBridgeFail(400, 'This connection request is invalid or expired. Start again from your MCP client.');
}

// Reuse ITFlow's actual agent login, session/password checks and MFA guard.
// This path is under /agent so native login's last_visited handling accepts it.
require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../functions.php';
require_once __DIR__ . '/../includes/check_login.php';
if (empty($_SESSION['logged']) || empty($session_user_id)
    || !is_string($_SESSION['user_session_stamp'] ?? null)
    || !preg_match('/^[a-f0-9]{64}$/D', $_SESSION['user_session_stamp'])) {
    mcpBridgeFail(403);
}
$subject = (string) $session_user_id;
$epoch = mcpBridgeEpoch($subject, $_SESSION['user_session_stamp'], (int) $session_user_config_force_mfa, (string) $session_token, $cfg);

if ($method === 'POST') {
    // ITFlow's session-bound CSRF token, never an authorization GET.
    $csrf = $_POST['csrf_token'] ?? '';
    $decision = $_POST['decision'] ?? '';
    if (!is_string($csrf) || $csrf === '' || !hash_equals((string) ($_SESSION['csrf_token'] ?? ''), $csrf)
        || !in_array($decision, ['allow', 'deny'], true)) {
        mcpBridgeFail(403);
    }
    // The form must have been displayed to the same authenticated agent for
    // this transaction. Do not allow a blind cross-site consent POST.
    $shown = $_SESSION['mcp_oauth_consent'][$tx] ?? null;
    unset($_SESSION['mcp_oauth_consent'][$tx]);
    if (!is_array($shown) || $shown['subject'] !== $subject
        || $shown['epoch'] !== $epoch || $shown['request'] !== hash('sha256', $request)
        || $shown['expires'] <= time()) {
        mcpBridgeFail(403);
    }
    session_write_close();
    try {
        $assertion = mcpBridgeSign(['tx' => $tx, 'sub' => $subject,
                                   'epoch' => $epoch, 'decision' => $decision], $cfg);
        $curl = curl_init($cfg['issuer'] . '/native/complete');
        if (!$curl) {
            throw new RuntimeException('Callback unavailable');
        }
        curl_setopt_array($curl, [
            CURLOPT_POST => true,
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
            CURLOPT_POSTFIELDS => json_encode(['assertion' => $assertion], JSON_THROW_ON_ERROR),
            CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ]);
        $reply = curl_exec($curl);
        $status = curl_getinfo($curl, CURLINFO_HTTP_CODE);
        curl_close($curl);
        if ($status !== 200 || !is_string($reply) || strlen($reply) > 4096) {
            throw new RuntimeException('Callback unavailable');
        }
        $proof = json_decode($reply, true, 8, JSON_THROW_ON_ERROR)['proof'] ?? '';
        if (!is_string($proof) || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $proof)) {
            throw new RuntimeException('Invalid callback proof');
        }
        // The browser must also possess the original MCP transaction cookie.
        // This short-lived one-time proof is not an access or refresh token.
        header('Location: ' . $cfg['issuer'] . '/native/finish?' . http_build_query(['tx' => $tx, 'proof' => $proof]), true, 303);
        exit;
    } catch (Throwable $e) {
        mcpBridgeFail(503, 'The connection could not be completed. Start again from your MCP client.');
    }
}

if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
    mcpBridgeFail(403);
}
$_SESSION['mcp_oauth_consent'] = array_filter($_SESSION['mcp_oauth_consent'] ?? [],
    static fn($v) => is_array($v) && ($v['expires'] ?? 0) > time());
if (count($_SESSION['mcp_oauth_consent']) >= 10) {
    mcpBridgeFail(429, 'Too many pending connection requests.');
}
$_SESSION['mcp_oauth_consent'][$tx] = [
    'subject' => $subject, 'epoch' => $epoch, 'request' => hash('sha256', $request), 'expires' => $claims['exp']
];
$escape = static fn($v) => htmlspecialchars((string) $v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
header('Content-Type: text/html; charset=utf-8');
?>
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize ITFlow connection</title>
<style>
:root{color-scheme:light dark;font-family:system-ui,sans-serif}body{margin:0;padding:24px;background:Canvas;color:CanvasText}
main{max-width:520px;margin:32px auto;border:1px solid GrayText;border-radius:12px;padding:24px}
h1{font-size:1.5rem}p,li{line-height:1.5}button{font:inherit;padding:10px 18px;border:1px solid GrayText;border-radius:6px;cursor:pointer}
.allow{background:#1558b0;color:#fff;border-color:#1558b0}button:focus-visible{outline:3px solid #5599ff;outline-offset:3px}
.actions{display:flex;justify-content:flex-end;gap:12px;flex-wrap:wrap;margin-top:24px}
</style></head>
<body><main>
<h1>Authorize ITFlow connection</h1>
<p>Signed in as <strong><?= $escape(html_entity_decode($session_name, ENT_QUOTES | ENT_HTML5, 'UTF-8')) ?></strong>.</p>
<p>The registered MCP client requests access to ITFlow at <strong><?= $escape($cfg['itflow_origin']) ?></strong>.</p>
<ul><li>Read ITFlow records allowed by your existing role and client permissions.</li>
<?php if (in_array('itflow.write', $scopes, true)): ?>
<li>Modify records through permitted MCP tools using your existing permissions.</li>
<?php endif; ?></ul>
<p>The connection can remain active for up to seven days. Revoke it from the MCP client or have an administrator remove its API key. ITFlow passwords and MFA codes are never shared.</p>
<form method="post" action="/agent/mcp_oauth.php">
<input type="hidden" name="request" value="<?= $escape($request) ?>">
<input type="hidden" name="csrf_token" value="<?= $escape($_SESSION['csrf_token']) ?>">
<div class="actions"><button type="submit" name="decision" value="deny">Deny</button>
<button class="allow" type="submit" name="decision" value="allow">Authorize</button></div>
</form>
</main></body></html>
