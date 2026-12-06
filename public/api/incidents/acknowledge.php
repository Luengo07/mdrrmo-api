<?php
declare(strict_types=1);

/**
 * Acknowledge an incident from the private MDRRMO Command Center.
 * POST /api/incidents/acknowledge.php
 * Body: {"incident_id": 123}
 * Requires Authorization: Bearer <INCIDENT_READ_TOKEN>
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

function respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function requestHeader(string $name): ?string
{
    $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
    if (isset($_SERVER[$key])) return trim((string) $_SERVER[$key]);
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $header => $value) {
            if (strcasecmp((string) $header, $name) === 0) return trim((string) $value);
        }
    }
    return null;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respond(405, ['success' => false, 'error' => 'method_not_allowed']);
}

$expectedToken = getenv('INCIDENT_READ_TOKEN');
$authorization = requestHeader('Authorization') ?? '';
if ($expectedToken === false || trim($expectedToken) === '') {
    error_log('MDRRMO acknowledge: INCIDENT_READ_TOKEN is not configured.');
    respond(503, ['success' => false, 'error' => 'service_unavailable']);
}
if (!preg_match('/^Bearer\s+(.+)$/i', $authorization, $matches) ||
    !hash_equals($expectedToken, trim($matches[1]))) {
    respond(401, ['success' => false, 'error' => 'unauthorized']);
}

$input = json_decode((string) file_get_contents('php://input'), true);
$incidentId = filter_var($input['incident_id'] ?? null, FILTER_VALIDATE_INT);
if ($incidentId === false || $incidentId === null || $incidentId < 1) {
    respond(422, ['success' => false, 'error' => 'invalid_incident_id']);
}

try {
    require_once __DIR__ . '/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();
    $statement = $pdo->prepare(
        "UPDATE public.emergency_incidents
         SET status = 'acknowledged', updated_at = CURRENT_TIMESTAMP
         WHERE incident_id = :incident_id
         RETURNING incident_id, status, updated_at"
    );
    $statement->execute([':incident_id' => $incidentId]);
    $incident = $statement->fetch(PDO::FETCH_ASSOC);
    if (!$incident) {
        respond(404, ['success' => false, 'error' => 'incident_not_found']);
    }
    $incident['incident_id'] = (int) $incident['incident_id'];
    respond(200, ['success' => true, 'incident' => $incident]);
} catch (Throwable $error) {
    error_log('MDRRMO acknowledge database error: ' . get_class($error) . ': ' . $error->getMessage());
    respond(503, ['success' => false, 'error' => 'database_unavailable']);
}
