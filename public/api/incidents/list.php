<?php

declare(strict_types=1);

/**
 * MDRRMO Command Center incident feed.
 * GET /api/incidents/list.php?limit=100&offset=0
 * Requires Authorization: Bearer <INCIDENT_READ_TOKEN>
 */

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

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

function queryInteger(string $name, int $default, int $min, int $max): int
{
    $value = $_GET[$name] ?? null;
    if ($value === null || $value === '') return $default;
    $parsed = filter_var($value, FILTER_VALIDATE_INT);
    if ($parsed === false || $parsed < $min || $parsed > $max) {
        respond(400, ['success' => false, 'error' => 'invalid_pagination']);
    }
    return $parsed;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    respond(405, ['success' => false, 'error' => 'method_not_allowed']);
}

$expectedToken = getenv('INCIDENT_READ_TOKEN');
if ($expectedToken === false || trim($expectedToken) === '') {
    error_log('MDRRMO list: INCIDENT_READ_TOKEN is not configured.');
    respond(503, ['success' => false, 'error' => 'read_service_unavailable']);
}

$authorization = requestHeader('Authorization') ?? '';
if (!preg_match('/^Bearer\\s+(.+)$/i', $authorization, $matches) ||
    !hash_equals($expectedToken, trim($matches[1]))) {
    respond(401, ['success' => false, 'error' => 'unauthorized']);
}

$limit = queryInteger('limit', 100, 1, 100);
$offset = queryInteger('offset', 0, 0, 100000);

try {
    require_once __DIR__ . '/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();

    $sql = 'SELECT incident_id, emergency_type, description, persons_affected,
                   latitude, longitude, gps_accuracy, photo_path, status,
                   reported_at, updated_at
            FROM public.emergency_incidents
            ORDER BY reported_at DESC NULLS LAST, incident_id DESC
            LIMIT :limit OFFSET :offset';

    $statement = $pdo->prepare($sql);
    $statement->bindValue(':limit', $limit, PDO::PARAM_INT);
    $statement->bindValue(':offset', $offset, PDO::PARAM_INT);
    $statement->execute();
    $incidents = $statement->fetchAll(PDO::FETCH_ASSOC);

    foreach ($incidents as &$incident) {
        $incident['incident_id'] = (int) $incident['incident_id'];
        $incident['persons_affected'] = (int) $incident['persons_affected'];
        foreach (['latitude', 'longitude', 'gps_accuracy'] as $field) {
            if (isset($incident[$field]) && is_numeric($incident[$field])) {
                $incident[$field] = (float) $incident[$field];
            }
        }
    }
    unset($incident);

    respond(200, [
        'success' => true,
        'count' => count($incidents),
        'incidents' => $incidents,
        'limit' => $limit,
        'offset' => $offset
    ]);
} catch (Throwable $error) {
    error_log('MDRRMO list database error: ' . get_class($error) . ': ' . $error->getMessage());
    respond(503, ['success' => false, 'error' => 'database_unavailable']);
}
