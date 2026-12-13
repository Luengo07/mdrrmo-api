<?php
declare(strict_types=1);

function incidentJson(int $status, array $payload): never {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: private, no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function requireIncidentReadToken(): void {
    $expected = getenv('INCIDENT_READ_TOKEN');
    if (!is_string($expected) || trim($expected) === '') {
        incidentJson(503, ['success'=>false,'error'=>'service_unavailable']);
    }
    $authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if ($authorization === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $key => $value) {
            if (strcasecmp($key, 'Authorization') === 0) { $authorization = $value; break; }
        }
    }
    if (!preg_match('/^Bearer\s+(.+)$/i', (string)$authorization, $matches) || !hash_equals($expected, trim($matches[1]))) {
        incidentJson(401, ['success'=>false,'error'=>'unauthorized']);
    }
}
