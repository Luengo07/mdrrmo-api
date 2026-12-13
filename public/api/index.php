<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

http_response_code(200);

echo json_encode([
    'success' => true,
    'service' => 'Bontoc MDRRMO API',
    'status' => 'online',
    'timestamp' => gmdate('c')
], JSON_UNESCAPED_SLASHES);
