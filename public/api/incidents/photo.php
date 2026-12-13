<?php
declare(strict_types=1);
require_once __DIR__ . '/../../../src/incident_auth.php';
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') { header('Allow: GET'); incidentJson(405,['success'=>false,'error'=>'method_not_allowed']); }
requireIncidentReadToken();
$key = $_GET['key'] ?? null;
if (!is_string($key) || !preg_match('/\A[0-9a-f]{32}\z/', $key)) incidentJson(400,['success'=>false,'error'=>'invalid_photo_key']);
try {
    require_once __DIR__ . '/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();
    $stmt = $pdo->prepare("SELECT content_type, encode(photo_bytes,'base64') AS encoded FROM public.incident_photos WHERE photo_key=:key");
    $stmt->execute(['key'=>$key]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row) incidentJson(404,['success'=>false,'error'=>'photo_not_found']);
    $bytes = base64_decode($row['encoded'],true);
    if ($bytes === false || strlen($bytes)<1 || strlen($bytes)>5242880 || !in_array($row['content_type'],['image/jpeg','image/png','image/webp','image/gif'],true)) throw new RuntimeException('Invalid stored photo');
    header('Content-Type: '.$row['content_type']);
    header('Content-Length: '.strlen($bytes));
    header('Content-Disposition: inline');
    header('Cache-Control: private, no-store, max-age=0');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    echo $bytes;
} catch (Throwable $e) {
    error_log('MDRRMO photo retrieval failure: '.get_class($e).' / '.$e->getCode());
    incidentJson(503,['success'=>false,'error'=>'photo_unavailable']);
}
