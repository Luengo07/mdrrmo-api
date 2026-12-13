<?php
declare(strict_types=1);
// Scope: Mck's emergency_incidents only. Never truncate or reset sequences.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
function reply(int $status, array $body): never {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}
function fail(int $status, string $error): never { reply($status, ['success'=>false,'error'=>$error]); }
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET','POST'], true)) { header('Allow: GET, POST'); fail(405,'method_not_allowed'); }
$secret = getenv('INCIDENT_DELETE_TOKEN');
if (!is_string($secret) || strlen($secret)<32) fail(503,'delete_not_configured');
if (!preg_match('/\ABearer\s+([^\s]+)\z/i', $_SERVER['HTTP_AUTHORIZATION'] ?? '', $m) || !hash_equals($secret,$m[1])) fail(401,'unauthorized');
$body = [];
if ($method === 'POST') {
    if (!preg_match('/\Aapplication\/json(?:;|$)/i',$_SERVER['CONTENT_TYPE'] ?? '')) fail(415,'json_required');
    $raw = file_get_contents('php://input',false,null,0,8193);
    if ($raw===false || strlen($raw)>8192) fail(413,'request_too_large');
    $body = json_decode($raw,true);
    if (!is_array($body)) fail(400,'invalid_json');
    $count = $body['count'] ?? null;
    if (!is_int($count) || $count<1 || $count>5000 || ($body['confirmation'] ?? null)!=='DELETE ALL '.$count || !is_string($body['snapshot'] ?? null) || !preg_match('/\A[a-f0-9]{64}\z/',$body['snapshot'])) fail(422,'confirmation_required');
}
$pdo = null;
try {
    require_once __DIR__.'/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();
    if ($pdo->query('SELECT current_database()')->fetchColumn()!=='mdrrmo_db_lw2b') fail(503,'unexpected_database');
    $pdo->beginTransaction();
    $pdo->exec("SET LOCAL lock_timeout='5s'");
    $pdo->exec("SET LOCAL statement_timeout='10s'");
    if ($method==='GET') $pdo->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY');
    else $pdo->exec('LOCK TABLE public.emergency_incidents IN SHARE ROW EXCLUSIVE MODE');
    // Previously inspected schema had no incoming FKs, photo table, custom triggers, rules or photo references.
    // Refuse if this changes instead of guessing a deletion policy.
    $checks = $pdo->query("SELECT CASE WHEN to_regclass('public.incident_photos') IS NOT NULL OR to_regclass('public.emergency_submission_requests') IS NOT NULL OR EXISTS(SELECT 1 FROM pg_constraint WHERE contype='f' AND confrelid='public.emergency_incidents'::regclass) OR EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='public.emergency_incidents'::regclass AND NOT tgisinternal AND tgenabled<>'D') OR EXISTS(SELECT 1 FROM pg_rewrite WHERE ev_class='public.emergency_incidents'::regclass AND rulename<>'_RETURN') OR EXISTS(SELECT 1 FROM pg_class WHERE oid='public.emergency_incidents'::regclass AND (relrowsecurity OR relkind<>'r' OR relhassubclass)) OR EXISTS(SELECT 1 FROM public.emergency_incidents WHERE photo_path IS NOT NULL AND photo_path<>'') THEN 1 ELSE 0 END")->fetchColumn();
    if ((int)$checks!==0) { $pdo->rollBack(); fail(409,'unreviewed_dependencies'); }
    $rows = $pdo->query("SELECT incident_id::text AS id, extract(epoch FROM reported_at)::text AS reported_at, extract(epoch FROM updated_at)::text AS updated_at, xmin::text AS revision FROM public.emergency_incidents ORDER BY incident_id LIMIT 5001")->fetchAll(PDO::FETCH_ASSOC);
    $n = count($rows);
    if ($n>5000) { $pdo->rollBack(); fail(409,'bulk_limit_exceeded'); }
    $snapshot = hash_hmac('sha256',json_encode($rows,JSON_THROW_ON_ERROR),$secret);
    if ($method==='GET') { $pdo->rollBack(); reply(200,['success'=>true,'available'=>true,'count'=>$n,'snapshot'=>$snapshot,'scope'=>'postgres_incidents_only']); }
    if ($n!==$body['count'] || !hash_equals($snapshot,$body['snapshot'])) { $pdo->rollBack(); fail(409,'reports_changed'); }
    $deleted = $pdo->exec('DELETE FROM public.emergency_incidents');
    if ($deleted!==$n || (int)$pdo->query('SELECT count(*) FROM public.emergency_incidents')->fetchColumn()!==0) { $pdo->rollBack(); fail(409,'delete_count_mismatch'); }
    
if ((int)$pdo->query(
    'SELECT COUNT(*) FROM public.emergency_incidents'
)->fetchColumn() === 0) {
    $pdo->exec(
        'ALTER SEQUENCE
        public.emergency_incidents_incident_id_seq
        RESTART WITH 1'
    );
}

    $pdo->commit();
    reply(200,['success'=>true,'deleted'=>true,'deleted_count'=>$deleted,'scope'=>'postgres_incidents_only','external_attachments_deleted'=>false]);
} catch (Throwable $e) {
    if ($pdo instanceof PDO && $pdo->inTransaction()) $pdo->rollBack();
    error_log('MDRRMO bulk deletion failure: '.get_class($e).' / '.$e->getCode());
    fail(503,'delete_not_confirmed');
}
