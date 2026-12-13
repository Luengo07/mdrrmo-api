<?php
declare(strict_types=1);
// Mck only. Requires separate, high-entropy INCIDENT_DELETE_TOKEN.
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
function reply(int $status, array $body): never {
    http_response_code($status);
    echo json_encode($body, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES);
    exit;
}
function fail(int $status, string $code): never { reply($status, ['success'=>false,'error'=>$code]); }
$method = $_SERVER['REQUEST_METHOD'] ?? '';
if (!in_array($method, ['GET','POST'], true)) { header('Allow: GET, POST'); fail(405,'method_not_allowed'); }
$secret = getenv('INCIDENT_DELETE_TOKEN');
if (!is_string($secret) || strlen($secret) < 32) fail(503,'delete_not_configured');
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!preg_match('/\ABearer\s+([^\s]+)\z/i', $auth, $match) || !hash_equals($secret, $match[1])) fail(401,'unauthorized');
$id = null; $time = null;
if ($method === 'POST') {
    if (!preg_match('/\Aapplication\/json(?:;|$)/i', $_SERVER['CONTENT_TYPE'] ?? '')) fail(415,'json_required');
    $raw = file_get_contents('php://input', false, null, 0, 8193);
    if ($raw === false || strlen($raw) > 8192) fail(413,'request_too_large');
    $body = json_decode($raw, true);
    if (!is_array($body)) fail(400,'invalid_json');
    $id = $body['incident_id'] ?? null;
    $time = $body['reported_at'] ?? null;
    if (!is_int($id) || $id < 1 || $id > 9007199254740991 || ($body['confirmation'] ?? null) !== 'DELETE '.$id) fail(422,'confirmation_required');
    if (!is_string($time) || !preg_match('/\A\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}(?::?\d{2})?)\z/', $time)) fail(422,'invalid_report_time');
    try { new DateTimeImmutable($time); } catch (Throwable $e) { fail(422,'invalid_report_time'); }
}
$pdo = null;
try {
    require_once __DIR__.'/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();
    if ($pdo->query('SELECT current_database()')->fetchColumn() !== 'mdrrmo_db_lw2b') fail(503,'unexpected_database');
    // Owner must review every FK and trigger before enabling this endpoint. No generic CASCADE.
    $pdo->beginTransaction();
    $pdo->exec("SET LOCAL lock_timeout = '5s'");
    $pdo->exec("SET LOCAL statement_timeout = '10s'");
    // On the write path, prevent schema changes between dependency inspection and deletion.
    if ($method === 'POST') $pdo->exec('LOCK TABLE public.emergency_incidents IN SHARE ROW EXCLUSIVE MODE');
    $hasPhotos = $pdo->query("SELECT to_regclass('public.incident_photos') IS NOT NULL")->fetchColumn();
    $hasPhotos = in_array($hasPhotos, [true,1,'1','t'], true);
    if ($method === 'POST' && $hasPhotos) $pdo->exec('LOCK TABLE public.incident_photos IN SHARE ROW EXCLUSIVE MODE');
    // Fail closed for unreviewed incoming FKs, including references to the photo table.
    $refs = $pdo->query("SELECT c.conrelid::regclass::text AS child, c.confrelid::regclass::text AS parent,
      (c.conrelid = to_regclass('public.incident_photos') AND c.confrelid = 'public.emergency_incidents'::regclass
       AND c.conkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.conrelid AND attname='incident_id' AND NOT attisdropped)]::smallint[]
       AND c.confkey = ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=c.confrelid AND attname='incident_id' AND NOT attisdropped)]::smallint[]) AS approved
      FROM pg_constraint c WHERE c.contype='f' AND (c.confrelid='public.emergency_incidents'::regclass OR c.confrelid=to_regclass('public.incident_photos'))")->fetchAll(PDO::FETCH_ASSOC);
    foreach ($refs as $ref) {
        if (!in_array($ref['approved'], [true,1,'1','t'], true)) { $pdo->rollBack(); fail(409,'unreviewed_foreign_key'); }
    }
    // Do not execute unknown user-defined triggers or rules on delete.
    $custom = $pdo->query("SELECT EXISTS(SELECT 1 FROM pg_trigger WHERE NOT tgisinternal AND tgenabled <> 'D' AND tgrelid IN ('public.emergency_incidents'::regclass,to_regclass('public.incident_photos'))) OR EXISTS(SELECT 1 FROM pg_rewrite WHERE rulename <> '_RETURN' AND ev_class IN ('public.emergency_incidents'::regclass,to_regclass('public.incident_photos')))")->fetchColumn();
    if (in_array($custom, [true,1,'1','t'], true)) { $pdo->rollBack(); fail(409,'unreviewed_database_trigger_or_rule'); }
    if ($method === 'GET') { $pdo->rollBack(); reply(200,['success'=>true,'available'=>true,'scope'=>'postgres_incident_and_database_photos']); }
    $select = $pdo->prepare('SELECT incident_id, reported_at FROM public.emergency_incidents WHERE incident_id=:id AND reported_at=CAST(:ts AS timestamptz) FOR UPDATE');
    $select->execute(['id'=>$id,'ts'=>$time]);
    $row = $select->fetch(PDO::FETCH_ASSOC);
    if (!$row) { $pdo->rollBack(); fail(409,'record_missing_or_changed'); }
    if ($hasPhotos) {
        $photos = $pdo->prepare('DELETE FROM public.incident_photos WHERE incident_id=:id');
        $photos->execute(['id'=>$id]);
    }
    $del = $pdo->prepare('DELETE FROM public.emergency_incidents WHERE incident_id=:id AND reported_at=CAST(:ts AS timestamptz) RETURNING incident_id');
    $del->execute(['id'=>$id,'ts'=>$time]);
    if ((string)$del->fetchColumn() !== (string)$id) { $pdo->rollBack(); fail(409,'record_changed'); }
    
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
    reply(200,['success'=>true,'deleted'=>true,'incident_id'=>$id,'reported_at'=>$time,'scope'=>'postgres_incident_and_database_photos','external_attachments_deleted'=>false]);
} catch (Throwable $e) {
    if ($pdo instanceof PDO && $pdo->inTransaction()) $pdo->rollBack();
    error_log('MDRRMO permanent deletion failed: '.get_class($e).' / '.$e->getCode());
    fail(503,'delete_not_confirmed');
}
