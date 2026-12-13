<?php
declare(strict_types=1);
require_once __DIR__ . '/../../../src/incident_auth.php';

header('Access-Control-Allow-Origin: https://mdrrmo-constituents-bbfc.hatchable.site');
header('Access-Control-Allow-Methods: POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Max-Age: 86400');
header('Vary: Origin');
if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') { http_response_code(204); exit; }
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST, OPTIONS');
    incidentJson(405, ['success'=>false,'message'=>'Use POST to submit an emergency report.']);
}
function rejectReport(string $message, int $status=422): never {
    incidentJson($status, ['success'=>false, 'message'=>$message]);
}
function posted(string $name): ?string {
    $value = $_POST[$name] ?? null;
    return is_string($value) ? trim($value) : null;
}
$pdo = null;
try {
    if (empty($_POST) && empty($_FILES) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0)>0) {
        rejectReport('Request is too large or could not be parsed.', 413);
    }
    $type = posted('emergency_type'); $description = posted('description');
    $allowed = ['Flood','Fire','Landslide','Road Accident','Medical Emergency','Storm/Typhoon','Earthquake','Other'];
    if (!in_array($type, $allowed, true)) rejectReport('Please select a valid emergency type.');
    if ($description === null || $description === '' || strlen($description)>5000) rejectReport('Please enter a description of at most 5000 bytes.');
    $persons = filter_var(posted('persons_affected'), FILTER_VALIDATE_INT, ['options'=>['min_range'=>0,'max_range'=>2147483647]]);
    if ($persons === false) rejectReport('Enter a valid number of persons affected.');
    $latRaw = posted('latitude'); $lonRaw = posted('longitude');
    if (!is_numeric($latRaw) || !is_numeric($lonRaw)) rejectReport('Valid GPS coordinates are required.');
    $lat = (float)$latRaw; $lon = (float)$lonRaw;
    if (!is_finite($lat) || !is_finite($lon) || abs($lat)>90 || abs($lon)>180) rejectReport('GPS coordinates are outside the valid range.');
    $accuracyRaw = posted('gps_accuracy'); $accuracy = null;
    if ($accuracyRaw !== null && $accuracyRaw !== '') {
        if (!is_numeric($accuracyRaw) || !is_finite((float)$accuracyRaw) || (float)$accuracyRaw<=0) rejectReport('GPS accuracy must be a positive number.');
        $accuracy = (float)$accuracyRaw;
    }
    $photoBytes = null; $photoMime = null; $photoKey = null; $photoPath = null;
    if (isset($_FILES['photo'])) {
        $photo = $_FILES['photo'];
        if (!is_array($photo) || !isset($photo['error']) || !is_int($photo['error'])) rejectReport('Invalid photo upload.');
        if ($photo['error'] !== UPLOAD_ERR_NO_FILE) {
            if ($photo['error'] !== UPLOAD_ERR_OK) rejectReport('Photo upload failed or exceeded the size limit.');
            $tmp = $photo['tmp_name'] ?? '';
            if (!is_string($tmp) || !is_uploaded_file($tmp)) rejectReport('Invalid uploaded photo.');
            $size = filesize($tmp);
            if ($size === false || $size<1 || $size>5242880) rejectReport('Photo must be between 1 byte and 5 MiB.',413);
            $photoMime = (new finfo(FILEINFO_MIME_TYPE))->file($tmp);
            $dimensions = @getimagesize($tmp);
            if (!in_array($photoMime,['image/jpeg','image/png','image/webp','image/gif'],true) || !$dimensions || ($dimensions['mime']??null)!==$photoMime || $dimensions[0]<1 || $dimensions[1]<1 || $dimensions[0]>12000 || $dimensions[1]>12000 || $dimensions[0]*$dimensions[1]>40000000) rejectReport('Invalid or unsupported image. Use JPG, PNG, WEBP or GIF under 40 megapixels.');
            $photoBytes = file_get_contents($tmp);
            if ($photoBytes === false || strlen($photoBytes)!==$size) rejectReport('Unable to read photo.');
            $photoKey = bin2hex(random_bytes(16));
            $photoPath = '/api/incidents/photo.php?key='.$photoKey;
        }
    }
    require_once __DIR__ . '/../../../src/db_connection.php';
    $pdo = getDatabaseConnection();
    $pdo->beginTransaction();
    $stmt = $pdo->prepare("INSERT INTO public.emergency_incidents
      (emergency_type, latitude, longitude, gps_accuracy, geom, description, persons_affected, photo_path, status, reported_at, updated_at)
      VALUES (:type,:lat,:lon,:accuracy,ST_SetSRID(ST_MakePoint(:geom_lon,:geom_lat),4326),:description,:persons,:photo_path,'reported',CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
      RETURNING incident_id,reported_at");
    $stmt->execute(['type'=>$type,'lat'=>$lat,'lon'=>$lon,'accuracy'=>$accuracy,'geom_lon'=>$lon,'geom_lat'=>$lat,'description'=>$description,'persons'=>$persons,'photo_path'=>$photoPath]);
    $incident = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$incident) throw new RuntimeException('Incident insert did not return an ID.');
    if ($photoBytes !== null) {
        $save = $pdo->prepare("INSERT INTO public.incident_photos(incident_id,photo_key,content_type,photo_bytes) VALUES(:id,:key,:mime,decode(:bytes,'base64'))");
        $save->execute(['id'=>$incident['incident_id'],'key'=>$photoKey,'mime'=>$photoMime,'bytes'=>base64_encode($photoBytes)]);
        if ($save->rowCount() !== 1) throw new RuntimeException('Photo insert was not confirmed.');
    }
    $pdo->commit();
    incidentJson(201,['success'=>true,'message'=>'Emergency report submitted successfully.','incident_id'=>(int)$incident['incident_id'],'reported_at'=>$incident['reported_at'],'photo_saved'=>$photoBytes!==null,'photo_path'=>$photoPath]);
} catch (Throwable $e) {
    if ($pdo instanceof PDO && $pdo->inTransaction()) $pdo->rollBack();
    error_log('MDRRMO create incident failure: '.get_class($e).' / '.$e->getCode());
    incidentJson(500,['success'=>false,'message'=>'Unable to confirm the saved report. Contact the command center before retrying.']);
}
