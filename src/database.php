<?php
declare(strict_types=1);
// Legacy incident view/list compatibility. No unauthenticated data access.
require_once __DIR__.'/incident_auth.php';
if (($_SERVER['REQUEST_METHOD']??'') !== 'GET') { header('Allow: GET'); incidentJson(405,['success'=>false,'error'=>'method_not_allowed']); }
requireIncidentReadToken();
try {
    require_once __DIR__.'/db_connection.php';
    $pdo=getDatabaseConnection();
    $sql='SELECT incident_id, emergency_type, description, persons_affected, latitude, longitude, gps_accuracy, status, reported_at, updated_at, photo_path FROM public.emergency_incidents WHERE 1=1';
    $params=[];
    foreach (['status'=>'status','type'=>'emergency_type'] as $param=>$field) {
        if (isset($_GET[$param])) {
            if (!is_string($_GET[$param]) || strlen($_GET[$param])>100) incidentJson(400,['success'=>false,'error'=>'invalid_filter']);
            if (trim($_GET[$param])!=='') { $sql.=" AND LOWER($field)=LOWER(:$param)"; $params[$param]=trim($_GET[$param]); }
        }
    }
    $single=array_key_exists('id',$_GET);
    if ($single) {
        $id=filter_var($_GET['id'],FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);
        if ($id===false) incidentJson(400,['success'=>false,'error'=>'invalid_incident_id']);
        $sql.=' AND incident_id=:id'; $params['id']=$id;
    }
    $limit=filter_var($_GET['limit']??100,FILTER_VALIDATE_INT,['options'=>['min_range'=>1,'max_range'=>500]]);
    if ($limit===false) incidentJson(400,['success'=>false,'error'=>'invalid_limit']);
    $sql.=' ORDER BY reported_at DESC NULLS LAST, incident_id DESC LIMIT '.($single?1:$limit);
    $stmt=$pdo->prepare($sql); $stmt->execute($params); $rows=$stmt->fetchAll(PDO::FETCH_ASSOC);
    foreach ($rows as &$row) {
        $row['incident_id']=(int)$row['incident_id']; $row['persons_affected']=(int)$row['persons_affected'];
        foreach (['latitude','longitude','gps_accuracy'] as $field) if (isset($row[$field])&&is_numeric($row[$field])) $row[$field]=(float)$row[$field];
    }
    unset($row);
    if ($single && !$rows) incidentJson(404,['success'=>false,'error'=>'incident_not_found']);
    incidentJson(200,['success'=>true,'count'=>count($rows),'data'=>$single?$rows[0]:$rows]);
} catch (Throwable $e) {
    error_log('MDRRMO legacy view failure: '.get_class($e).' / '.$e->getCode());
    incidentJson(503,['success'=>false,'error'=>'database_unavailable']);
}
