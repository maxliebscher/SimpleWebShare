<?php
declare(strict_types=1);

/*
 * chunk.php – Resumable Upload Backend
 * Stages: init | upload | status | finish
 * Erwartete Felder:
 *   init:   target_user, fileName, fileSize, lastModified, csrf
 *   upload: fileId, offset, chunk(binary), csrf
 *   status: fileId, csrf
 *   finish: fileId, csrf
 */

$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => $isHttps]);
session_start();
header('Content-Type: application/json');

function out(array $a){ echo json_encode($a, JSON_UNESCAPED_SLASHES); exit; }
function bad(int $code,string $msg){ http_response_code($code); out(['ok'=>false,'error'=>$msg]); }
function isSafeName(string $s): bool { return $s!=='' && !preg_match('#(^/|\\\|\\.\\.|//)#',$s); }
function sanitizeFilename(string $name): string { $name=preg_replace('/[^\w\-\.\s\(\)\[\]]+/u','_',$name); return trim(preg_replace('/\s+/',' ',$name)); }
function isForbiddenFilename(string $name): bool {
  $bn = basename($name);
  return $bn === '' || substr($bn, 0, 1) === '.' || (bool)preg_match('/\.(php\d*|phtml|phar|shtml|cgi|pl|py|jsp|asp|aspx|htaccess|user\.ini)$/i', $bn);
}

/* ===== Pfade wie in index.php ===== */
define('DATA_DIR', __DIR__ . '/files');
define('USERS_FILE', __DIR__ . '/users.json');
define('CHUNK_DIR', __DIR__ . '/.chunks');

/* ===== Auth + CSRF ===== */
$me = $_SESSION['me'] ?? null;
if (!$me) bad(403,'Nicht eingeloggt.');
if (($me['role'] ?? 'user') !== 'admin') bad(403, 'Nur Admins dürfen hochladen.');

$csrfSess = $_SESSION['csrf'] ?? '';
$csrfPost = (string)($_POST['csrf'] ?? '');
if ($csrfSess==='' || $csrfPost==='' || !hash_equals($csrfSess,$csrfPost)) bad(403,'CSRF ungültig.');

/* ===== Utils für Nutzer/Scope ===== */
function loadUsers(): array {
  if(!is_file(USERS_FILE)) return [];
  $a=json_decode((string)file_get_contents(USERS_FILE),true);
  return is_array($a)?$a:[];
}
function findUserScope(string $username, array $users): ?string {
  foreach($users as $u) if(($u['username']??'')===$username) return $u['scope']??'all';
  return null;
}

/* ===== Stage ===== */
$stage = (string)($_POST['stage'] ?? '');
if ($stage==='') bad(400,'stage fehlt.');

/* Sicherstellen, dass .chunks existiert */
if(!is_dir(CHUNK_DIR)) @mkdir(CHUNK_DIR,0755,true);
if(is_dir(CHUNK_DIR) && !is_file(CHUNK_DIR.'/.htaccess')) @file_put_contents(CHUNK_DIR.'/.htaccess', "Require all denied\n");

/* ---- INIT: Session für Datei anlegen (oder fortsetzen) ---- */
if ($stage==='init') {
  $targetUser   = (string)($_POST['target_user'] ?? '');
  $fileNameIn   = (string)($_POST['fileName'] ?? '');
  $fileSizeIn   = (string)($_POST['fileSize'] ?? '0');
  $lastModified = (string)($_POST['lastModified'] ?? '0');

  if ($fileNameIn==='') bad(400,'fileName fehlt.');
  $fileSize = (int)$fileSizeIn;
  if ($fileSize<=0) bad(400,'fileSize ungültig.');

  // Scope bestimmen
  $scope = '';
  if ($targetUser==='__myscope__') {
    $scope = $me['scope'] ?? 'all';
  } elseif ($targetUser==='__global__') {
    // Hard block
    bad(403,'Upload in „all“ ist deaktiviert.');
  } elseif ($targetUser!=='') {
    $users = loadUsers();
    $sc = findUserScope($targetUser, $users);
    if ($sc===null) bad(404,'Zielnutzer nicht gefunden.');
    $scope = $sc;
  } else {
    bad(400,'target_user fehlt.');
  }

  // Hard block für „all“
  if (strtolower($scope)==='all') bad(403,'Upload in „all“ ist deaktiviert.');

  // Datei-Ident für Resume generieren
  $safeName = sanitizeFilename($fileNameIn);
  if (!isSafeName($safeName) || isForbiddenFilename($safeName)) bad(400,'Dateiname ungültig oder Dateityp nicht erlaubt.');

  $finger = hash('sha256', $safeName.'|'.$fileSize.'|'.$lastModified.'|'.$scope);
  $fileId = substr($finger,0,16); // kurz & eindeutig genug

  $metaPath = CHUNK_DIR.'/'.$fileId.'.meta.json';
  $partPath = CHUNK_DIR.'/'.$fileId.'.part';

  $received = 0;
  if (is_file($metaPath)) {
    $m = json_decode((string)file_get_contents($metaPath), true);
    if (is_array($m) && ($m['finger']??'')===$finger) {
      $received = (int)($m['received'] ?? 0);
      if (is_file($partPath)) {
        // Falls Part kleiner/größer als Meta → auf tatsächliche Größe syncen
        $st = filesize($partPath);
        if (is_int($st) && $st >= 0) $received = (int)$st;
      }
    } else {
      // alte Session überschreiben
      @unlink($metaPath);
      @unlink($partPath);
    }
  }

  // Meta schreiben
  $meta = [
    'finger'   => $finger,
    'fileId'   => $fileId,
    'fileName' => $safeName,
    'fileSize' => $fileSize,
    'lastModified' => (int)$lastModified,
    'scope'    => $scope,
    'received' => $received,
    'created'  => time(),
  ];
  file_put_contents($metaPath, json_encode($meta, JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT));

  out([
    'ok'=>true,
    'fileId'=>$fileId,
    'received'=>$received,
    'suggestedChunkSize'=>8*1024*1024
  ]);
}

/* ---- UPLOAD: Chunk anhängen ---- */
if ($stage==='upload') {
  $fileId = (string)($_POST['fileId'] ?? '');
  $offset = (int)($_POST['offset'] ?? 0);
  if (!preg_match('/^[a-f0-9]{16}$/', $fileId)) bad(400, 'fileId ungültig.');

  $metaPath = CHUNK_DIR.'/'.$fileId.'.meta.json';
  $partPath = CHUNK_DIR.'/'.$fileId.'.part';
  if (!is_file($metaPath)) bad(404,'Upload-Session nicht gefunden.');

  $m = json_decode((string)file_get_contents($metaPath), true);
  if (!is_array($m)) bad(500,'Meta defekt.');
  $scope    = (string)($m['scope'] ?? '');
  $fileSize = (int)($m['fileSize'] ?? 0);
  $received = (int)(is_file($partPath)?filesize($partPath):0);

  // Hard block fallback (falls Meta manipuliert würde)
  if ($scope==='' || strtolower($scope)==='all') bad(403,'Upload in „all“ ist deaktiviert.');

  // Offset prüfen
  if ($offset !== $received) {
    out(['ok'=>false,'mismatch'=>true,'serverOffset'=>$received]);
  }

  if (!isset($_FILES['chunk']) || !is_uploaded_file($_FILES['chunk']['tmp_name'])) {
    bad(400,'Chunk fehlt.');
  }

  $inTmp  = $_FILES['chunk']['tmp_name'];
  $inSize = (int)($_FILES['chunk']['size'] ?? 0);
  if ($inSize<=0) bad(400,'Chunkgröße ungültig.');

  // Anhängen
  $fp = @fopen($partPath, 'c+b');
  if (!$fp) bad(500,'part-Datei nicht schreibbar.');
  if (@fseek($fp, $offset, SEEK_SET)!==0) { fclose($fp); bad(500,'Seek fehlgeschlagen.'); }

  $in = @fopen($inTmp,'rb');
  if (!$in) { fclose($fp); bad(500,'Temp-Chunk unlesbar.'); }

  stream_copy_to_stream($in, $fp);
  fclose($in);
  fclose($fp);

  @unlink($inTmp);

  // Received updaten
  $received = (int)filesize($partPath);
  $m['received'] = $received;
  file_put_contents($metaPath, json_encode($m, JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT));

  out(['ok'=>true,'received'=>$received]);
}

/* ---- STATUS: aktuellen Stand melden ---- */
if ($stage==='status') {
  $fileId = (string)($_POST['fileId'] ?? '');
  if (!preg_match('/^[a-f0-9]{16}$/', $fileId)) bad(400, 'fileId ungültig.');
  $metaPath = CHUNK_DIR.'/'.$fileId.'.meta.json';
  $partPath = CHUNK_DIR.'/'.$fileId.'.part';
  if (!is_file($metaPath)) bad(404,'Upload-Session nicht gefunden.');
  $m = json_decode((string)file_get_contents($metaPath), true);
  if (!is_array($m)) bad(500,'Meta defekt.');
  $received = (int)(is_file($partPath)?filesize($partPath):0);
  out(['ok'=>true,'received'=>$received]);
}

/* ---- FINISH: finalisieren und verschieben ---- */
if ($stage==='finish') {
  $fileId = (string)($_POST['fileId'] ?? '');
  if (!preg_match('/^[a-f0-9]{16}$/', $fileId)) bad(400, 'fileId ungültig.');
  $metaPath = CHUNK_DIR.'/'.$fileId.'.meta.json';
  $partPath = CHUNK_DIR.'/'.$fileId.'.part';
  if (!is_file($metaPath)) bad(404,'Upload-Session nicht gefunden.');
  $m = json_decode((string)file_get_contents($metaPath), true);
  if (!is_array($m)) bad(500,'Meta defekt.');

  $scope    = (string)($m['scope'] ?? '');
  $fileName = (string)($m['fileName'] ?? '');
  $fileSize = (int)($m['fileSize'] ?? 0);

  if ($scope==='' || strtolower($scope)==='all') bad(403,'Upload in „all“ ist deaktiviert.');
  if (!isSafeName($scope)) bad(400, 'Scope ungültig.');
  if ($fileName==='' || !isSafeName($fileName)) bad(400,'Dateiname ungültig.');
  if (!is_file($partPath)) bad(404,'Part-Datei fehlt.');
  $actual = (int)filesize($partPath);
  if ($fileSize>0 && $actual !== $fileSize) bad(409,'Unvollständig: '.$actual.' / '.$fileSize.' Bytes.');

  // Zielpfad
  if (!is_dir(DATA_DIR)) @mkdir(DATA_DIR,0755,true);
  if (is_dir(DATA_DIR) && !is_file(DATA_DIR.'/.htaccess')) @file_put_contents(DATA_DIR.'/.htaccess', "Require all denied\n");
  $destDir = DATA_DIR.'/'.$scope;
  if (!is_dir($destDir) && !@mkdir($destDir,0755,true)) bad(500,'Zielordner nicht anlegbar.');
  $dataReal = realpath(DATA_DIR);
  $destReal = realpath($destDir);
  if ($dataReal === false || $destReal === false || strpos($destReal, rtrim($dataReal, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) !== 0) {
    bad(400, 'Zielordner ungültig.');
  }

  // Dotfiles und ausführbare Dateien verbieten
  if (isForbiddenFilename($fileName)) bad(403,'Dateiname oder Dateityp nicht erlaubt.');

  // Kollisionen vermeiden
  $target = $destDir.'/'.$fileName;
  $p=strrpos($fileName,'.'); $base=$p!==false?substr($fileName,0,$p):$fileName; $ext=$p!==false?substr($fileName,$p):'';
  $n=1;
  while (file_exists($target)) { $target = $destDir.'/'.$base.' ('.$n.')'.$ext; $n++; }

  if (!@rename($partPath, $target)) {
    // Fallback kopieren
    if (!@copy($partPath,$target)) bad(500,'Finalisieren fehlgeschlagen.');
    @unlink($partPath);
  }
  @chmod($target,0644);
  @unlink($metaPath);

  out(['ok'=>true,'finalName'=>basename($target)]);
}

/* Unbekannte Stage */
bad(400,'Unbekannte stage.');
