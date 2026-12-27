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
function isSafeScope(string $scope): bool {
  return (bool)preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $scope) && strtolower($scope) !== 'all';
}
function isSafeName(string $s): bool { return $s!=='' && !preg_match('#(^/|\\\|\\.\\.|//)#',$s); }
function sanitizeFilename(string $name): string { $name=preg_replace('/[^\w\-\.\s\(\)\[\]]+/u','_',$name); return trim(preg_replace('/\s+/',' ',$name)); }
function isForbiddenFilename(string $name): bool {
  $bn = rtrim(basename($name), ". \t");
  if ($bn === '' || $bn[0] === '.') return true;
  return (bool)preg_match('/\.(php\d*|pht|phtml|phps|phar|inc|shtml|cgi|pl|py|jsp|asp|aspx|htaccess|user\.ini)(\.|$)/i', $bn);
}

/* ===== Pfade wie in index.php ===== */
define('DATA_DIR', __DIR__ . '/files');
define('USERS_FILE', __DIR__ . '/users.json');
define('CHUNK_DIR', __DIR__ . '/.chunks');

/* ===== Utils für Nutzer/Scope ===== */
function loadUsers(): array {
  if(!is_file(USERS_FILE)) return [];
  $a=json_decode((string)file_get_contents(USERS_FILE),true);
  return is_array($a)?$a:[];
}
function findUser(array $users, string $username): ?array {
  foreach($users as $u) if(($u['username']??'')===$username) return $u;
  return null;
}
function userExpired(?string $iso): bool {
  if(!$iso) return false;
  $ts=strtotime($iso.' 23:59:59');
  return $ts!==false && time()>$ts;
}
function findUserScope(string $username, array $users): ?string {
  $u = findUser($users, $username);
  return $u ? ($u['scope'] ?? 'all') : null;
}

/* ===== Auth + CSRF (Live-Prüfung gegen users.json) ===== */
$me = $_SESSION['me'] ?? null;
if (!is_array($me)) bad(403,'Nicht eingeloggt.');
$users = loadUsers();
$live = findUser($users, (string)($me['username'] ?? ''));
$pwFp = $live ? hash('sha256', (string)($live['password_hash'] ?? '')) : '';
if (!$live || userExpired($live['expires'] ?? null) || (isset($me['pw_fp']) && !hash_equals((string)$me['pw_fp'], $pwFp))) {
  unset($_SESSION['me']);
  bad(403,'Sitzung abgelaufen oder ungültig.');
}
$me['role'] = $live['role'] ?? 'user';
$me['scope'] = $live['scope'] ?? 'all';
$_SESSION['me'] = $me;
if (($me['role'] ?? 'user') !== 'admin') bad(403, 'Nur Admins dürfen hochladen.');

$csrfSess = $_SESSION['csrf'] ?? '';
$csrfPost = (string)($_POST['csrf'] ?? '');
if ($csrfSess==='' || $csrfPost==='' || !hash_equals($csrfSess,$csrfPost)) bad(403,'CSRF ungültig.');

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
    $sc = findUserScope($targetUser, $users);
    if ($sc===null) bad(404,'Zielnutzer nicht gefunden.');
    $scope = $sc;
  } else {
    bad(400,'target_user fehlt.');
  }

  // Hard block für „all“ und unsichere Scopes
  if (strtolower($scope)==='all') bad(403,'Upload in „all“ ist deaktiviert.');
  if (!isSafeScope($scope)) bad(400,'Scope ungültig.');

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
        clearstatcache(true, $partPath);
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
  file_put_contents($metaPath, json_encode($meta, JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT), LOCK_EX);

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
  if ($offset < 0) bad(400, 'Offset ungültig.');

  $metaPath = CHUNK_DIR.'/'.$fileId.'.meta.json';
  $partPath = CHUNK_DIR.'/'.$fileId.'.part';
  if (!is_file($metaPath)) bad(404,'Upload-Session nicht gefunden.');

  $m = json_decode((string)file_get_contents($metaPath), true);
  if (!is_array($m)) bad(500,'Meta defekt.');
  $scope    = (string)($m['scope'] ?? '');
  $fileSize = (int)($m['fileSize'] ?? 0);

  // Hard block fallback (falls Meta manipuliert würde)
  if ($scope==='' || strtolower($scope)==='all') bad(403,'Upload in „all“ ist deaktiviert.');
  if (!isSafeScope($scope)) bad(400,'Scope ungültig.');

  if (!isset($_FILES['chunk']) || !is_uploaded_file($_FILES['chunk']['tmp_name'])) {
    bad(400,'Chunk fehlt.');
  }

  $inTmp  = $_FILES['chunk']['tmp_name'];
  $inSize = (int)($_FILES['chunk']['size'] ?? 0);
  if ($inSize<=0) bad(400,'Chunkgröße ungültig.');
  if ($fileSize > 0 && $offset + $inSize > $fileSize) bad(400,'Chunk überschreitet Dateigröße.');

  // Exklusiv sperren, tatsächliche Part-Größe prüfen und anhängen
  $fp = @fopen($partPath, 'c+b');
  if (!$fp) bad(500,'part-Datei nicht schreibbar.');
  if (!flock($fp, LOCK_EX)) { fclose($fp); bad(500,'Sperre fehlgeschlagen.'); }
  $stat = fstat($fp);
  $received = (int)($stat['size'] ?? 0);
  if ($offset !== $received) {
    flock($fp, LOCK_UN);
    fclose($fp);
    out(['ok'=>false,'mismatch'=>true,'serverOffset'=>$received]);
  }
  if (@fseek($fp, $offset, SEEK_SET)!==0) { flock($fp, LOCK_UN); fclose($fp); bad(500,'Seek fehlgeschlagen.'); }

  $in = @fopen($inTmp,'rb');
  if (!$in) { flock($fp, LOCK_UN); fclose($fp); bad(500,'Temp-Chunk unlesbar.'); }

  $written = stream_copy_to_stream($in, $fp);
  fclose($in);
  if ($written === false || $written !== $inSize) {
    @ftruncate($fp, $offset);
    flock($fp, LOCK_UN);
    fclose($fp);
    bad(500,'Chunk konnte nicht vollständig geschrieben werden.');
  }
  fflush($fp);
  $received = $offset + $written;
  flock($fp, LOCK_UN);
  fclose($fp);

  @unlink($inTmp);

  // Received updaten (Stat-Cache vermeiden)
  clearstatcache(true, $partPath);
  $m['received'] = $received;
  file_put_contents($metaPath, json_encode($m, JSON_UNESCAPED_SLASHES|JSON_PRETTY_PRINT), LOCK_EX);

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
  clearstatcache(true, $partPath);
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
  if (!isSafeScope($scope)) bad(400, 'Scope ungültig.');
  if ($fileName==='' || !isSafeName($fileName)) bad(400,'Dateiname ungültig.');
  if (!is_file($partPath)) bad(404,'Part-Datei fehlt.');
  clearstatcache(true, $partPath);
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
  $target = $destReal.'/'.$fileName;
  $p=strrpos($fileName,'.'); $base=$p!==false?substr($fileName,0,$p):$fileName; $ext=$p!==false?substr($fileName,$p):'';
  $n=1;
  while (file_exists($target)) { $target = $destReal.'/'.$base.' ('.$n.')'.$ext; $n++; }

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
