<?php
declare(strict_types=1);
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => $isHttps]);
session_start();

/* ===== KONFIG ===== */
const SITE_TITLE = 'Downloadbereich';
const DATA_DIR   = __DIR__ . '/files';
const USERS_FILE = __DIR__ . '/users.json';
const LOGO_PATH  = 'assets/logo.png';
const BRAND_HEX  = '#473FB8';

const DELETE_DATA_WITH_USER_DEFAULT = false;
const AUTO_PURGE_EXPIRED = false;
const PURGE_GRACE_DAYS   = 7;

const LOG_DIR  = __DIR__ . '/logs';
const LOG_FILE = LOG_DIR . '/downloads.log';

/* ===== HELPERS ===== */
function h(string $s): string { return htmlspecialchars($s, ENT_QUOTES, 'UTF-8'); }
function schemeHost(): string {
  $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['SERVER_PORT'] ?? null) == 443);
  return ($https?'https://':'http://').($_SERVER['HTTP_HOST'] ?? 'localhost');
}
function share_base_url(): string { return rtrim(schemeHost(),'/').'/share/'; }
function humanSize(int $bytes): string { $u=['B','KB','MB','GB','TB']; $i=0; while($bytes>=1024&&$i<count($u)-1){$bytes/=1024;$i++;} return sprintf(($i?'%.1f %s':'%d %s'),$bytes,$u[$i]); }
function isSafeScope(string $scope): bool {
  return $scope === 'all' || (bool)preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $scope) && strtolower($scope) !== 'all';
}
function isSafeRelPath(string $name): bool { return $name !== '' && !preg_match('#(^/|\\\|\\.\\.|//)#',$name); }
function hasDotPathSegment(string $rel): bool {
  foreach (explode('/', str_replace('\\', '/', $rel)) as $seg) {
    if ($seg !== '' && $seg[0] === '.') return true;
  }
  return false;
}
function sanitizeFilename(string $name): string { $name=preg_replace('/[^\w\-\.\s\(\)\[\]]+/u','_',$name); return trim(preg_replace('/\s+/',' ',$name)); }
function isForbiddenFilename(string $name): bool {
  $bn = rtrim(basename($name), ". \t");
  if ($bn === '' || $bn[0] === '.') return true;
  return (bool)preg_match('/\.(php\d*|pht|phtml|phps|phar|inc|shtml|cgi|pl|py|jsp|asp|aspx|htaccess|user\.ini)(\.|$)/i', $bn);
}
function loadUsers(): array { if(!is_file(USERS_FILE)) return []; $a=json_decode((string)file_get_contents(USERS_FILE),true); return is_array($a)?$a:[]; }
function saveUsers(array $users): bool {
  $json = json_encode($users, JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES);
  if ($json === false) return false;
  $tmp = @tempnam(dirname(USERS_FILE), 'users_');
  if ($tmp === false) return false;
  if (@file_put_contents($tmp, $json, LOCK_EX) === false) { @unlink($tmp); return false; }
  @chmod($tmp, 0640);
  if (!@rename($tmp, USERS_FILE)) { @unlink($tmp); return false; }
  return true;
}
function findUser(array $users,string $u):?array{ foreach($users as $x) if(($x['username']??'')===$u) return $x; return null; }
function upsertUser(array &$users,array $user):void{ foreach($users as $i=>$x){ if(($x['username']??'')===$user['username']){$users[$i]=$user;return;} } $users[]=$user; }
function deleteUserRecord(array &$users,string $u):bool{ foreach($users as $i=>$x){ if(($x['username']??'')===$u){array_splice($users,$i,1); return true;} } return false; }
function userExpired(?string $iso): bool { if(!$iso) return false; $ts=strtotime($iso.' 23:59:59'); return $ts!==false && time()>$ts; }
function listFilesForViewer(array $viewer): array {
  $scope=$viewer['scope']??'all';
  if(!isSafeScope((string)$scope)) return [];
  $root=$scope==='all'?DATA_DIR:DATA_DIR.DIRECTORY_SEPARATOR.$scope;
  if(!is_dir($root)) return [];
  $out=[]; $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS));
  foreach($it as $f){ if($f->isFile()){ $bn=$f->getFilename(); if($bn[0]==='.') continue; $rel=ltrim(str_replace(DATA_DIR,'',$f->getPathname()),DIRECTORY_SEPARATOR); $out[]=['name'=>$rel,'size'=>$f->getSize(),'mtime'=>$f->getMTime()]; } }
  usort($out,fn($a,$b)=>strcmp(strtolower($a['name']),strtolower($b['name']))); return $out;
}
function listScopesOnDisk(): array {
  $scopes=['all']; if(is_dir(DATA_DIR)){ foreach(scandir(DATA_DIR)?:[] as $e){ if($e[0]==='.') continue; if(is_dir(DATA_DIR.DIRECTORY_SEPARATOR.$e)) $scopes[]=$e; } }
  sort($scopes,SORT_NATURAL|SORT_FLAG_CASE); return array_values(array_unique($scopes));
}
function iniBytes(string $v): int { $v=trim($v); $l=strtolower($v[strlen($v)-1]??''); $n=(int)$v; return $l==='g'?$n*1024*1024*1024:($l==='m'?$n*1024*1024:($l==='k'?$n*1024:(int)$v)); }
function ensureDir(string $p): void {
  if(!is_dir($p)) @mkdir($p,0755,true);
  if(is_dir($p) && ($p === LOG_DIR || $p === DATA_DIR) && !is_file($p.'/.htaccess')) {
    @file_put_contents($p.'/.htaccess', "Require all denied\n");
  }
}
function randPassword(int $len=12): string { $c='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%'; $out=''; for($i=0;$i<$len;$i++) $out.=$c[random_int(0,strlen($c)-1)]; return $out; }

/* sichere Ordner-Löschung */
function rrmdir(string $dir): bool {
  $base=realpath(DATA_DIR); $path=realpath($dir); if($base===false||$path===false) return false; $basePrefix=rtrim($base,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR; if(strpos($path,$basePrefix)!==0) return false; if(!is_dir($path)) return false;
  $ri=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
  foreach($ri as $f){ $p=$f->getRealPath(); if($f->isDir()) @rmdir($p); else @unlink($p); }
  return @rmdir($path);
}
function normalizeScope(string $scope): string { return trim($scope, "/\\ \t"); }
function scopeUsedByOthers(array $users,string $scope,string $except=''):bool{
  $norm = normalizeScope($scope);
  foreach($users as $u){ if(($u['username']??'')!==$except && normalizeScope((string)($u['scope']??'all'))===$norm) return true; }
  return false;
}

/* CSRF */
if (empty($_SESSION['csrf'])) $_SESSION['csrf']=bin2hex(random_bytes(16));
function csrf_ok(string $t): bool { return hash_equals($_SESSION['csrf']??'', $t); }

/* AUTH */
$users = loadUsers();
$me    = $_SESSION['me'] ?? null;
if (is_array($me)) {
  $live = findUser($users, (string)($me['username'] ?? ''));
  $pwFp = $live ? hash('sha256', (string)($live['password_hash'] ?? '')) : '';
  if (!$live || userExpired($live['expires'] ?? null) || (isset($me['pw_fp']) && !hash_equals((string)$me['pw_fp'], $pwFp))) {
    unset($_SESSION['me']);
    $me = null;
  } else {
    $me['role'] = $live['role'] ?? 'user';
    $me['scope'] = $live['scope'] ?? 'all';
    $me['pw_fp'] = $pwFp;
    $_SESSION['me'] = $me;
  }
}

if(($_POST['action']??'')==='login'){
  $u=(string)($_POST['user']??''); $p=(string)($_POST['pass']??'');
  $f=findUser($users,$u);
  if($f && !userExpired($f['expires']??null) && password_verify($p,$f['password_hash'])){
    session_regenerate_id(true);
    $_SESSION['me']=['username'=>$f['username'],'role'=>$f['role']??'user','scope'=>$f['scope']??'all','pw_fp'=>hash('sha256',(string)$f['password_hash'])];
    header('Location: '.$_SERVER['PHP_SELF']); exit;
  }
  $loginError='Benutzer oder Passwort falsch (oder Zugang abgelaufen).';
}
if(isset($_GET['logout'])){ session_destroy(); header('Location: '.$_SERVER['PHP_SELF']); exit; }

/* DOWNLOAD + LOG: Einzeldatei */
function logDownload(string $user,string $what,int $bytes): void { ensureDir(LOG_DIR); @file_put_contents(LOG_FILE, sprintf("%s\t%s\t%s\t%s\t%d\n",date('c'),$_SERVER['REMOTE_ADDR']??'-',$user,$what,$bytes), FILE_APPEND); }
if($me && isset($_GET['d'])){
  $req=(string)$_GET['d']; if(!isSafeRelPath($req)){ http_response_code(400); echo 'Ungültiger Pfad.'; exit; }
  $full=realpath(DATA_DIR.DIRECTORY_SEPARATOR.$req); if($full===false||!is_file($full)){ http_response_code(404); echo 'Datei nicht gefunden.'; exit; }
  if(basename($full)[0]==='.') { http_response_code(404); exit; }
  $base=realpath(DATA_DIR); if($base===false||strpos($full,rtrim($base,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR)!==0){ http_response_code(403); echo 'Verboten.'; exit; }
  $scope=$me['scope']??'all'; if($scope!=='all'){ $sp=realpath(DATA_DIR.DIRECTORY_SEPARATOR.$scope); if($sp===false||strpos($full,rtrim($sp,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR)!==0){ http_response_code(403); echo 'Kein Zugriff.'; exit; } }
  $size=filesize($full);

  header('X-Content-Type-Options: nosniff');
  header('Content-Type: application/octet-stream');
  header('Content-Disposition: attachment; filename="'.basename($full).'"');
  header('Content-Length: '.$size);
  header('Cache-Control: private, max-age=600');
  header('Accept-Ranges: none');

  while (ob_get_level()) { @ob_end_clean(); }
  @ini_set('zlib.output_compression','0');
  @set_time_limit(0);
  ignore_user_abort(true);
  session_write_close();

  $fp = @fopen($full, 'rb');
  if ($fp === false) { http_response_code(500); echo 'Lesefehler.'; exit; }

  logDownload($me['username']??'?', 'file:'.$req, (int)$size);

  $chunk = 8 * 1024 * 1024;
  while (!feof($fp)) { echo fread($fp,$chunk); flush(); }
  fclose($fp);
  exit;
}

/* ZIP-DOWNLOAD + LOG */
if($me && isset($_GET['zip'])){
  $req=(string)$_GET['zip']; $allowed=$me['scope']??'all'; $scope=$allowed==='all'?$req:$allowed; if($scope==='') $scope=$allowed;
  if($scope!=='all' && !isSafeRelPath($scope)){ http_response_code(400); echo 'Ungültiger Pfad.'; exit; }
  $root=$scope==='all'?DATA_DIR:DATA_DIR.DIRECTORY_SEPARATOR.$scope;
  $rootReal=realpath($root); $baseReal=realpath(DATA_DIR);
  if($rootReal===false || $baseReal===false || !is_dir($rootReal) || ($rootReal!==$baseReal && strpos($rootReal,rtrim($baseReal,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR)!==0)){ http_response_code(404); echo 'Ordner nicht gefunden.'; exit; }
  $root=$rootReal;
  $tmp=sys_get_temp_dir().DIRECTORY_SEPARATOR.'dl_'.bin2hex(random_bytes(6)).'.zip'; $za=new ZipArchive();
  if($za->open($tmp,ZipArchive::CREATE)!==true){ http_response_code(500); echo 'ZIP konnte nicht erstellt werden.'; exit; }
  $tot=0; $added=0; $baseLen=strlen($root)+1; $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS));
  foreach($it as $f){ if($f->isFile()){ $bn=$f->getFilename(); if($bn[0]==='.') continue; $tot+=$f->getSize(); if($tot>2*1024*1024*1024){ $za->close(); @unlink($tmp); http_response_code(413); echo 'ZIP zu groß.'; exit; }
    $local=substr($f->getPathname(),$baseLen); $za->addFile($f->getPathname(), ($scope==='all'?'all/':$scope.'/').$local); $added++; } }
  $za->close();
  if($added===0 || !is_file($tmp)){ @unlink($tmp); http_response_code(404); echo 'Keine Dateien zum Packen vorhanden.'; exit; }

  $name = ($scope==='all'?'alle-dateien':$scope).'-'.date('Ymd_His').'.zip';
  $size = filesize($tmp);

  header('X-Content-Type-Options: nosniff');
  header('Content-Type: application/zip');
  header('Content-Disposition: attachment; filename="'.sanitizeFilename($name).'"');
  header('Content-Length: '.$size);
  header('Cache-Control: private, max-age=600');
  header('Accept-Ranges: none');

  while (ob_get_level()) { @ob_end_clean(); }
  @ini_set('zlib.output_compression','0');
  @set_time_limit(0);
  ignore_user_abort(true);
  session_write_close();

  $fp=@fopen($tmp,'rb'); if($fp===false){ http_response_code(500); echo 'ZIP Lesefehler.'; @unlink($tmp); exit; }

  logDownload($me['username']??'?', 'zip:'.$scope, (int)$size);

  $chunk = 8 * 1024 * 1024;
  while (!feof($fp)) { echo fread($fp,$chunk); flush(); }
  fclose($fp);
  @unlink($tmp);
  exit;
}

/* AUTO-PURGE */
$adminMsg=null; $uploadMsg=null; $shareSnippet=null; $purgeNotices=[];
$isAdmin = $me && (($me['role']??'user')==='admin');
if($isAdmin && AUTO_PURGE_EXPIRED){
  $now=time(); foreach($users as $u){ $scope=$u['scope']??'all'; $exp=$u['expires']??''; if($scope==='all'||$exp===''||!isSafeScope((string)$scope)) continue;
    $ts=strtotime($exp.' 23:59:59'); if($ts!==false && $now>$ts+(PURGE_GRACE_DAYS*86400)){ if(!scopeUsedByOthers($users,$scope,$u['username'])){ $dir=DATA_DIR.DIRECTORY_SEPARATOR.$scope; if(is_dir($dir)&&rrmdir($dir)) $purgeNotices[]="Ordner /files/{$scope} wegen Ablauf gelöscht."; } } }
}

/* USER MGMT: speichern */
if($isAdmin && ($_POST['action']??'')==='create_user' && csrf_ok((string)($_POST['csrf']??''))){
  $username=trim((string)($_POST['new_username']??'')); $password=(string)($_POST['new_password']??'');
  $scopeSel=(string)($_POST['new_scope_select']??'all'); $scopeNew=trim((string)($_POST['new_scope_custom']??'')); $scope=$scopeSel==='__custom__'?($scopeNew!==''?$scopeNew:'all'):$scopeSel;
  $role=(string)($_POST['new_role']??'user'); $expires=trim((string)($_POST['new_expires']??''));
  if($username===''){ $adminMsg='Benutzername fehlt.'; }
  elseif(!isSafeScope($scope)){ $adminMsg='Ungültiger Ordnername (nur Buchstaben, Ziffern, Punkt, Bindestrich, Unterstrich).'; }
  else{
    $existing=findUser($users,$username); $rec=$existing?:['username'=>$username];
    if($password!==''){ $rec['password_hash']=password_hash($password,PASSWORD_BCRYPT); }
    if(empty($rec['password_hash'])){ $adminMsg='Bitte Passwort setzen (bei neuem Nutzer).'; }
    else{
      $rec['role']=in_array($role,['admin','user'],true)?$role:'user'; $rec['scope']=$scope!==''?$scope:'all'; if($expires!=='') $rec['expires']=$expires; else unset($rec['expires']);
      upsertUser($users,$rec);
      if(!saveUsers($users)){ $adminMsg='Nutzer konnten nicht gespeichert werden (Schreibfehler).'; }
      else{
        if($rec['scope']!=='all'){ ensureDir(DATA_DIR); @mkdir(DATA_DIR.DIRECTORY_SEPARATOR.$rec['scope'],0755,true); }
        $adminMsg='Nutzer gespeichert.';
        if($password!=='' && $username!=='admin'){
          $_SESSION['last_share']=['username'=>$username,'password'=>$password,'scope'=>$rec['scope'],'expires'=>$expires];
          $scopeText=($rec['scope']==='all')?'alle freigegebenen Dateien':('Ordner: /files/'.$rec['scope']);
          $expText=isset($rec['expires'])&&$rec['expires']!==''?("\nGültig bis: ".$rec['expires']):'';
          $shareSnippet="Hallo,\n\nhier ist dein Zugang zum Downloadbereich:\n\nLink: ".share_base_url()."\nBenutzername: ".$rec['username']."\nPasswort: ".$password."\nSichtbar: ".$scopeText.$expText."\n\nBeste Grüße\nMax Liebscher";
        }
      }
    }
  }
}

/* USER MGMT: löschen */
if($isAdmin && ($_POST['action']??'')==='delete_user' && csrf_ok((string)($_POST['csrf']??''))){
  $uName=(string)($_POST['del_username']??''); $withData=isset($_POST['del_with_data'])&&$_POST['del_with_data']==='1';
  if($uName==='admin'){ $adminMsg='Admin kann nicht gelöscht werden.'; }
  else{ $vict=findUser($users,$uName); if(!$vict){ $adminMsg='Nutzer nicht gefunden.'; }
    else{ $sc=(string)($vict['scope']??'all'); $ok=deleteUserRecord($users,$uName);
      if($ok && saveUsers($users)){
        if(($_SESSION['last_share']['username']??'')===$uName) unset($_SESSION['last_share']);
        $adminMsg='Nutzer gelöscht.';
        if($withData && $sc!=='all' && isSafeScope($sc) && !scopeUsedByOthers($users,$sc)){ $dir=DATA_DIR.DIRECTORY_SEPARATOR.$sc; if(is_dir($dir)&&rrmdir($dir)) $adminMsg.=" Ordner /files/{$sc} entfernt."; }
      } elseif($ok) { $adminMsg='Nutzerliste konnte nicht gespeichert werden.'; } } }
}

/* USER MGMT: Passwort zurücksetzen (ohne Share für admin) */
if($isAdmin && ($_POST['action']??'')==='reset_password' && csrf_ok((string)($_POST['csrf']??''))){
  $uname=(string)($_POST['rp_username']??''); $u=findUser($users,$uname);
  if(!$u){ $adminMsg='Nutzer nicht gefunden.'; }
  else{
    $new = randPassword(12);
    $u['password_hash']=password_hash($new,PASSWORD_BCRYPT);
    upsertUser($users,$u);
    if(!saveUsers($users)){ $adminMsg='Passwort konnte nicht gespeichert werden.'; }
    else{
      if($uname!=='admin'){ $_SESSION['last_share']=['username'=>$u['username'],'password'=>$new,'scope'=>$u['scope']??'all','expires'=>$u['expires']??'']; }
      $adminMsg='Passwort zurückgesetzt.';
    }
  }
}

/* ADMIN: einzelne Datei löschen */
if ($isAdmin && ($_POST['action']??'')==='delete_file' && csrf_ok((string)($_POST['csrf']??''))) {
  $rel = (string)($_POST['file'] ?? '');
  if (!isSafeRelPath($rel) || hasDotPathSegment($rel)) {
    $adminMsg = 'Ungültiger Pfad.';
  } else {
    $full = realpath(DATA_DIR . DIRECTORY_SEPARATOR . $rel);
    $base = realpath(DATA_DIR);
    if ($full===false || $base===false || basename($full)[0]==='.' || strpos($full, rtrim($base, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)!==0 || !is_file($full)) {
      $adminMsg = 'Datei nicht gefunden.';
    } else {
      if (@unlink($full)) $adminMsg = 'Datei gelöscht: ' . basename($rel);
      else $adminMsg = 'Konnte Datei nicht löschen.';
    }
  }
}

/* STANDARD-UPLOAD (AJAX) – Upload nach "all" blocken */
$isAjaxUpload = (($_GET['ajax']??'')==='upload');
if($isAjaxUpload || ($isAdmin && ($_POST['action']??'')==='upload_files')){
  if(!$isAdmin){
    if($isAjaxUpload){ http_response_code(403); header('Content-Type: application/json'); echo json_encode(['ok'=>false,'message'=>'Keine Berechtigung.']); exit; }
  } elseif(!csrf_ok((string)($_POST['csrf']??''))){
    $uploadMsg = empty($_POST) && empty($_FILES) ? 'Upload zu groß (PHP post_max_size überschritten) oder CSRF ungültig.' : 'CSRF ungültig.';
    if($isAjaxUpload){ http_response_code(403); header('Content-Type: application/json'); echo json_encode(['ok'=>false,'message'=>$uploadMsg]); exit; }
  } else {
    $targetUser=(string)($_POST['target_user']??''); $target=null;

    if($targetUser==='__myscope__') {
      $target = $me['scope'] ?? 'all';
    } elseif($targetUser==='__global__') {
      $uploadMsg = 'Upload in den globalen Bereich „all“ ist deaktiviert.';
    } elseif($targetUser!=='') {
      $u = findUser($users,$targetUser);
      if($u) $target = $u['scope'] ?? 'all';
      else   $uploadMsg = 'Zielnutzer existiert nicht.';
    } else {
      $uploadMsg = 'Kein Ziel gewählt.';
    }

    if ($target===null) { /* Fehler bereits gesetzt */ }
    elseif (strtolower((string)$target)==='all') { $uploadMsg = 'Upload in „all“ ist deaktiviert.'; }
    elseif (!isSafeScope((string)$target)) { $uploadMsg = 'Ungültiger Zielordner.'; }

    if($uploadMsg===null){
      ensureDir(DATA_DIR);
      $dest=DATA_DIR.DIRECTORY_SEPARATOR.$target;
      if(!is_dir($dest) && !@mkdir($dest,0755,true)) $uploadMsg='Zielordner konnte nicht erstellt werden.';
      else{
        $baseReal = realpath(DATA_DIR);
        $destReal = realpath($dest);
        if($baseReal===false || $destReal===false || strpos($destReal, rtrim($baseReal, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR)!==0){
          $uploadMsg='Zielordner außerhalb des Datenbereichs.';
        } else {
          $maxPost=iniBytes((string)ini_get('post_max_size')); $maxFile=iniBytes((string)ini_get('upload_max_filesize')); $phpLimit=min($maxPost,$maxFile);
          $ok=0; $errs=[]; foreach(($_FILES['files']['name']??[]) as $i=>$name){
            if(($_FILES['files']['error'][$i]??UPLOAD_ERR_NO_FILE)===UPLOAD_ERR_NO_FILE) continue;
            $err=(int)$_FILES['files']['error'][$i]; $size=(int)$_FILES['files']['size'][$i]; $tmp=(string)$_FILES['files']['tmp_name'][$i];
            $orig=sanitizeFilename((string)$name);
            if($err!==UPLOAD_ERR_OK){ $errs[]="$orig: Upload-Fehler ($err)"; continue; }
            if($phpLimit>0 && $size>$phpLimit){ $errs[]="$orig: größer als PHP-Limit (".humanSize($phpLimit).")"; continue; }
            if(!isSafeRelPath($orig) || isForbiddenFilename($orig)){ $errs[]="$orig: ungültiger Dateiname oder Dateityp nicht erlaubt"; continue; }
            $targetPath=$destReal.DIRECTORY_SEPARATOR.$orig; $p=strrpos($orig,'.'); $nameOnly=$p!==false?substr($orig,0,$p):$orig; $ext=$p!==false?substr($orig,$p):''; $n=1;
            while(file_exists($targetPath)){ $targetPath=$destReal.DIRECTORY_SEPARATOR.$nameOnly." ($n)".$ext; $n++; }
            if(!move_uploaded_file($tmp,$targetPath)){ $errs[]="$orig: konnte nicht verschoben werden"; continue; }
            @chmod($targetPath,0644); $ok++;
          }
          $uploadMsg=$ok." Datei(en) hochgeladen".($errs?"; Fehler: ".implode(' | ',$errs):".");
          if($isAjaxUpload){ header('Content-Type: application/json'); echo json_encode(['ok'=>empty($errs),'message'=>$uploadMsg]); exit; }
        }
      }
    }
    if($isAjaxUpload){ http_response_code(400); header('Content-Type: application/json'); echo json_encode(['ok'=>false,'message'=>$uploadMsg??'Upload fehlgeschlagen.']); exit; }
  }
}

/* DL-COUNTS aus Log */
$dlCountFile=[]; $dlCountZip=[];
if(is_file(LOG_FILE)){
  foreach(file(LOG_FILE, FILE_IGNORE_NEW_LINES|FILE_SKIP_EMPTY_LINES) as $line){
    $p=explode("\t",$line); if(count($p)<5) continue; $what=$p[3]??'';
    if(strpos($what,'file:')===0){ $k=substr($what,5); $dlCountFile[$k]=($dlCountFile[$k]??0)+1; }
    elseif(strpos($what,'zip:')===0){ $sc=substr($what,4); $dlCountZip[$sc]=($dlCountZip[$sc]??0)+1; }
  }
}

/* ===== UI ===== */
?><!doctype html>
<html lang="de"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?=h(SITE_TITLE)?></title>
<style>
:root { --bg:#0b0b0c; --card:#15161a; --muted:#9aa0a6; --fg:#e8eaed; --accent:<?=h(BRAND_HEX)?>; }
*{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,Segoe UI,Roboto,Arial}
.wrap{max-width:980px;margin:4vh auto 8vh;padding:24px}
.brand{display:flex;align-items:center;gap:16px;margin-bottom:10px}
.brand img{height:46px}
.brand h1{margin:0;font-size:18px;letter-spacing:.5px;color:var(--muted)}
.card{background:var(--card);border:1px solid #2a2d33;border-radius:14px;padding:22px;box-shadow:0 10px 30px rgba(0,0,0,.25)}
h2{margin:.25rem 0 12px;font-size:20px}
label{display:block;font-size:14px;color:var(--muted);margin:.4rem 0 .25rem}
p.muted{color:var(--muted);margin:.25rem 0 1rem}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{padding:10px 8px;border-bottom:1px solid #2a2d33}
th{font-weight:600;text-align:left;color:var(--muted);font-size:14px}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
.row{display:flex;gap:12px;align-items:center;flex-wrap:wrap}
input[type=text],input[type=password],input[type=date],select,textarea{width:100%;padding:12px 14px;border:1px solid #2a2d33;border-radius:10px;background:#0f1115;color:var(--fg)}
textarea{min-height:140px;resize:vertical}
button{padding:10px 14px;border:1px solid #2a2d33;background:#0f1115;color:var(--fg);border-radius:10px;cursor:pointer} button:hover{background:#11141a}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.small{font-size:14px;color:var(--muted)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.badge{display:inline-block;padding:2px 8px;border:1px solid #2a2d33;border-radius:999px;font-size:12px;color:var(--muted)}
hr{border:0;border-top:1px solid #2a2d33;margin:16px 0}
.notice{padding:10px 12px;border:1px solid #2a2d33;border-radius:10px;background:#101217;margin:.5rem 0;color:#cde}
.error{color:#ff6b6b}
.drop{border:1px dashed #2a2d33;border-radius:10px;padding:14px;text-align:center;background:#0f1115}
.drop.drag{background:#12151b}
summary{cursor:pointer}
details.accord{padding-top:4px}
details.accord + details.accord{margin-top:18px;padding-top:18px;border-top:1px solid #2a2d33}
@media (max-width:820px){ .grid{grid-template-columns:1fr} .brand img{height:40px} }
.copybtn{margin-top:8px}
</style>

<div class="wrap">
  <div class="brand">
    <?php if(is_file(__DIR__ . '/' . LOGO_PATH)): ?><img src="<?=h(LOGO_PATH)?>" alt="Logo"><?php endif; ?>
    <h1><?=h(SITE_TITLE)?></h1>
  </div>

  <div class="card">
<?php if(!$me): ?>
    <h2>Anmelden</h2>
    <p class="muted">Bitte einloggen, um Dateien herunterzuladen.</p>
    <?php if (!empty($loginError)): ?><p class="error"><?=h($loginError)?></p><?php endif; ?>
    <form method="post" autocomplete="off"><input type="hidden" name="action" value="login">
      <label>Benutzername</label><input type="text" name="user" required>
      <label>Passwort</label><input type="password" name="pass" required>
      <div class="row" style="margin-top:8px"><button type="submit">Anmelden</button></div>
    </form>
    <p class="small">Tipp: Link zu dieser Seite teilen und Zugangsdaten separat schicken.</p>
<?php else: ?>
    <div class="topbar"><h2>Übersicht</h2><div><span class="badge"><?=h($me['username'])?><?= ($me['role']==='admin'?' • Admin':'') ?></span> &nbsp; <a class="small" href="?logout=1">Abmelden</a></div></div>

    <?php if($isAdmin): ?>
      <?php
        $chunkDir=__DIR__.'/.chunks';
        $sys=['php'=>PHP_VERSION,'upload_max_filesize'=>ini_get('upload_max_filesize'),'post_max_size'=>ini_get('post_max_size'),'memory_limit'=>ini_get('memory_limit'),'max_execution_time'=>ini_get('max_execution_time'),'max_input_time'=>ini_get('max_input_time')];
        $paths=[['label'=>'/share/files','path'=>DATA_DIR,'exists'=>is_dir(DATA_DIR),'writable'=>is_dir(DATA_DIR)&&is_writable(DATA_DIR)],
                ['label'=>'/share/.chunks','path'=>$chunkDir,'exists'=>is_dir($chunkDir),'writable'=>is_dir($chunkDir)&&is_writable($chunkDir)],
                ['label'=>'/share/logs','path'=>LOG_DIR,'exists'=>is_dir(LOG_DIR),'writable'=>is_dir(LOG_DIR)||is_writable(__DIR__)],
                ['label'=>'users.json','path'=>USERS_FILE,'exists'=>is_file(USERS_FILE),'writable'=>is_writable(USERS_FILE)]];
        $free=@disk_free_space(DATA_DIR) ?: @disk_free_space(__DIR__);
        $phpLimits="upload_max_filesize={$sys['upload_max_filesize']}, post_max_size={$sys['post_max_size']}";
        $tooLow=(iniBytes($sys['upload_max_filesize'])<256*1024*1024)||(iniBytes($sys['post_max_size'])<256*1024*1024);
        $userIni="upload_max_filesize = 5G\npost_max_size = 5G\nmax_file_uploads = 100\nmemory_limit = 512M\nmax_execution_time = 0\nmax_input_time = 0\n";
      ?>

      <!-- Upload -->
      <details id="sec-upload" class="accord" open>
        <summary><strong>Datei‑Upload</strong> <span class="small">(Standard oder großer Upload)</span></summary>
        <div class="row" style="gap:18px;margin:.25rem 0 1rem">
          <label><input type="radio" name="upmode" value="simple" checked> Standard‑Upload</label>
          <label><input type="radio" name="upmode" value="chunk"> Großer Upload (Chunks)</label>
        </div>
        <div id="upHint" class="small" style="margin:-6px 0 10px;color:#9aa0a6">Standard‑Upload: schnelle Einzelrequests (kein Resume bei Abbruch).</div>

        <!-- Standard -->
        <div id="uiSimple">
          <?php if($uploadMsg): ?><div class="notice"><?=h($uploadMsg)?></div><?php endif; ?>
          <form id="simpleForm" onsubmit="return false" enctype="multipart/form-data">
            <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
            <label>Ziel</label>
            <select name="target_user" id="simpleTarget">
              <?php if(($me['scope']??'all')!=='all'): ?>
                <option value="__myscope__">mein Scope (<?=h($me['scope'])?>)</option>
              <?php endif; ?>
              <?php foreach($users as $u): if(($u['scope']??'all')==='all') continue; ?>
                <option value="<?=h($u['username'])?>"><?=h($u['username'])?> → /files/<?=h($u['scope'])?></option>
              <?php endforeach; ?>
            </select>

            <label style="margin-top:.5rem">Dateien auswählen</label>
            <div id="dropSimple" class="drop">Dateien hierher ziehen / tippen zum Auswählen</div>
            <input type="file" id="simpleFiles" multiple style="display:none">
            <div id="simpleList" class="small" style="margin-top:.5rem;color:#9aa0a6">Keine Dateien ausgewählt.</div>
            <div class="row" style="margin-top:.5rem">
              <button id="simpleStartBtn" type="button" disabled>Hochladen</button>
              <button id="simpleCancelBtn" type="button" disabled>Auswahl löschen</button>
            </div>
            <div id="simpleStatus" class="small" style="margin-top:.5rem">Bereit.</div>
            <progress id="simpleProg" value="0" max="100" style="width:100%;margin-top:.25rem;display:none"></progress>
            <p class="small">Serverlimit: <?=$phpLimits?>. Für GB‑Uploads ggf. `.user.ini` anpassen.</p>
          </form>
        </div>

        <!-- Chunk -->
        <div id="uiChunk" style="display:none">
          <form id="chunkForm" onsubmit="return false;">
            <input type="hidden" name="csrf" id="csrfChunk" value="<?=h($_SESSION['csrf'])?>">
            <label>Ziel</label>
            <select id="chunkTarget">
              <?php if(($me['scope']??'all')!=='all'): ?>
                <option value="__myscope__">mein Scope (<?=h($me['scope'])?>)</option>
              <?php endif; ?>
              <?php foreach($users as $u): if(($u['scope']??'all')==='all') continue; ?>
                <option value="<?=h($u['username'])?>"><?=h($u['username'])?> → /files/<?=h($u['scope'])?></option>
              <?php endforeach; ?>
            </select>

            <label style="margin-top:.5rem">Datei auswählen</label>
            <div id="dropChunk" class="drop">Große Datei hierher ziehen / tippen zum Auswählen</div>
            <input type="file" id="chunkFile" multiple style="display:none">
            <div id="chunkPickList" class="small" style="margin-top:.5rem;color:#9aa0a6">Keine Datei ausgewählt.</div>

            <p class="small" style="margin:.5rem 0">Großer Upload (Chunks): Datei wird in Teile (z. B. 8 MB) zerlegt, einzeln übertragen und am Server wieder zusammengesetzt. Stabiler bei Abbrüchen; Resume/Speed/ETA aktiv.</p>
            <div class="row" style="margin-top:.5rem;gap:8px">
              <button type="button" onclick="startChunk()">Upload starten</button>
              <button type="button" id="chunkPauseBtn" onclick="pauseChunk()" disabled>Pause</button>
              <button type="button" id="chunkResumeBtn" onclick="resumeChunk()" disabled>Resume</button>
              <button type="button" id="chunkCancelBtn" onclick="cancelChunk()" disabled>Abbrechen</button>
            </div>
            <div id="chunkStatus" class="small" style="margin-top:.5rem">Warte auf Start …</div>
            <div id="chunkMeta" class="small" style="margin-top:.25rem;color:#9aa0a6">0% • – MB/s • ETA –:–– • 0 / 0</div>
            <progress id="chunkProg" value="0" max="100" style="width:100%;margin-top:.5rem"></progress>
          </form>
        </div>
      </details>

      <!-- Nutzerkonten -->
      <details id="sec-users" class="accord" open>
        <summary><strong>Nutzerkonten</strong> <span class="small">(Anlegen, Löschen, Teilen)</span></summary>

        <?php if($adminMsg): ?><div class="notice"><?=h($adminMsg)?></div><?php endif; ?>

        <div class="grid">
          <form method="post" autocomplete="off">
            <input type="hidden" name="action" value="create_user"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
            <h3 style="margin:.25rem 0 .5rem">Nutzer speichern</h3>
            <label>Benutzername</label><input type="text" name="new_username" placeholder="z. B. kunde-a" required>
            <label>Passwort <span class="small">(nur ausfüllen, wenn neu/ändern)</span></label><input type="password" name="new_password" placeholder="••••••••">
            <label>Scope‑Ordner (Zugriffsbereich)</label>
            <?php $scopes=listScopesOnDisk(); ?>
            <select name="new_scope_select" id="scopeSelect">
              <?php foreach($scopes as $sc): ?><option value="<?=h($sc)?>"><?=h($sc==='all'?'all (alle freigegebenen Dateien)':'/files/'.$sc)?></option><?php endforeach; ?>
              <option value="__custom__">Neuer Ordner …</option>
            </select>
            <input type="text" name="new_scope_custom" id="scopeCustom" placeholder="neuer-ordnername" style="display:none;margin-top:8px">
            <label>Rolle</label><select name="new_role"><option value="user">user</option><option value="admin">admin</option></select>
            <label>Ablaufdatum <span class="small">(optional)</span></label><input type="date" name="new_expires"><p class="small">Nach diesem Datum kann sich der Nutzer nicht mehr einloggen.</p>
            <button type="submit">Speichern</button>
          </form>

          <form method="post">
            <input type="hidden" name="action" value="delete_user"><input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
            <h3 style="margin:.25rem 0 .5rem">Nutzer löschen</h3>
            <label>Nutzer auswählen</label>
            <select name="del_username" id="delUserSelect">
              <option value="">— auswählen —</option>
              <?php foreach($users as $u): if(($u['username']??'')==='admin') continue; ?><option value="<?=h($u['username'])?>" data-scope="<?=h($u['scope']??'all')?>"><?=h($u['username'])?></option><?php endforeach; ?>
            </select>
            <p class="small" id="delScopeHint">Scope: —</p>
            <label><input type="checkbox" name="del_with_data" value="1" <?= DELETE_DATA_WITH_USER_DEFAULT?'checked':''; ?>> Ordner dieses Nutzers unter <code>/files/&lt;scope&gt;</code> mit löschen (irreversibel)</label>
            <button type="submit" style="margin-top:.5rem">Löschen</button>
            <p class="small">Wenn mehrere Nutzer denselben Scope teilen, wird der Ordner nicht entfernt.</p>
          </form>

          <form method="post">
            <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
            <input type="hidden" name="action" value="reset_password">
            <hr>
            <h3 style="margin:.25rem 0 .5rem">Passwort zurücksetzen & anzeigen</h3>
            <div class="row">
              <select name="rp_username">
                <?php foreach($users as $u): if(($u['username']??'')==='admin') continue; ?>
                  <?php $sc=$u['scope']??'all'; $label=$u['username'].($sc==='all'?' (Scope: all – intern, kein Uploadziel)':' (Scope: '.$sc.')'); ?>
                  <option value="<?=h($u['username'])?>"><?=h($label)?></option>
                <?php endforeach; ?>
              </select>
              <button type="submit">Neues Passwort generieren</button>
            </div>
            <p class="small">Erzeugt ein zufälliges Passwort, speichert den Hash und zeigt das Klartext‑PW in der Share‑Vorlage unten.</p>
          </form>
        </div>

        <?php
          // Share-Vorlage aus Session nur zeigen, wenn NICHT admin
          if($shareSnippet===null && isset($_SESSION['last_share']) && is_array($_SESSION['last_share']) && ($_SESSION['last_share']['username']??'')!=='admin'){
            $ls=$_SESSION['last_share']; $scopeText=($ls['scope']==='all')?'alle freigegebenen Dateien':('Ordner: /files/'.$ls['scope']); $expText=!empty($ls['expires'])?("\nGültig bis: ".$ls['expires']):'';
            $shareSnippet="Hallo,\n\nhier ist Ihr Zugang zum Downloadbereich:\n\nLink: ".share_base_url()."\nBenutzername: ".$ls['username']."\nPasswort: ".$ls['password']."\nSichtbar: ".$scopeText.$expText."\n\nBeste Grüße\nDein Name";
          }
        ?>
        <?php if($shareSnippet!==null): ?>
          <hr><h3 style="margin:.25rem 0 .5rem">Share‑Vorlage (zuletzt generiert)</h3>
          <textarea id="shareArea"><?=h($shareSnippet)?></textarea>
          <button class="copybtn" type="button" onclick="copyShare()">Text kopieren</button>
        <?php endif; ?>

        <hr>
        <h3 style="margin:.25rem 0 .5rem">Share‑Vorlage generieren</h3>
        <div class="row">
          <select id="shareUserSel">
            <?php foreach($users as $u): if(($u['username']??'')==='admin') continue; ?>
              <?php $sc=$u['scope']??'all'; $label=$u['username'].($sc==='all'?' (Scope: all)':' (Scope: '.$sc.')'); ?>
              <option value="<?=h($u['username'])?>" data-scope="<?=h($sc)?>" data-exp="<?=h($u['expires']??'')?>"><?=h($label)?></option>
            <?php endforeach; ?>
          </select>
          <button type="button" onclick="buildShare()">Vorlage anzeigen</button>
        </div>
        <textarea id="shareAreaGen" style="margin-top:8px;display:none"></textarea>
        <button id="shareCopyGen" class="copybtn" type="button" style="display:none" onclick="copyShareGen()">Text kopieren</button>

        <hr>
        <h3 style="margin:.25rem 0 .5rem">Bestehende Nutzer</h3>
        <table>
          <thead><tr><th>Username</th><th>Rolle</th><th>Scope</th><th>Ablauf</th><th>Aktionen</th></tr></thead>
          <tbody>
            <?php foreach($users as $u): ?>
              <tr>
                <td><?=h($u['username'])?></td><td><?=h($u['role']??'user')?></td><td><?=h($u['scope']??'all')?></td><td><?=h($u['expires']??'')?></td>
                <td><?php if(($u['scope']??'all')!=='all'): ?><a href="?zip=<?=rawurlencode($u['scope'])?>">Alles als ZIP</a><?php elseif(($me['scope']??'all')==='all'): ?><a href="?zip=all">Alles als ZIP</a><?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </details>

      <!-- Systemcheck -->
      <details id="sec-system" class="accord">
        <summary><strong>Systemcheck</strong> <span class="small">(Rechte, Limits, Reachability)</span></summary>
        <?php foreach(($purgeNotices??[]) as $n): ?><div class="notice"><?=h($n)?></div><?php endforeach; ?>
        <table><thead><tr><th>Check</th><th>Status</th><th>Details</th></tr></thead><tbody>
          <tr><td>PHP‑Version</td><td><?=version_compare($sys['php'],'8.0','>=')?'OK':'Hinweis'?></td><td><?=$sys['php']?> (empf. ≥ 8.0)</td></tr>
          <tr><td>Limits</td><td>Info</td><td><?=$phpLimits?>, memory_limit=<?=$sys['memory_limit']?>, max_execution_time=<?=$sys['max_execution_time']?>, max_input_time=<?=$sys['max_input_time']?></td></tr>
          <?php foreach($paths as $p): ?><tr><td><?=h($p['label'])?></td><td><?=($p['exists']&&$p['writable'])?'OK':'Problem'?></td><td>Pfad: <code><?=h($p['path'])?></code> – <?=$p['exists']?'existiert':'fehlt'?>, <?=$p['writable']?'schreibbar':'nicht schreibbar'?></td></tr><?php endforeach; ?>
          <tr><td>Freier Speicher</td><td><?=$free>0?'OK':'Problem'?></td><td><?=$free>0?sprintf('%.1f GB',$free/1024/1024/1024):'n/a'?></td></tr>
          <tr><td>chunk.php erreichbar</td><td id="probeStatus">–</td><td><button type="button" onclick="probeChunk()">Probe starten</button> <span class="small">Wenn Fehler: in <code>/share/.htaccess</code> <code>RewriteEngine Off</code>.</span></td></tr>
        </tbody></table>
        <?php if($tooLow): ?><div class="notice"><strong>Empfehlung:</strong> <code>.user.ini</code> in <code>/share/</code>:<pre style="white-space:pre-wrap;line-height:1.4;margin-top:8px"><?=h($userIni)?></pre></div><?php endif; ?>
      </details>
    <?php endif; ?>

    <?php $files=listFilesForViewer($me); ?>
    <?php if(!$files): ?>
      <p class="muted">Noch keine Dateien vorhanden. Lege Dateien in <code>/share/files<?=($me['scope']!=='all'?'/'.h($me['scope']):'')?></code> ab.</p>
    <?php else: ?>
      <table>
        <thead>
          <tr>
            <th>Datei</th><th>Größe</th><th>Geändert</th><?php if($isAdmin): ?><th>DLs</th><?php endif; ?>
            <th></th><?php if($isAdmin): ?><th></th><?php endif; ?>
          </tr>
        </thead>
        <tbody>
          <?php foreach($files as $f): ?>
            <tr>
              <td><?=h($f['name'])?></td>
              <td><?=h(humanSize((int)$f['size']))?></td>
              <td><?=date('d.m.Y H:i',(int)$f['mtime'])?></td>
              <?php if($isAdmin): ?><td><?= (int)($dlCountFile[$f['name']] ?? 0) ?></td><?php endif; ?>
              <td><a href="?d=<?=rawurlencode($f['name'])?>">Download</a></td>
              <?php if($isAdmin): ?>
              <td>
                <form method="post" onsubmit="return confirm('„' + this.elements.file.value.split('/').pop() + '“ wirklich löschen?');" style="display:inline">
                  <input type="hidden" name="action" value="delete_file">
                  <input type="hidden" name="csrf" value="<?=h($_SESSION['csrf'])?>">
                  <input type="hidden" name="file" value="<?=h($f['name'])?>">
                  <button type="submit">Löschen</button>
                </form>
              </td>
              <?php endif; ?>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
      <?php $myScope=$me['scope']??'all'; $zipC=(int)($dlCountZip[$myScope]??0); ?>
      <?php if($myScope!=='all'): ?>
        <p style="margin-top:8px"><a href="?zip=<?=h($myScope)?>">Alles als ZIP herunterladen</a><?php if($isAdmin):?> <span class="small">• DLs: <?=$zipC?></span><?php endif;?></p>
      <?php elseif(($me['role']??'user')==='admin'): ?>
        <p style="margin-top:8px"><a href="?zip=all">Alle Dateien als ZIP herunterladen</a><?php if($isAdmin):?> <span class="small">• DLs: <?= (int)($dlCountZip['all']??0) ?></span><?php endif;?></p>
      <?php endif; ?>
    <?php endif; ?>
<?php endif; ?>
  </div>
</div>

<script>
/* Akkordeon-Zustände */
(function(){const k='dl_details_state';const load=()=>{try{return JSON.parse(localStorage.getItem(k)||'{}')}catch(_){return{}}};const save=s=>localStorage.setItem(k,JSON.stringify(s));const st=load();document.querySelectorAll('details.accord').forEach(d=>{const id=d.id||Math.random().toString(36).slice(2);d.id=id;if(st[id]!==undefined)d.open=!!st[id];d.addEventListener('toggle',()=>{st[id]=d.open;save(st);});});})();

/* Scope Custom + Del-Hinweis */
(function(){const sel=document.getElementById('scopeSelect'), custom=document.getElementById('scopeCustom'); if(sel){function t(){custom.style.display=sel.value==='__custom__'?'block':'none'} sel.addEventListener('change',t); t();}
const dsel=document.getElementById('delUserSelect'), hint=document.getElementById('delScopeHint'); if(dsel&&hint){function u(){const o=dsel.options[dsel.selectedIndex];hint.textContent='Scope: '+(o?(o.getAttribute('data-scope')||'all'):'—');} dsel.addEventListener('change',u); u();}})();

/* Umschalter + Hinweistext */
(function(){const r=document.querySelectorAll('input[name="upmode"]'),h=document.getElementById('upHint'),s=document.getElementById('uiSimple'),c=document.getElementById('uiChunk'); function a(){const m=(document.querySelector('input[name="upmode"]:checked')||{}).value||'simple'; if(s)s.style.display=(m==='simple')?'block':'none'; if(c)c.style.display=(m==='chunk')?'block':'none'; if(h)h.textContent=(m==='chunk')?'Großer Upload (Chunks): Datei wird in Teile (z. B. 8 MB) zerlegt, einzeln übertragen und am Server nahtlos zusammengesetzt. Stabiler bei Abbrüchen, mit Resume/Speed/ETA.':'Standard‑Upload: schnelle Einzelrequests (kein Resume bei Abbruch).'; } r.forEach(x=>x.addEventListener('change',a)); a();})();

/* Share kopieren & generieren */
function copyShare(){const ta=document.getElementById('shareArea'); if(!ta)return; ta.select(); ta.setSelectionRange(0,99999); try{document.execCommand('copy');}catch(e){}}
function buildShare(){const sel=document.getElementById('shareUserSel'); if(!sel)return; const opt=sel.options[sel.selectedIndex],user=opt.value,scope=opt.getAttribute('data-scope')||'all',exp=opt.getAttribute('data-exp')||''; const scopeText=(scope==='all')?'alle freigegebenen Dateien':('Ordner: /files/'+scope);
let pw=''; <?php if(isset($_SESSION['last_share']['password'])): ?> const lastU=<?=json_encode($_SESSION['last_share']['username']??'', JSON_HEX_TAG|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP)?>, lastP=<?=json_encode($_SESSION['last_share']['password']??'', JSON_HEX_TAG|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP)?>; if(user===lastU) pw=lastP; <?php endif; ?>
const expText=exp?("\nGültig bis: "+exp):''; const body="Hallo,\n\nhier ist dein Zugang zum Downloadbereich:\n\nLink: <?=h(share_base_url())?>\nBenutzername: "+user+"\nPasswort: "+(pw?pw:"(Passwort separat senden)")+"\nSichtbar: "+scopeText+expText+"\n\nBeste Grüße\nMax Liebscher";
const ta=document.getElementById('shareAreaGen'), btn=document.getElementById('shareCopyGen'); ta.value=body; ta.style.display='block'; btn.style.display='inline-block';}
function copyShareGen(){const ta=document.getElementById('shareAreaGen'); ta.select(); ta.setSelectionRange(0,99999); try{document.execCommand('copy');}catch(e){}}

<?php if ($isAdmin): ?>
<?php
  $probeUser = '';
  foreach ($users as $pu) {
    if (strtolower((string)($pu['scope'] ?? 'all')) !== 'all') { $probeUser = (string)$pu['username']; break; }
  }
?>
/* Systemcheck: chunk.php probe */
async function probeChunk(){const s=document.getElementById('probeStatus'); s.textContent='prüfe…'; try{const fd=new FormData(); const token=document.getElementById('csrfChunk')?document.getElementById('csrfChunk').value:<?=json_encode($_SESSION['csrf']??'', JSON_HEX_TAG|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP)?>; fd.append('stage','init'); fd.append('csrf',token); const target=<?=json_encode(($me && strtolower((string)($me['scope']??'all'))!=='all')?'__myscope__':$probeUser, JSON_HEX_TAG|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_HEX_AMP)?>; if(!target){ s.textContent='Hinweis (kein Nutzer mit Ordner-Scope)'; return; } fd.append('target_user', target); fd.append('fileName','probe.txt'); fd.append('fileSize','1'); fd.append('lastModified',Date.now()); const res=await fetch('chunk.php',{method:'POST',body:fd,credentials:'same-origin'}); s.textContent=res.ok?'OK ('+res.status+')':'Fehler ('+res.status+')'; }catch(e){ s.textContent='Fehler'; console.error(e); }}

/* ---------- Standard-Upload: Auswahl + Start/Cancel ---------- */
(function(){
  const drop=document.getElementById('dropSimple');
  const input=document.getElementById('simpleFiles');
  const target=document.getElementById('simpleTarget');
  const st=document.getElementById('simpleStatus');
  const prog=document.getElementById('simpleProg');
  const list=document.getElementById('simpleList');
  const startBtn=document.getElementById('simpleStartBtn');
  const cancelBtn=document.getElementById('simpleCancelBtn');
  if(!drop||!input) return;

  let selected=null; let xhr=null;
  function fmtBytes(n){const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return(i?n.toFixed(1):Math.round(n))+' '+u[i];}
  function renderList(){ if(!selected||!selected.length){ list.textContent='Keine Dateien ausgewählt.'; startBtn.disabled=true; cancelBtn.disabled=true; return; }
    let total=0,names=[]; for(let i=0;i<selected.length;i++){ total+=selected[i].size; names.push(selected[i].name); }
    list.textContent = `${names.join(', ')} — ${fmtBytes(total)}`; startBtn.disabled=false; cancelBtn.disabled=false; }
  async function xhrUpload(url,fd,onProg){return new Promise((resolve,reject)=>{ xhr=new XMLHttpRequest(); xhr.open('POST',url,true); xhr.upload.onprogress=(e)=>{ if(e.lengthComputable&&onProg) onProg(e.loaded,e.total); }; xhr.onreadystatechange=()=>{ if(xhr.readyState===4){ if(xhr.status>=200&&xhr.status<300){ resolve(xhr.responseText); } else { let msg=xhr.statusText||('HTTP '+xhr.status); try{ const j=JSON.parse(xhr.responseText); if(j&&j.message) msg=j.message; }catch(_){} reject(msg); } } }; xhr.send(fd); });}
  function cancel(){ if(xhr){try{xhr.abort();}catch(_){}} selected=null; renderList(); prog.style.display='none'; st.textContent='Bereit.'; }
  function start(){ if(!selected||!selected.length) return; const fd=new FormData(); fd.append('action','upload_files'); fd.append('csrf','<?=h($_SESSION['csrf'])?>'); fd.append('target_user',target.value); for(let i=0;i<selected.length;i++) fd.append('files[]',selected[i],selected[i].name); const t0=performance.now(); st.textContent='Upload läuft …'; prog.style.display='block'; prog.value=0; xhrUpload('?ajax=upload',fd,(loaded,total)=>{const pct=Math.floor((loaded/total)*100); const dt=Math.max(1,(performance.now()-t0)/1000); const sp=loaded/dt; const eta=sp>0?(total-loaded)/sp:Infinity; const m=Math.floor(eta/60), s=String(Math.floor(eta%60)).padStart(2,'0'); prog.value=pct; st.textContent=`${pct}% • ${(sp/1024/1024).toFixed(1)} MB/s • ETA ${m}:${s}`;}).then(res=>{try{const j=JSON.parse(res); st.textContent=j.message||'Fertig.'; if(j.ok) setTimeout(()=>location.reload(),800);}catch(_){st.textContent='Fehler: Ungültige Serverantwort.'; prog.style.display='none';}}).catch(err=>{st.textContent='Fehler beim Upload: '+err; prog.style.display='none';}); }
  drop.addEventListener('click',()=>input.click());
  ['dragenter','dragover'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('drag');}));
  ['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('drag');}));
  drop.addEventListener('drop',e=>{e.preventDefault();const f=e.dataTransfer?.files;if(f?.length){selected=f; renderList();}});
  input.addEventListener('change',()=>{selected=input.files?.length?input.files:null; renderList();});
  startBtn.addEventListener('click',start); cancelBtn.addEventListener('click',cancel);
})();

/* ---------- Chunk-Upload mit Dateiliste + Queue ---------- */
function fmtBytes(n){const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return(i?n.toFixed(1):Math.round(n))+' '+u[i];}
function fmtTime(s){if(!isFinite(s)||s<=0)return'–:––';s=Math.round(s);const m=Math.floor(s/60),r=s%60;return m+':'+String(r).padStart(2,'0');}
async function postChunk(stage,data,blob){const f=new FormData(); f.append('stage',stage); f.append('csrf',document.getElementById('csrfChunk').value); for(const[k,v]of Object.entries(data))f.append(k,v); if(blob)f.append('chunk',blob); const res=await fetch('chunk.php',{method:'POST',body:f,credentials:'same-origin'}); let body=null; try{body=await res.json();}catch(_){} if(!res.ok) throw new Error((body&&body.error)||('HTTP '+res.status)); return body;}
const q={files:[],idx:0}; const ch={running:false,paused:false,abort:false,file:null,fileId:null,offset:0,size:0,chunkSize:0,speedBps:0};
function setBtns(){const pb=document.getElementById('chunkPauseBtn'),rb=document.getElementById('chunkResumeBtn'),cb=document.getElementById('chunkCancelBtn'); pb.disabled=!(ch.running&&!ch.paused); rb.disabled=!(ch.running&&ch.paused); cb.disabled=!ch.running;}
function setMeta(){const p=document.getElementById('chunkProg'),s=document.getElementById('chunkStatus'),m=document.getElementById('chunkMeta'); const pct=ch.size?Math.floor((ch.offset/ch.size)*100):0; p.value=pct; const eta=ch.speedBps>0?(ch.size-ch.offset)/ch.speedBps:Infinity; m.textContent=`${pct}% • ${fmtBytes(ch.speedBps)}/s • ETA ${fmtTime(eta)} • ${fmtBytes(ch.offset)} / ${fmtBytes(ch.size)}`; if(!ch.running)return; s.textContent=ch.paused?'Pausiert – Resume möglich':'Upload läuft …';}
(function(){const drop=document.getElementById('dropChunk'), i=document.getElementById('chunkFile'), pick=document.getElementById('chunkPickList'); if(!drop||!i||!pick) return; function render(){ pick.textContent=q.files.length?q.files.map(f=>`${f.name} (${fmtBytes(f.size)})`).join(', '):'Keine Datei ausgewählt.'; }
drop.addEventListener('click',()=>i.click()); ['dragenter','dragover'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('drag');})); ['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('drag');})); drop.addEventListener('drop',e=>{const f=e.dataTransfer&&e.dataTransfer.files?Array.from(e.dataTransfer.files):[]; if(f.length){q.files=f;q.idx=0;render();}}); i.addEventListener('change',()=>{const f=i.files?Array.from(i.files):[]; if(f.length){q.files=f;q.idx=0;render();}});})();
async function startChunk(){ if(!q.files.length){ alert('Bitte Datei(en) wählen.'); return; } q.idx=0; await processNext(); }
async function processNext(){ if(q.idx>=q.files.length){ document.getElementById('chunkStatus').textContent='Alle Uploads abgeschlossen.'; setTimeout(()=>location.reload(),800); return; } ch.running=true; ch.paused=false; ch.abort=false; ch.file=q.files[q.idx]; ch.size=ch.file.size; ch.speedBps=0; setBtns(); setMeta(); document.getElementById('chunkStatus').textContent=`Initialisiere … (${q.files[q.idx].name})`; const target=document.getElementById('chunkTarget').value; let init; try{ init=await postChunk('init',{target_user:target,fileName:ch.file.name,fileSize:ch.file.size,lastModified:ch.file.lastModified}); }catch(e){ document.getElementById('chunkStatus').textContent='Fehler: '+e.message; ch.running=false; setBtns(); return; } if(!init||(!init.ok&&!init.fileId)){document.getElementById('chunkStatus').textContent='Fehler: '+((init&&init.error)||'init'); ch.running=false; setBtns(); return;} ch.fileId=init.fileId; ch.chunkSize=init.suggestedChunkSize||5*1024*1024; ch.offset=init.received||0; setMeta(); setBtns(); await loopChunk(); }
async function loopChunk(){ const s=document.getElementById('chunkStatus'); while(ch.running&&!ch.paused&&!ch.abort&&ch.offset<ch.size){ const sz=Math.min(ch.chunkSize,ch.size-ch.offset); const blob=ch.file.slice(ch.offset,ch.offset+sz); try{ const t0=performance.now(); const up=await postChunk('upload',{fileId:ch.fileId,offset:ch.offset},blob); if(up.mismatch){ ch.offset=typeof up.serverOffset==='number'?up.serverOffset:ch.offset; } else if(up.ok&&typeof up.received==='number'){ ch.offset=up.received; const dt=Math.max(1,(performance.now()-t0)/1000); ch.speedBps=sz/dt; } else { throw new Error(up.error||'upload'); } setMeta(); setBtns(); }catch(e){ s.textContent='Unterbrochen – klicke „Resume“ (oder WLAN prüfen)'; ch.paused=true; setBtns(); setMeta(); return; } } if(ch.abort){ s.textContent='Abgebrochen'; ch.running=false; setBtns(); return; } if(ch.paused){ s.textContent='Pausiert – Resume möglich'; setBtns(); return; } if(ch.offset>=ch.size){ s.textContent='Füge Teile zusammen …'; try{ const fin=await postChunk('finish',{fileId:ch.fileId}); if(!fin.ok) throw new Error(fin.error||'finish'); s.textContent='Fertig: '+fin.finalName; ch.running=false; setBtns(); setMeta(); q.idx++; await processNext(); }catch(e){ s.textContent='Fehler beim Finalisieren: '+e; ch.running=false; setBtns(); } } }
async function resumeChunk(){ if(!ch.fileId)return; const s=document.getElementById('chunkStatus'); try{ const st=await postChunk('status',{fileId:ch.fileId}); if(typeof st.received==='number') ch.offset=st.received; ch.paused=false; ch.abort=false; ch.running=true; setBtns(); setMeta(); await loopChunk(); }catch(e){ s.textContent='Resume fehlgeschlagen: '+e; } }
function pauseChunk(){ ch.paused=true; setBtns(); setMeta(); }
function cancelChunk(){ ch.abort=true; ch.paused=false; ch.running=false; setBtns(); setMeta(); }
<?php endif; ?>
</script>
</html>
