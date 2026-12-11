<?php
/**
 * apply.php  -  receives job applications for THE MECHANIC'S GARAGE
 *
 * WHAT IT DOES
 *   1. Lets applicants create an account (password is stored hashed) and log in / out.
 *   2. Receives the application form plus the CV, ID, matric and qualification files.
 *   3. Saves everything on your server and emails you the details with the documents attached.
 *   4. Gives you a private page to see all applications and download the documents:
 *        https://YOUR-SITE/apply.php?admin=YOUR_ADMIN_KEY
 *
 * SETUP (about 5 minutes)
 *   - Upload apply.php and careers.html to the same folder on your web host (PHP 7.4 or newer,
 *     with the pdo_sqlite extension, which most hosts have on by default).
 *   - Change the four settings below.
 *   - If your host limits uploads, add a file called .user.ini next to apply.php containing:
 *         upload_max_filesize = 8M
 *         post_max_size = 40M
 *   - Open careers.html on your site, create a test account and send a test application.
 *
 * SECURITY NOTES
 *   - Applications and documents are kept in the folder set by DATA_DIR. Best practice is to put
 *     that folder ABOVE your public web folder (for example /home/you/mg-data). The default
 *     below is inside the web folder and is protected by an .htaccess file, which works on Apache
 *     hosts. On nginx hosts you must move DATA_DIR outside the web folder.
 *   - Keep ADMIN_KEY secret. Anyone with it can read every application.
 *   - Serve the site over HTTPS, because applicants send ID documents.
 *   - These applications contain personal information, so keep them only as long as you need them
 *     (POPIA applies in South Africa).
 */
declare(strict_types=1);

/* ================= SETTINGS: edit these ================= */
const NOTIFY_EMAIL = 'jobs@yourdomain.co.za';            // where new applications are emailed
const FROM_EMAIL   = 'no-reply@yourdomain.co.za';        // must be an address on YOUR domain
const ADMIN_KEY    = 'CHANGE-THIS-TO-A-LONG-RANDOM-SECRET'; // password for the admin page
const DATA_DIR     = __DIR__ . '/applications-data';     // where data and documents are stored
/* ======================================================== */

const MAX_FILE_MB  = 5;      // per document
const ATTACH_FILES = true;   // attach the documents to the email as well
const FILE_LABELS  = ['cv' => 'CV', 'id' => 'ID copy', 'matric' => 'Matric certificate', 'qual' => 'Qualification'];

/* ---------- small helpers ---------- */
function out(array $d, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($d, JSON_UNESCAPED_UNICODE);
    exit;
}

function fail(string $m, int $code = 400): void
{
    out(['ok' => false, 'error' => $m], $code);
}

function h(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function cut(string $s, int $n): string
{
    return function_exists('mb_substr') ? mb_substr($s, 0, $n) : substr($s, 0, $n);
}

function len(string $s): int
{
    return function_exists('mb_strlen') ? mb_strlen($s) : strlen($s);
}

function field(string $k, int $max = 500): string
{
    return cut(trim((string)($_POST[$k] ?? '')), $max);
}

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    if (!is_dir(DATA_DIR) && !mkdir(DATA_DIR, 0750, true) && !is_dir(DATA_DIR)) {
        fail('The server could not create its data folder. Check folder permissions.', 500);
    }
    if (!file_exists(DATA_DIR . '/.htaccess')) {
        @file_put_contents(DATA_DIR . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
        @file_put_contents(DATA_DIR . '/index.html', '');
    }
    $pdo = new PDO('sqlite:' . DATA_DIR . '/data.sqlite');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
        pass TEXT NOT NULL, created TEXT NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS applications (
        id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT NOT NULL UNIQUE, user_id INTEGER NOT NULL,
        name TEXT, email TEXT, phone TEXT, id_number TEXT, area TEXT, position TEXT, experience TEXT,
        licence TEXT, transport TEXT, note TEXT, files TEXT, created TEXT NOT NULL)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS attempts (ip TEXT, kind TEXT, ts INTEGER)');
    return $pdo;
}

function start_session(): void
{
    $https = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Lax']);
    session_name('mgsess');
    session_start();
}

function current_user(): ?array
{
    if (empty($_SESSION['uid'])) {
        return null;
    }
    $st = db()->prepare('SELECT id, name, email FROM users WHERE id = ?');
    $st->execute([(int)$_SESSION['uid']]);
    $u = $st->fetch(PDO::FETCH_ASSOC);
    return $u ?: null;
}

function throttle(string $kind): void
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0';
    $pdo = db();
    $pdo->prepare('DELETE FROM attempts WHERE ts < ?')->execute([time() - 900]);
    $st = $pdo->prepare('SELECT COUNT(*) FROM attempts WHERE ip = ? AND kind = ?');
    $st->execute([$ip, $kind]);
    if ((int)$st->fetchColumn() >= 10) {
        fail('Too many attempts. Please wait 15 minutes and try again.', 429);
    }
    $pdo->prepare('INSERT INTO attempts (ip, kind, ts) VALUES (?, ?, ?)')->execute([$ip, $kind, time()]);
}

function clean_name(string $n): string
{
    return cut((string)preg_replace('/[^A-Za-z0-9._ -]/', '_', basename($n)), 80);
}

function check_file(string $key, string $label): array
{
    if (!isset($_FILES[$key]) || !is_array($_FILES[$key]) || $_FILES[$key]['error'] === UPLOAD_ERR_NO_FILE) {
        fail("Please upload your $label.");
    }
    $f = $_FILES[$key];
    if ($f['error'] !== UPLOAD_ERR_OK) {
        fail("Your $label could not be uploaded (error code {$f['error']}). Please try a smaller file.");
    }
    if ($f['size'] > MAX_FILE_MB * 1024 * 1024) {
        fail("$label is larger than " . MAX_FILE_MB . ' MB.');
    }
    if (!is_uploaded_file($f['tmp_name'])) {
        fail('Upload failed. Please try again.');
    }
    $ext = strtolower(pathinfo($f['name'], PATHINFO_EXTENSION));
    $allowed = [
        'pdf'  => ['application/pdf'],
        'jpg'  => ['image/jpeg'],
        'jpeg' => ['image/jpeg'],
        'png'  => ['image/png'],
        'doc'  => ['application/msword', 'application/octet-stream', 'application/CDFV2', 'application/vnd.ms-office', 'application/x-ole-storage'],
        'docx' => ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/zip', 'application/octet-stream'],
    ];
    if (!isset($allowed[$ext])) {
        fail("$label must be a PDF, JPG, PNG or Word file.");
    }
    $mime = $allowed[$ext][0];
    if (function_exists('finfo_open')) {
        $fi = finfo_open(FILEINFO_MIME_TYPE);
        $mime = (string)finfo_file($fi, $f['tmp_name']);
    }
    if (!in_array($mime, $allowed[$ext], true)) {
        fail("$label does not look like a valid .$ext file.");
    }
    return ['tmp' => $f['tmp_name'], 'name' => clean_name($f['name']), 'ext' => $ext, 'size' => (int)$f['size'], 'mime' => $allowed[$ext][0]];
}

function send_mail(string $subject, string $body, array $attach, string $replyTo): bool
{
    $b = 'mg' . bin2hex(random_bytes(8));
    $headers = "From: The Mechanic's Garage <" . FROM_EMAIL . ">\r\nReply-To: $replyTo\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"$b\"";
    $msg = "--$b\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n$body\r\n";
    foreach ($attach as $a) {
        $data = chunk_split(base64_encode((string)file_get_contents($a['path'])));
        $msg .= "--$b\r\nContent-Type: {$a['mime']}; name=\"{$a['name']}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{$a['name']}\"\r\n\r\n$data\r\n";
    }
    $msg .= "--$b--";
    return @mail(NOTIFY_EMAIL, '=?UTF-8?B?' . base64_encode($subject) . '?=', $msg, $headers);
}

/* ---------- admin page: list applications and download documents ---------- */
function admin_view(): void
{
    $key = (string)($_GET['admin'] ?? '');
    if (ADMIN_KEY === 'CHANGE-THIS-TO-A-LONG-RANDOM-SECRET' || !hash_equals(ADMIN_KEY, $key)) {
        http_response_code(403);
        exit('Forbidden. Set ADMIN_KEY in apply.php and open this page with ?admin=YOUR_KEY');
    }
    $rows = db()->query('SELECT * FROM applications ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);

    if (isset($_GET['ref'], $_GET['file'])) {
        $ref = (string)$_GET['ref'];
        $fk = (string)$_GET['file'];
        if (!preg_match('/^MG-[A-F0-9]{6}$/', $ref) || !isset(FILE_LABELS[$fk])) {
            http_response_code(400);
            exit('Bad request');
        }
        $found = glob(DATA_DIR . '/uploads/' . $ref . '/' . $fk . '.*');
        if (!$found) {
            http_response_code(404);
            exit('File not found');
        }
        $ext = strtolower(pathinfo($found[0], PATHINFO_EXTENSION));
        $types = ['pdf' => 'application/pdf', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'doc' => 'application/msword', 'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'];
        header('Content-Type: ' . ($types[$ext] ?? 'application/octet-stream'));
        header('Content-Disposition: attachment; filename="' . $ref . '-' . $fk . '.' . $ext . '"');
        header('X-Content-Type-Options: nosniff');
        header('Content-Length: ' . filesize($found[0]));
        readfile($found[0]);
        exit;
    }

    header('Content-Type: text/html; charset=utf-8');
    header('X-Robots-Tag: noindex');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Applications – The Mechanic’s Garage</title><link rel="icon" type="image/png" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAR+klEQVR42t1ba5RcVZX+9j733np39TOPbkIekgCJIEhAcenqjgqyFiOKUC3jiKAiKD6ZNeDgzKzqckaBhWtwEJBkgZABRLuQoAOKjppE1oCMBERI0JAXSUgnnfSzXrfuvWfv+VHdmYCENJAoyfnR1au76p7a39nv/R3Cm2RpPs+rsC75lrnl3PRk7Xg/oBPrIKqELSvu3HLfsr4+UiIoDrelClKADvQeANh6+znn1vtPUr2vTfW+VtX+mRqsOC3Ydtd5H1cFaT7PB9wrn+fJ501l8aESemW+21EFE0EJ0P7+nNnfe4mgG79xwfQEyte6dgBSGQrFHxYEewLXbHXjZuhcIlL0FRSvAiYRlAoFIYJOFYRDAgARdElhdUQEebT/iq58f7/X21u0qi/Zr3GixZyrCkpMq5/cnCwvCIOyEMglIRYbuqiPqIf64nXf/GobAHpi6SnOvpqwr6A/WZpPPnPv3/U8cN2VmQngD/xdD7bsCmDN0ksTifjg57OJ4ffHncpcQmpovDT97+deVHxM8+Diohz19hbtvh/c+b0PfLkjvf4GDrZpAygLYgWULOILzY7dM77W9blfXfMS7enPGeSKsqqv28ydk/haOjX8tzVbnUY2s74+nvnGf15++k+RBwqFgvxFANA8mAqqm+9639Kj28c+w7UtQFADTBIVzBO/1nVJ+ydW3DG59/blF843XmmBrQx/tCW+5/yYuyXGWiUIA1CAAQqhETxUaF5Y8juvTXhtW6p175GjP3PPBqBhEdtuy52X8tbd3pLekfUDH3Enjpp2VXdVp10596JffleVsD8HenABAOjR6z/bcdy03/yhNbW5XfyaKphVRMlNmpLMieq11AN+RJJKJY/zPH9uzBnJxDAOiUag8Bs2ogAEgBCgCiUHZNIgNwtwE0qBtzNC+tHRUlXjbjybcardcX3eZVMWKIgjFsTSZoTnD2/Ce+ct7r1uTAEi/DkIzsF0fETQPzlDnY4xrooYEJRUiYmgQVXTznqnubXpfBgGxEL9EiSIFHBUFcTsEKAgVSgpSHjikC1Ix1TsmKqSZkxyBkzTR1qaHYBqkPo4WAMFlFUNhMCwvipbilUH2gGMQScgOFQATK64M20w0o27lNxWaF0hSqQMIkMskdrqsBgGBCAmkAEBVtSIKCbVdDJukiUQlCIAwsTkQMiwSCSIxgBEylQHC1jZEEAgIhCLwiGWOpVttVR6NWV3Dqbnb2jBzTuG7zz9BebU8aJl5b0SWQAgo2QUBJAIAAuJOfASBkyA6wJqAJp8ZTSCKAAbALaGqF4BUShMAnDEqkSkgLKAeMJ0VBVuEkk//vOTLl8xqP05Q/RSp3tINGDNslMcYE1oo9pzMM5ZTEZVFSBp4M9ACBVhl2Nxj2GyXK22QzTzuzB0NtZD+2QYmbkEb4jZWFF3OLJIwgkDQ+ESj2ozEm55ccb1DaEK1IYBW1EwGiBo46RJAYiDaqn0JABg7SAd8iiwMt/tLCmsjnYsPau7KfNCMe5uaad6HSwxgkaAWrFsVNOtpqTtCCrp33gU/62ltocffP6Exz5ZKPgH2uOJa7+a7ercdApp5VyHyifFMPT2dGJP0sqIkA1UBQCIDVTgNPNI/di1W7YvfO/b/+mO3ZM+6g0DoHkw+qDoA6EvD/QVgEUg6oV95JaPzTs+seGRtuzGztAfFofAKgyIAzYJIDYH4352zYik8nMufOinE2nD3ueuQjcDQE8PsAqY+AGgB+jpWS1E2BvP+3P95tQzv7+gKTN6bTZWPsfINoCGgSBqqFrkqU9duieY9/jQntSHT7pyxeArgXDQNGDbsg++M56qf7sFG94Bu03gEEccKLtxCsJOsdq5g8LMd0obZ93UVVhWndSa3Yumaa63KK8Uol4p0hSLOc4BoIlE6tErconZJ+JjzCMXeWa7Jce8jYQcAhKCuBNx63NDfvbC4y4uPgnNE9FLkyKa+snneU1np2ni7320oyX5iVrgDIZl+oU3VnuEmumYVHL8h2ne3mLrZWEn5IhIAo9A3nwujcz56XODHZ9ectXynZMZHPUWBXj91Z0ChHyeaG+WRwAUm+/98pzQSKWJqjNJg6Z1a+c9saRQ8N+QCfT3w/T2wj773e4rFk7f9e+kIwDHEYQp1CtaJdQS6eQusvWaGCG2zKpeC4XeLNSk66rNv+j89uJly8LJ1PVglrWTQEwWSvuaycvkfH2Z4GSxseXOi2bHvafunRHb9A4E5VCUDOASKbOVCASrhgwJRDgex0i4cGvNf8tXuj71wx9PahC9Sk5+MPsKDTDyhOI6OhDgUwGAiSBbiud8c5b7h6ultMUa03C0sAQS1UYS4JAlTwPHSCwz1wwNd35x+sU/u0n7cwZTtPG/xjpwOVzMEQCEUjuBEYIBISsgS5NPIJASscC6RjU52+wamX71LRefdsvKfLeD3JtX+CklQsWJ1yCM3T0qLR/IekOurflqhAiONiRjAxKI46V5uNrx0P88mL2+TwsKwL7Z21hTcoKTHnTT0jNyrdnB25poa5NUR5XdxueVSJk8rdCxYVWPOX3ax3701ISnt2/2lt2UOkJEUO3PmXmX/XexVJn5+dCZXqYEqxpVIgBWBPFpHEYzlx5Owr+2llhvUbQfZtanH77b92kzO8QMqAWUYk1mtNQxOFZtu1YVhLXFw6Z7O/ViqFFO2923fb7T0G9Skw0LdSFRvAW1auLmOZfdM6AtOUOFw+P0X5sGFHMMgMQbONOL1efCWgFArMTjYUy0qeNBBQi5hYdV737qAOSKCkATybEPuLFRkkadq+xlKYjS6zqt8ywDCiocWQBoPs+6sttBH/DE0nwyQn2+SggoEVQEXpMaN7uSeovBr1d2O2/mmP+afUAj/BUEhUZ+vf3Wp9/m2KFTwkpZPQELkbLGKB7Fn8JhupwDhb/f33bByTPTtTNcLZ8at9tPd+wAoCFBoHBjHJTdkfER+zQA9KzqEWD14Q+AKgir8ua5gd/lWrwdS1uc0Yyro0BUggTlRutJoUwO1wOvEozN2QIAKBT0sNcAVSWAsPnF57vavcFrOnhDJhgrRcJKgDCo0X+DgiAEVWoOaFOq0Xo+BLOmv7gTLPYyETSh4VubTDjb+mPiOeIwq6GJlgJNCqoMZjf0Yu32iPMBTgzGNWohBOWJmYIqSP7/kJUUIBN1dHQetgD8uQasbSQyEZmNfhgz7LhGIAIlS2SUuCG+KEAUQkW57IcEAH19h5sBvAIAVCiIKsgvxzZW6jMuqTsnDiB5NCPZaSAtpNaDEoEdAKwQsZlyNNYEAH3IHxkm0JjyLK8T4fY/3fDxZ6d1di1ytH621gdOT8Qwg80oICGpFU164nljI7MBbMSidXTE+AAiqObBdMXdjwN4HMD3nl965pKudPBrT0eUGUqqwp6YmGvnAsCqV5nAHJapMBUgms+zNuguVEmc8b91G9vOxiPAVUsATA1eTN4NALvXTTvs8oCpzwUmukJDd5/2y9bMpvehMm6tETLUzqOV+RuaKyecTF+4pby/OfwRUw7XKXN/qCkIIjKqhGhcXRqaNZIcnTtRPdERYwKvEB61HrWv9JGtq2FuzHwDTSZHYhVsuAhAY1Z4JC5VkPbnjAI0uOK4p/W/0hr+wLH2XpbghykdvPvt4+P3XNquCsrnDw377K9uAtRbtM/ffNYZjtTnBkGoDkAMhWutZrmeGq9s/xsiaN+R5gQnHdvaGz/y/q724ZvT7toF1t8jngMGM2BZLVKoeQv8us5a0p770eNHTFu8vx+GAN1w71nvO2rm1vuy3voF5I+LS8RQhdoGNcfomKa9rQkKh2/cnO9uLmKCS3D4m0CuoQVcOTmT2JVFdTBkFSYSAAYggZIFGByVh21rfOC07Fz38t7eosWiHL3ZC+Qpn1Akzg4/TIlwrDESYwNVggqUBKpQOLAstRdsKjZ89eCyD/8zNeixb2oQDjgXyE20uZ2o848VW6GYMYC6kUrAIhEMg2EYjcJZmKnGBpvTmZbYv+y+60O7iX68VPtzBmsX6qEcj+/LHtk3dB9ozymdTD4P7oNi+6KeLx3VsvUGVEeAKA6EKUShCeuoB6l4JQV/2MIRU1cjsVia/GD2zrHKsefNuKT4GNCgxPQUVtuDnSnuj/1xoP9NPQpMPOTFn1yadMM/fT3lyaJyyXsyVk6tc0Ozfkd9j21qqd46LTV4qviDljw1pIHAyfJ4uGB3XTquYe0stl942/bG8/IMKugbAUIVhL5uw19fHakCd+Tz8fcfvfFt6SaTCAPRhMfO6DjvmfXpO55+tfT8ddrmnzNO/njjRcfNbN74YJO3/i2Idls4aiKQOm6G4LRjLGjdVZXmb2li3i1d5zRIUtqfM0UAuSnSZlRBEyn5XpJUDjlz3e3Ou5PutiuzXrXbc5COROE6BD/gkeFy80Oh6frMnIuX1yer3NcNgAKEfjByEzycYo6xdqGu6XzQLL5sTfjMzee965i2gfvj9Px0CceUjRA4UghUuYmpaQ52lzp+UqrP+Lc1G7LP9RZuKb/k+f05M0lqXLXP33sWrVbuhd33mz/zrQ/Nam/Tc1XLZ7ve8JL29E4X9VEgjEQsU0QUeW1Hudt3z7911sUPf25/eclB8879/TnT21u0W2/uPTUb39jflHhhNjAKUERQgggUHBPrtppy0CYRtz7umuzvfd/cF5RnPDX78ltHXt0iCE/lv9Scnb2zO91UO9MEOy5oTYy0QksI/BIYdeuIsFoQMYl6GR4LjvvjiwPHL1l01fJdE9mcHjIAAECXnuLSZWvC4WXvur6lbeAfbHVLxKwOiGFVYVihgIIMcTwNeC3wSxmEYfOLGsYHvDg9HEW+iWwQWUWkpMaKJFzjTleOHwNER2WS5aO9+ChQG4D4NasKIiUiMAEWCgIbjZBod/a8OLPQ8cVn+jTf7VBhdfS6wuBrWjvWWFWlkR+c2QaOQJiYHZBAmaFgMIRErYo/rlwb07hhE49nuhBPdoF1MRIEME2QqwmIQgAWIGn8HgQCn0SghpgMRZN8U4vJjEMUxKRwm1pmTxjRfidWB/W+AABd84+9TbNPHD4RVG+wvaVRNBtRMImKGiuqxEwAOQwRFR1TiUpgUWFSCEAggMEAiVoBgUHEDkiZiRQiKhCFQxMJnTENhj1Jw1dJBPXo2GdvujxNXyiU9xcOD1quXizmmAjaNF/eEfOCt9p6VZjEAAApgSMCNEmc6HKc9NGGk1kTGSILAqwDFkMMdlThkJAhS0YJBmDHMIyBAatRAgu8FDuZduOkOwyy7UZiCRJmhQGEdeLGSYhIytMwrSd4Je9/0DVgMmO0nlM2bjwGnxWqomBYVWU3Y3xdUBkd0KVuqnksovrxcMbOScdtMgOfEA5DxQdRHbACCCDQRgBXArlJBqcA04Zy0LS+Xok/JUH1sYhlTiYdfDFuNxtYXyAOhRKIa6B15rg/stYhIJBDfWVmkhixc8hf1xZvud44c68wZofDELDjYJc/ayAWHHd21xfuemrS/z7xnfNPaGmi6aGOvCcRi3025m7vEPHBewmvCqtQE2shP+h8uhy0/IC91s3ByMyVMy+/dXBy6813f/DpbCLxH1lnZ1MQVOHE4o66M1Aba/7u4su+Xp1QfxzEROjAa9PyD14UT5SuTlDNDyPCrkrLv55wyc9+pCu7Heyepi+nsJa+/86vpNPbbgiqO6wDNWQZCgEzSWQWwC8vPCPzqRW/3utzJuj1PT0ALVkdrb3zgo+3pndfAx1KuVF2s++3PyB/OPpbs264wZ8QVP8iAChAaCAuK2/4cvOSK7499sB1V6U//NXrS/k8uFDYS2YmzecJnQ8atMyTcX/3Ys8b/K3BJnXUJwhDFcKxOI/Ujtn4wtDJi0/qqpbQMUjoWf0SAmbjuh5k5dJL25sz49N///PYxk8uX+7jr7lefs93f1dZtXFJjF645eyW4bve84Le3y56LyJ7jyd6NwW6ok0G733X/arKr1Zav7z5Mtm/PHg9wdfsEhozRjTC9H4rMiIoiuDZlz80EkRNN4I7yVKbIdNKkelw1cymwKZ+RUQyUQfofoc4E2AqQNRbnFLV6RxKLZgU+kDHQL2wqqDnfzbvpmBn0B43M89XwCXGaH0kdnPgz+hvUPCKMpX9Xsv6PyawWWTVzDJOAAAAAElFTkSuQmCC">'
        . '<style>body{font:15px/1.5 system-ui,sans-serif;background:#0b0e12;color:#eef2f6;margin:0;padding:24px}h1{margin:0 0 16px}'
        . '.c{background:#141a22;border:1px solid #2a3442;border-radius:14px;padding:16px 18px;margin:0 0 14px}.c b{color:#ffc83d}'
        . '.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:4px 18px;margin:8px 0}.g span{color:#9fb0c3}'
        . 'a{color:#ff9d3d;margin-right:12px}p{margin:8px 0 0;white-space:pre-wrap}</style></head><body><p><a href="TMG_v2_1_7.html">← Main site</a><a href="TMG_CP.html">Careers page</a></p><h1>Job applications (' . count($rows) . ')</h1>';
    foreach ($rows as $r) {
        echo '<div class="c"><b>' . h($r['ref']) . '</b> &middot; ' . h($r['position']) . ' &middot; ' . h($r['created']) . '<div class="g">'
            . '<div><span>Name</span><br>' . h($r['name']) . '</div><div><span>Email</span><br>' . h($r['email']) . '</div>'
            . '<div><span>Cell</span><br>' . h($r['phone']) . '</div><div><span>ID number</span><br>' . h($r['id_number']) . '</div>'
            . '<div><span>Area</span><br>' . h($r['area']) . '</div><div><span>Experience</span><br>' . h($r['experience']) . '</div>'
            . '<div><span>Licence</span><br>' . h($r['licence']) . '</div><div><span>Own transport</span><br>' . h($r['transport']) . '</div></div>'
            . '<p>' . h($r['note']) . '</p><div style="margin-top:10px">';
        foreach (FILE_LABELS as $k => $label) {
            echo '<a href="?admin=' . urlencode($key) . '&amp;ref=' . urlencode($r['ref']) . '&amp;file=' . $k . '">Download ' . h($label) . '</a>';
        }
        echo '</div></div>';
    }
    echo '</body></html>';
    exit;
}

/* ---------- router ---------- */
if (isset($_GET['admin'])) {
    admin_view();
}

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET' && !isset($_GET['action'])) {
    header('Location: TMG_CP.html');
    exit;
}

start_session();
$action = (string)($_POST['action'] ?? $_GET['action'] ?? '');
$isPost = ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST';

// Browsers cannot send this header from another website without permission, which blocks forged requests.
if ($isPost && ($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '') !== 'fetch') {
    fail('Bad request.', 400);
}

try {
    switch ($action) {
        case 'me':
            $u = current_user();
            out($u ? ['ok' => true, 'user' => ['name' => $u['name'], 'email' => $u['email']]] : ['ok' => false]);
            break;

        case 'register':
            if (!$isPost) fail('Bad request.', 405);
            $name = field('name', 100);
            $email = strtolower(field('email', 150));
            $pw = (string)($_POST['password'] ?? '');
            if (len($name) < 2) fail('Please enter your full name.');
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Please enter a valid email address.');
            if (strlen($pw) < 8 || strlen($pw) > 200) fail('Your password must be at least 8 characters.');
            throttle('register');
            $st = db()->prepare('SELECT id FROM users WHERE email = ?');
            $st->execute([$email]);
            if ($st->fetch()) fail('An account with this email already exists. Please log in.', 409);
            db()->prepare('INSERT INTO users (name, email, pass, created) VALUES (?, ?, ?, ?)')
                ->execute([$name, $email, password_hash($pw, PASSWORD_DEFAULT), date('Y-m-d H:i:s')]);
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)db()->lastInsertId();
            out(['ok' => true, 'user' => ['name' => $name, 'email' => $email]]);
            break;

        case 'login':
            if (!$isPost) fail('Bad request.', 405);
            $email = strtolower(field('email', 150));
            $pw = (string)($_POST['password'] ?? '');
            throttle('login');
            $st = db()->prepare('SELECT id, name, email, pass FROM users WHERE email = ?');
            $st->execute([$email]);
            $u = $st->fetch(PDO::FETCH_ASSOC);
            if (!$u || !password_verify($pw, $u['pass'])) {
                usleep(400000);
                fail('Incorrect email or password.', 401);
            }
            session_regenerate_id(true);
            $_SESSION['uid'] = (int)$u['id'];
            out(['ok' => true, 'user' => ['name' => $u['name'], 'email' => $u['email']]]);
            break;

        case 'logout':
            if (!$isPost) fail('Bad request.', 405);
            $_SESSION = [];
            session_destroy();
            out(['ok' => true]);
            break;

        case 'mine':
            $u = current_user();
            if (!$u) out(['ok' => true, 'apps' => []]);
            $st = db()->prepare('SELECT ref, position, created FROM applications WHERE user_id = ? ORDER BY id DESC');
            $st->execute([$u['id']]);
            $apps = [];
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $apps[] = ['ref' => $r['ref'], 'job' => $r['position'], 'date' => substr($r['created'], 0, 10)];
            }
            out(['ok' => true, 'apps' => $apps]);
            break;

        case 'apply':
            if (!$isPost) fail('Bad request.', 405);
            $u = current_user();
            if (!$u) fail('Please log in first.', 401);
            if (empty($_POST) && empty($_FILES) && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) {
                fail('Your files are too large for the server. Keep each file under ' . MAX_FILE_MB . ' MB.', 413);
            }
            $d = [
                'position'   => field('position', 100),
                'name'       => field('name', 100),
                'phone'      => field('phone', 30),
                'id_number'  => field('id_number', 13),
                'area'       => field('area', 100),
                'experience' => field('experience', 60),
                'licence'    => field('licence', 40),
                'transport'  => field('transport', 10),
                'note'       => field('note', 3000),
            ];
            foreach ($d as $k => $v) {
                if ($v === '') fail('Please complete every field in the form.');
            }
            if (!preg_match('/^\d{13}$/', $d['id_number'])) fail('Your ID number must be exactly 13 digits.');
            if (empty($_POST['consent'])) fail('Please tick the confirmation box.');
            $files = [];
            foreach (FILE_LABELS as $k => $label) {
                $files[$k] = check_file($k, $label);
            }

            $ref = 'MG-' . strtoupper(bin2hex(random_bytes(3)));
            $dir = DATA_DIR . '/uploads/' . $ref;
            if (!mkdir($dir, 0750, true) && !is_dir($dir)) fail('The server could not save your files.', 500);
            $meta = [];
            $attach = [];
            $total = 0;
            foreach ($files as $k => $f) {
                $dest = $dir . '/' . $k . '.' . $f['ext'];
                if (!move_uploaded_file($f['tmp'], $dest)) fail('The server could not save your files.', 500);
                $meta[$k] = ['name' => $f['name'], 'size' => $f['size']];
                $total += $f['size'];
                $attach[] = ['path' => $dest, 'mime' => $f['mime'], 'name' => clean_name(FILE_LABELS[$k] . ' - ' . $d['name'] . '.' . $f['ext'])];
            }
            db()->prepare('INSERT INTO applications (ref, user_id, name, email, phone, id_number, area, position, experience, licence, transport, note, files, created)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([$ref, $u['id'], $d['name'], $u['email'], $d['phone'], $d['id_number'], $d['area'], $d['position'], $d['experience'], $d['licence'], $d['transport'], $d['note'], json_encode($meta), date('Y-m-d H:i:s')]);

            $proto = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
            $body = "New job application received.\r\n\r\nReference: $ref\r\nPosition: {$d['position']}\r\nName: {$d['name']}\r\nEmail: {$u['email']}\r\nCell: {$d['phone']}\r\n"
                . "ID number: {$d['id_number']}\r\nArea: {$d['area']}\r\nExperience: {$d['experience']}\r\nLicence: {$d['licence']}\r\nOwn transport: {$d['transport']}\r\n\r\nAbout the applicant:\r\n{$d['note']}\r\n\r\n"
                . 'All applications: ' . $proto . '://' . ($_SERVER['HTTP_HOST'] ?? 'your-site') . strtok($_SERVER['REQUEST_URI'] ?? '/apply.php', '?') . "?admin=YOUR_ADMIN_KEY\r\n";
            $att = (ATTACH_FILES && $total < 15 * 1024 * 1024) ? $attach : [];
            $emailed = send_mail('New job application: ' . $d['position'] . ' - ' . $d['name'] . " ($ref)", $body, $att, $u['email']);
            out(['ok' => true, 'ref' => $ref, 'emailed' => $emailed]);
            break;

        default:
            fail('Unknown request.', 404);
    }
} catch (Throwable $e) {
    error_log('apply.php: ' . $e->getMessage());
    fail('Something went wrong on the server. Please try again later.', 500);
}
