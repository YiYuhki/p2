<?php
// Writes one message with PHPMailer (see generate.py):
// phpmailer.php <PHPMailer dir> <out> <logo.png> <file name> <attachment name or "">
[, $dir, $out, $logo, $name, $file] = $argv;
require "$dir/src/PHPMailer.php";
require "$dir/src/Exception.php";
$m = new PHPMailer\PHPMailer\PHPMailer(true);
$m->CharSet = 'UTF-8';
$m->MessageDate = 'Mon, 21 Dec 2026 10:00:00 +0900';
$m->MessageID = '<p1@example.org>';
$m->setFrom('alice@example.org', '앨리스');
$m->addAddress('bob@example.com');
$m->Subject = '피에이치피 메일';
$m->isHTML(true);
$m->Body = '<p>안녕하세요 본문</p><img src="cid:logo1">';
$m->AltBody = '안녕하세요 본문';
$m->addEmbeddedImage($logo, 'logo1', $name);
if ($file !== '') {
    $m->addStringAttachment("%PDF-1.4\n", $file);
}
$m->preSend();
file_put_contents($out, $m->getSentMIMEMessage());
