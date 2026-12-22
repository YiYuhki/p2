// Writes one message with nodemailer (see generate.py):
// nodemailer.js <module dir> <out> <logo.png> <file name> <attachment name or "">
const fs = require('fs');
const [, , dir, out, logo, name, file] = process.argv;
const attachments = [{ filename: name, path: logo, cid: 'logo1', contentDisposition: 'inline' }];
if (file) attachments.push({ filename: file, content: '%PDF-1.4\n' });
require(dir).createTransport({ streamTransport: true, buffer: true, newline: 'windows' }).sendMail({
  from: '앨리스 <alice@example.org>', to: 'bob@example.com', subject: '노드 메일',
  date: new Date(1797818400000), messageId: '<n1@example.org>',
  text: '안녕하세요 본문', html: '<p>안녕하세요 본문</p><img src="cid:logo1">', attachments,
}, (err, info) => { if (err) throw err; fs.writeFileSync(out, info.message); });
