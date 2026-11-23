import JSZip from 'jszip';
import demoImageUrl from '../assets/TAQASSI_Demo_Landscape_EXIF.jpg';
import casesSource from '../../samples/vulnerable-project/cases.py?raw';
import fakeTokenSource from '../../samples/vulnerable-project/fake_token.py?raw';
import requirementsSource from '../../samples/vulnerable-project/requirements.txt?raw';
import welcomeSource from '../../samples/vulnerable-project/welcome.js?raw';

const apacheLog = `10.0.5.21 - - [18/Nov/2026:09:00:00 +0300] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0"
10.0.5.21 - - [18/Nov/2026:09:00:05 +0300] "GET /products HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:01:00 +0300] "GET /.env HTTP/1.1" 404 512 "-" "gobuster/3.6"
203.0.113.45 - - [18/Nov/2026:09:01:02 +0300] "GET /.git/config HTTP/1.1" 404 512 "-" "gobuster/3.6"
203.0.113.45 - - [18/Nov/2026:09:01:04 +0300] "GET /backup.zip HTTP/1.1" 404 512 "-" "gobuster/3.6"
203.0.113.45 - - [18/Nov/2026:09:01:06 +0300] "GET /admin HTTP/1.1" 403 512 "-" "gobuster/3.6"
203.0.113.45 - - [18/Nov/2026:09:02:00 +0300] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:05 +0300] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:10 +0300] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:15 +0300] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:20 +0300] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:30 +0300] "POST /login HTTP/1.1" 302 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:02:32 +0300] "GET /account HTTP/1.1" 200 512 "-" "Mozilla/5.0"
203.0.113.45 - - [18/Nov/2026:09:03:00 +0300] "GET /orders?id=1%27%20OR%201%3D1 HTTP/1.1" 200 512 "-" "sqlmap/1.8"
203.0.113.45 - - [18/Nov/2026:09:03:20 +0300] "GET /download?file=../../etc/passwd HTTP/1.1" 200 512 "-" "Mozilla/5.0"
198.51.100.77 - - [18/Nov/2026:09:04:00 +0300] "GET /.env.bak HTTP/1.1" 200 512 "-" "Mozilla/5.0"
10.0.5.21 - - [18/Nov/2026:09:04:20 +0300] "GET /contact HTTP/1.1" 200 512 "-" "Mozilla/5.0"`;

async function demoImageFile(): Promise<File> {
  const imageUrl = new URL(demoImageUrl, typeof window === 'undefined' ? 'http://localhost/' : window.location.origin);
  const response = await fetch(imageUrl);
  if (!response.ok) throw new Error('تعذر تحميل صورة الديمو.');
  return new File([await response.blob()], 'TAQASSI_Demo_Landscape_EXIF.jpg', { type: 'image/jpeg' });
}

async function demoCodeArchive(): Promise<File> {
  const archive = new JSZip();
  archive.file('cases.py', casesSource);
  archive.file('fake_token.py', fakeTokenSource);
  archive.file('requirements.txt', requirementsSource);
  archive.file('welcome.js', welcomeSource);
  const blob = await archive.generateAsync({ type: 'blob', compression: 'DEFLATE' });
  return new File([blob], 'vulnerable-project-sample.zip', { type: 'application/zip' });
}

export async function createDemoFiles(): Promise<File[]> {
  const [image, codeArchive] = await Promise.all([demoImageFile(), demoCodeArchive()]);
  return [
    image,
    new File([apacheLog], 'web-attack-scenario.log', { type: 'text/plain' }),
    codeArchive,
  ];
}
