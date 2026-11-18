export function createDemoFiles(): File[] {
  const apacheLog = `198.51.100.24 - - [18/Nov/2026:09:00:00 +0000] "POST /login HTTP/1.1" 401 512 "-" "training-client"
198.51.100.24 - - [18/Nov/2026:09:00:08 +0000] "POST /login HTTP/1.1" 401 512 "-" "training-client"
198.51.100.24 - - [18/Nov/2026:09:00:16 +0000] "POST /login HTTP/1.1" 403 512 "-" "training-client"
198.51.100.24 - - [18/Nov/2026:09:00:24 +0000] "POST /login HTTP/1.1" 401 512 "-" "training-client"
198.51.100.24 - - [18/Nov/2026:09:00:32 +0000] "POST /login HTTP/1.1" 401 512 "-" "training-client"
203.0.113.8 - - [18/Nov/2026:09:01:00 +0000] "GET /.env HTTP/1.1" 404 208 "-" "training-client"
203.0.113.8 - - [18/Nov/2026:09:01:05 +0000] "GET /admin HTTP/1.1" 403 208 "-" "training-client"`;
  const pythonSnippet = `# ملف تدريبي اصطناعي — لا يُشغّل
password = "training-only-not-a-real-secret"
def check(value):
    return eval(value)`;
  return [
    new File([apacheLog], 'training-access.log', { type: 'text/plain' }),
    new File([pythonSnippet], 'training-example.py', { type: 'text/plain' }),
  ];
}
