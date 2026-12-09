from http.server import BaseHTTPRequestHandler, HTTPServer
import json, time
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(n).decode('utf-8','replace')
        print(f"=== {time.strftime('%H:%M:%S')} PATH={self.path} AUTH={self.headers.get('Authorization','')[:28]} ===", flush=True)
        print(body[:4000] + "\n===", flush=True)
        resp = json.dumps({"id":"x","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":{"role":"assistant","content":"PONG"},"finish_reason":"stop"}]}).encode()
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Content-Length', str(len(resp))); self.end_headers(); self.wfile.write(resp)
    def log_message(self, *a): pass
HTTPServer(('127.0.0.1', 8099), H).serve_forever()
