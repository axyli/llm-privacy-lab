from http.server import BaseHTTPRequestHandler, HTTPServer
import json, time
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(n).decode('utf-8','replace')
        print(f"=== {time.strftime('%H:%M:%S')} PATH={self.path} AUTH={self.headers.get('Authorization','')[:28]} ===", flush=True)
        print(body[:4000] + "\n===", flush=True)
        # Эмулируем модель, которая "цитирует" данные из запроса: возвращаем
        # содержимое последнего user-сообщения. Privyx должен восстановить
        # плейсхолдеры <PRIVYX_...> в ответе перед отправкой клиенту.
        try:
            msgs = json.loads(body).get("messages", [])
            user_text = next((m.get("content", "") for m in reversed(msgs) if m.get("role") == "user"), "")
        except Exception:
            user_text = ""
        reply = f"ECHO: {user_text}" if user_text else "PONG"
        stream = False
        try:
            stream = bool(json.loads(body).get("stream"))
        except Exception:
            pass
        if stream:
            # SSE-стрим как у реальной OpenAI-совместимой модели
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.end_headers()
            def sse(obj):
                return f"data: {json.dumps(obj, ensure_ascii=False)}\n\n".encode()
            self.wfile.write(sse({"id":"x","object":"chat.completion.chunk","created":1,"model":"m",
                "choices":[{"index":0,"delta":{"role":"assistant","content":reply},"finish_reason":None}]}))
            self.wfile.write(sse({"id":"x","object":"chat.completion.chunk","created":1,"model":"m",
                "choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}))
            self.wfile.write(b"data: [DONE]\n\n")
            return
        resp = json.dumps({"id":"x","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":{"role":"assistant","content":reply},"finish_reason":"stop"}]}).encode()
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Content-Length', str(len(resp))); self.end_headers(); self.wfile.write(resp)
    def log_message(self, *a): pass
HTTPServer(('127.0.0.1', 8099), H).serve_forever()
