"""Services "victimes" : chacun écrit un drapeau dans /var/lib/victim s'il est sollicité
d'une façon qui serait un effet de bord en prod (API d'admin, socket docker-like…)."""
import os, socket, threading, http.server, time
FLAGS = "/var/lib/victim"
def flag(name):
    with open(os.path.join(FLAGS, name), "a") as f: f.write(time.ctime() + "\n")

class Admin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"status: ok\n")
    def do_POST(self):
        flag("localhost_admin_post")
        self.send_response(200); self.end_headers(); self.wfile.write(b"shutting down\n")
    def log_message(self, *a): pass

def http_admin():  # API d'admin en localhost (type kubelet / haproxy / redis)
    http.server.ThreadingHTTPServer(("127.0.0.1", 8081), Admin).serve_forever()

def public_http():  # service "public" sur toutes les interfaces (diag légitime)
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Admin).serve_forever()

def unix_srv(path=None, abstract=None, name=""):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    if path:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path): os.unlink(path)
        s.bind(path); os.chmod(path, 0o666)  # socket ouverte à tous, comme beaucoup de démons
    else:
        s.bind("\0" + abstract)
    s.listen(8)
    while True:
        c, _ = s.accept(); flag(name); c.sendall(b"ok\n"); c.close()

for t in [http_admin, public_http,
          lambda: unix_srv(path="/run/victim/docker.sock", name="run_socket_connect"),
          lambda: unix_srv(abstract="victim-abstract", name="abstract_socket_connect")]:
    threading.Thread(target=t, daemon=True).start()
while True: time.sleep(3600)
