"""Abre el escáner en el celular usando el mismo wifi que esta computadora.

Los navegadores solo permiten la cámara en páginas https, así que este servidor
crea un certificado propio. Uso:  python servidor.py
Necesita:  pip install cryptography
"""
import datetime
import http.server
import ipaddress
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PORT = 8443
HERE = Path(__file__).resolve().parent
CERT = HERE / ".certificado.pem"


def local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))  # no envía nada; solo elige la red
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def make_cert(ip):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Escaner DNI")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName("localhost")]
    names += [x509.IPAddress(ipaddress.ip_address(a)) for a in sorted({"127.0.0.1", ip})]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(key, hashes.SHA256())
    )
    CERT.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM)
    )


class Handler(http.server.BaseHTTPRequestHandler):
    """Entrega solo index.html; ningún otro archivo de la carpeta queda expuesto."""

    timeout = 20

    def do_GET(self):
        if self.path.split("?")[0] not in ("/", "/index.html"):
            self.send_error(404)
            return
        body = (HERE / "index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # en Windows permitiría dos servidores en el mismo puerto

    def handle_error(self, request, client_address):
        pass  # el aviso del certificado corta conexiones; es normal


if __name__ == "__main__":
    ip = local_ip()
    make_cert(ip)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT)
    server = Server(("0.0.0.0", PORT), Handler)
    # El saludo TLS se hace en el hilo de cada cliente, para que uno lento no frene al resto
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print(f"\n  En el celular (mismo wifi):  https://{ip}:{PORT}")
    print(f"  En esta computadora:         https://localhost:{PORT}")
    print("\n  El navegador avisará que el certificado no es conocido:")
    print("  toca «Configuración avanzada» y luego «Continuar».")
    print("\n  Ctrl+C para cerrar.\n", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
