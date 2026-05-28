import http.server
import ssl
import sys

#MODO = "HTTP"   # <- Usa este modo primero para capturar texto claro en Wireshark
MODO = "HTTPS"  # <- Usa este modo después para demostrar el cifrado con tus llaves

# Rutas a tus archivos de las fases anteriores
CERTIFICADO_SERVIDOR = "llaves/server_cert.pem"
LLAVE_SERVIDOR = "llaves/server_key.pem"

# Configuración de puertos
PUERTO = 443 if MODO == "HTTPS" else 8080
# =========================================================================

class HandlerExamen(http.server.SimpleHTTPRequestHandler):
    """Manejador que genera una respuesta HTML simple para visualizar en la red"""
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.end_headers()
        
        html = f"""<!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Examen PKI</title>
            <style>
                body {{ font-family: sans-serif; text-align: center; margin-top: 100px; background-color: #f4f7f6; }}
                .card {{ border: 3px solid {"#2ecc71" if MODO == "HTTPS" else "#e74c3c"}; padding: 30px; display: inline-block; background: white; border-radius: 10px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }}
                h1 {{ color: {"#27ae60" if MODO == "HTTPS" else "#c0392b"}; }}
            </style>
        </head>
        <body>
            <div class="card">
                <h1>Servidor en Modo: {MODO}</h1>
                <p><strong>Mensaje Secreto del Examen:</strong> El algoritmo RSA protege la integridad de este canal.</p>
                <p>Monitoreando el tráfico en el puerto: {PUERTO}</p>
            </div>
        </body>
        </html>"""
        self.wfile.write(html.encode("utf-8"))

if __name__ == "__main__":
    server_address = ('localhost', PUERTO)
    httpd = http.server.HTTPServer(server_address, HandlerExamen)
    
    if MODO == "HTTPS":
        print("Cargando los certificados previamente creados...")
        # Crear contexto SSL/TLS obligatorio
        contexto_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        try:
            # Forzamos al servidor a usar TUS llaves y certificados (no autogenerados)
            contexto_ssl.load_cert_chain(certfile=CERTIFICADO_SERVIDOR, keyfile=LLAVE_SERVIDOR)
        except FileNotFoundError:
            print("❌ Error: No se encontraron los archivos .pem en la carpeta 'llaves/'.")
            sys.exit(1)
            
        # Envolver el socket para activar HTTPS
        httpd.socket = contexto_ssl.wrap_socket(httpd.socket, server_side=True)
        print(f"🔒 Servidor SEGURO ejecutándose en https://localhost:{PUERTO}")
    else:
        print(f"⚠️ Servidor INSEGURO ejecutándose en http://localhost:{PUERTO}")
        print("Todo lo que escribas o veas aquí será visible en Wireshark.")

    print("Presiona Ctrl+C para detener el servidor.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")