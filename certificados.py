import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

# =========================================================================
# CONFIGURACIÓN DE IDENTIDADES (X.509 Subject/Issuer)
# =========================================================================

# Identidad para nuestra Autoridad Certificadora
identidad_ca = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "MX"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CDMX"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Mexico"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mi Propia CA S.A."),
    x509.NameAttribute(NameOID.COMMON_NAME, "Mi CA Raiz RSA"),
])

# Identidad para el Servidor Web Final
identidad_servidor = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "MX"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "CDMX"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "Mexico"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Servidor Seguro S.A."),
    # El COMMON_NAME debe coincidir con el dominio exacto o IP que usará el servidor
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"), 
])

# =========================================================================
# FUNCIONES AUXILIARES: Cargar Llaves de la Fase 1
# =========================================================================

def cargar_llave_privada(ruta, password=None):
    with open(ruta, "rb") as key_file:
        return serialization.load_pem_private_key(
            key_file.read(),
            password=password.encode() if password else None
        )

def cargar_llave_publica(ruta):
    with open(ruta, "rb") as key_file:
        return serialization.load_pem_public_key(key_file.read())

# =========================================================================
# PASO 2.1: Creación de la CA Raíz (Self-signed)
# =========================================================================
def emitir_certificado_ca(ca_privada, ca_publica):
    print("Emitiendo Certificado Raíz de la CA (Auto-firmado)...")
    
    # Un certificado raíz se emite a sí mismo, por eso Issuer y Subject son iguales
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(identidad_ca)
    builder = builder.issuer_name(identidad_ca)
    builder = builder.public_key(ca_publica)
    builder = builder.serial_number(x509.random_serial_number())
    
    # Tiempos de validez (Recomendado para CA: Largo plazo, ej. 10 años)
    ahora = datetime.datetime.now(datetime.timezone.utc)
    builder = builder.not_valid_before(ahora)
    builder = builder.not_valid_after(ahora + datetime.timedelta(days=3650))
    
    # EXTENSIONES CRÍTICAS: Definir que este certificado ES una CA
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True
    )
    
    # Firmar el certificado usando la propia llave privada de la CA
    certificado_ca = builder.sign(ca_privada, hashes.SHA256())
    
    # Guardar en formato PEM
    with open("llaves/ca_cert.pem", "wb") as f:
        f.write(certificado_ca.public_bytes(serialization.Encoding.PEM))
    print("Certificado CA guardado en: llaves/ca_cert.pem")
    return certificado_ca

# =========================================================================
# PASO 2.2: Emisión del Certificado del Servidor (Firmado por la CA)
# =========================================================================
def emitir_certificado_servidor(ca_privada, certificado_ca, server_publica):
    print("\nEmitiendo Certificado del Servidor (Firmado por la CA)...")
    
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(identidad_servidor)
    builder = builder.issuer_name(certificado_ca.subject) # El emisor es la CA
    builder = builder.public_key(server_publica)
    builder = builder.serial_number(x509.random_serial_number())
    
    # Tiempos de validez (Recomendado para servidores: Corto plazo, ej. 1 año)
    ahora = datetime.datetime.now(datetime.timezone.utc)
    builder = builder.not_valid_before(ahora)
    builder = builder.not_valid_after(ahora + datetime.timedelta(days=365))
    
    # EXTENSIONES: No es una CA, es para autenticación de servidor web
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    )
    
    # Extensión SAN (Subject Alternative Name) - REQUISITO MODERNO DE NAVEGADORES
    # Sin esto, Chrome o Edge marcarán error aunque la CA sea confiable.
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
    )
    
    # Firmar el certificado del servidor usando la llave privada de la CA
    certificado_servidor = builder.sign(ca_privada, hashes.SHA256())
    
    # Guardar en formato PEM
    with open("llaves/server_cert.pem", "wb") as f:
        f.write(certificado_servidor.public_bytes(serialization.Encoding.PEM))
    print("Certificado de Servidor guardado en: llaves/server_cert.pem")

# =========================================================================
# EJECUCIÓN PRINCIPAL
# =========================================================================
if __name__ == "__main__":
    try:
        # 1. Cargar los recursos generados en la Fase 1
        ca_key = cargar_llave_privada("llaves/ca_key.pem", password="SuperPasswordCA123")
        ca_pub = cargar_llave_publica("llaves/ca_public_key.pem")
        
        server_pub = cargar_llave_publica("llaves/server_public_key.pem")
        
        # 2. Correr el proceso de la Fase 2
        cert_ca = emitir_certificado_ca(ca_key, ca_pub)
        emitir_certificado_servidor(ca_key, cert_ca, server_pub)
        
        print("\n¡Fase 2 completada con éxito! Ahora tienes la cadena de confianza lista.")
        
    except FileNotFoundError:
        print("Error: No se encontraron las llaves de la Fase 1. Asegúrate de haber ejecutado el primer script.")