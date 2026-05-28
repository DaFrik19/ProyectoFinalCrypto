import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

def generar_par_llaves_rsa(bits=2048):
    """
    Genera un par de llaves RSA (pública y privada).
    """
    print(f"Generando par de llaves RSA de {bits} bits...")
    
    # Generación de la llave privada
    llave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=bits
    )
    
    # Extracción de la llave pública a partir de la privada
    llave_publica = llave_privada.public_key()
    
    return llave_privada, llave_publica

def guardar_llave_privada(llave_privada, nombre_archivo, password=None):
    """
    Guarda la llave privada en formato PEM.
    """
    if password:
        # Si se proporciona contraseña, se cifra el archivo PEM
        algoritmo_cifrado = serialization.BestAvailableEncryption(password.encode())
    else:
        # Si no, se guarda en texto claro (No recomendado para producción, útil para pruebas)
        algoritmo_cifrado = serialization.NoEncryption()

    pem_privado = llave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=algoritmo_cifrado
    )
    
    with open(nombre_archivo, 'wb') as f:
        f.write(pem_privado)
    print(f"Llave privada guardada en: {nombre_archivo}")

def guardar_llave_publica(llave_publica, nombre_archivo):
    """
    Guarda la llave pública en formato PEM (SubjectPublicKeyInfo).
    """
    pem_publico = llave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    with open(nombre_archivo, 'wb') as f:
        f.write(pem_publico)
    print(f"Llave pública guardada en: {nombre_archivo}")

if __name__ == "__main__":
    # Crear un directorio para organizar las llaves y mantener el orden
    os.makedirs("llaves", exist_ok=True)
    
    # =========================================================================
    # ROLES 1: Generación de llaves para la Autoridad Certificadora (CA)
    # =========================================================================
    print("--- GENERANDO LLAVES PARA LA AUTORIDAD CERTIFICADORA (CA) ---")
    ca_privada, ca_publica = generar_par_llaves_rsa(bits=4096)
    
    guardar_llave_privada(ca_privada, "llaves/ca_key.pem", password="SuperPasswordCA123")
    guardar_llave_publica(ca_publica, "llaves/ca_public_key.pem")
    
    print("\n" + "="*50 + "\n")
    
    # =========================================================================
    # ROLES 2: Generación de llaves para el Servidor Final
    # Recomendación: 2048 bits es excelente por rendimiento en conexiones HTTPS.
    # =========================================================================
    print("--- GENERANDO LLAVES PARA EL SERVIDOR WEB ---")
    server_privada, server_publica = generar_par_llaves_rsa(bits=2048)
    
    # La del servidor usualmente se deja sin contraseña en entornos automatizados 
    # para que el servidor web (Apache/IIS) pueda iniciar sin intervención humana.
    guardar_llave_privada(server_privada, "llaves/server_key.pem", password=None)
    guardar_llave_publica(server_publica, "llaves/server_public_key.pem")
    
    print("\n¡Proceso completado con éxito! Revisa la carpeta 'llaves'.")