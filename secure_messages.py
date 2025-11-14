import os
import binascii
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

# 1. FNV-1 HASH (64-bit)
def fnv1_hash(data: bytes) -> int:
    FNV_prime = 1099511628211
    offset_basis = 14695981039346656037
    hash_value = offset_basis
    for byte in data:
        hash_value ^= byte
        hash_value = (hash_value * FNV_prime) & 0xFFFFFFFFFFFFFFFF
    return hash_value

# 2. COMPRESIÓN RLE
def rle_compress(data: bytes) -> bytes:
    compressed = bytearray()
    i = 0
    while i < len(data):
        count = 1
        while i + count < len(data) and data[i + count] == data[i] and count < 255:
            count += 1
        compressed.append(count)
        compressed.append(data[i])
        i += count
    return bytes(compressed)

def rle_decompress(compressed: bytes) -> bytes:
    decompressed = bytearray()
    i = 0
    while i < len(compressed):
        count = compressed[i]
        byte = compressed[i + 1]
        decompressed.extend([byte] * count)
        i += 2
    return bytes(decompressed)

# 3. VARIABLES GLOBALES (simulación en memoria)
mensaje_original = ""
hash_calculado = None
mensaje_comprimido = None
firma_digital = None
clave_publica = None
clave_privada = None


# 4. GENERAR CLAVES RSA
def generar_claves():
    global clave_privada, clave_publica
    clave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    clave_publica = clave_privada.public_key()
    print("Claves RSA generadas correctamente (2048 bits).")
    print(f"Clave pública (primeros 100 chars): {clave_publica.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode()[:100]}...")


# MENÚ PRINCIPAL
def main():
    print("\n" + "="*70)
    print("    MENSAJERÍA SEGURA: HASH FNV-1 + RLE + FIRMA RSA")
    print("="*70)

    while True:
        print("\n" + "─" * 50)
        print("1. Ingresar mensaje")
        print("2. Calcular hash FNV-1")
        print("3. Comprimir mensaje")
        print("4. Firmar el hash con clave privada RSA")
        print("5. Simular envío (mensaje comprimido + firma + clave pública)")
        print("6. Descomprimir y verificar firma (clave pública)")
        print("7. Mostrar si el mensaje es auténtico o alterado")
        print("8. Salir")
        print("─" * 50)

        opcion = input("\nSeleccione una opción (1-8): ").strip()

        # 1. INGRESAR MENSAJE
        if opcion == "1":
            global mensaje_original
            mensaje_original = input("\nIngrese el mensaje: ").strip()
            if mensaje_original:
                print(f"Mensaje ingresado ({len(mensaje_original)} caracteres).")
            else:
                print("Advertencia: Mensaje vacío.")

        # 2. CALCULAR HASH FNV-1
        elif opcion == "2":
            if not mensaje_original:
                print("Error: Primero ingrese un mensaje (opción 1).")
                continue
            hash_bytes = mensaje_original.encode('utf-8')
            global hash_calculado
            hash_calculado = fnv1_hash(hash_bytes)
            print(f"Hash FNV-1 calculado: {hex(hash_calculado)}")

        # 3. COMPRIMIR MENSAJE
        elif opcion == "3":
            if not mensaje_original:
                print("Error: Primero ingrese un mensaje (opción 1).")
                continue
            msg_bytes = mensaje_original.encode('utf-8')
            global mensaje_comprimido
            mensaje_comprimido = rle_compress(msg_bytes)
            print(f"Tamaño original: {len(msg_bytes)} bytes")
            print(f"Tamaño comprimido (RLE): {len(mensaje_comprimido)} bytes")
            print(f"Compresión: {len(mensaje_comprimido)/len(msg_bytes):.2%}")

        # 4. FIRMAR EL HASH
        elif opcion == "4":
            if hash_calculado is None:
                print("Error: Primero calcule el hash (opción 2).")
                continue
            if clave_privada is None:
                print("Claves RSA")
                generar_claves()
            try:
                hash_bytes = hash_calculado.to_bytes(8, 'big')
                global firma_digital
                firma_digital = clave_privada.sign(
                    hash_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                firma_hex = binascii.hexlify(firma_digital).decode()
                print("Hash firmado con clave privada.")
                print(f"Firma digital (hex, primeros 100): {firma_hex[:100]}...")
            except Exception as e:
                print(f"Error al firmar: {e}")

        # 5. SIMULAR ENVÍO
        elif opcion == "5":
            if mensaje_comprimido is None or firma_digital is None:
                print("Error: Complete compresión (3) y firma (4) antes de enviar.")
                continue
            # Simulación en memoria
            print("Simulando envío...")
            print("Enviado: mensaje_comprimido + firma_digital")
            print("Clave pública NO se transmite (seguridad).")
            print("Mensaje listo para recepción.")

        # 6. VERIFICAR FIRMA
        elif opcion == "6":
            if mensaje_comprimido is None or firma_digital is None:
                print("Error: No hay mensaje enviado. Use opción 5.")
                continue
            if clave_publica is None:
                print("Error: Clave pública no disponible (no se transmitió).")
                continue

            try:
                # 1. Descomprimir
                decompressed = rle_decompress(mensaje_comprimido)
                msg_recibido = decompressed.decode('utf-8')
                print(f"Mensaje descomprimido: {msg_recibido}")

                # 2. Calcular hash del mensaje recibido
                hash_recibido = fnv1_hash(decompressed)
                hash_bytes = hash_recibido.to_bytes(8, 'big')

                # 3. Verificar firma
                clave_publica.verify(
                    firma_digital,
                    hash_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                print("Firma verificada correctamente.")
                # Marcar como válido para opción 7
                global mensaje_valido
                mensaje_valido = True
                print("Mensaje listo para validación final (opción 7).")

            except InvalidSignature:
                print("FIRMA INVÁLIDA: El mensaje fue alterado.")
                mensaje_valido = False
            except Exception as e:
                print(f"Error en verificación: {e}")

        # 7. MOSTRAR RESULTADO FINAL
        elif opcion == "7":
            if 'mensaje_valido' not in globals():
                print("Primero ejecute la verificación (opción 6).")
                continue
            if mensaje_valido:
                print("\n" + "="*50)
                print("   MENSAJE AUTÉNTICO Y NO MODIFICADO")
                print("="*50)
            else:
                print("\n" + "="*50)
                print("   MENSAJE ALTERADO O FIRMA NO VÁLIDA")
                print("="*50)

        # 8. SALIR
        elif opcion == "8":
            print("Cerrando programa")
            break

        else:
            print("Opción inválida. Intente de nuevo.")

mensaje_valido = None

if __name__ == "__main__":
    main()