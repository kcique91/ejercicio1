import sys
import base64
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_FILE = "llave.key"
BLOCK_SIZE = 16

# -------- PADDING --------
def pad(data):
    padding_length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_length]) * padding_length

def unpad(data):
    return data[:-data[-1]]

# -------- LLAVE --------
def generar_llave():
    key = get_random_bytes(32)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    print("Llave generada")

def cargar_llave():
    with open(KEY_FILE, "rb") as f:
        return f.read()

# -------- CIFRAR --------
def cifrar(input_file, output_file):
    key = cargar_llave()

    with open(input_file, "rb") as f:
        data = f.read()

    data = pad(data)

    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)

    encrypted = cipher.encrypt(data)

    with open(output_file, "wb") as f:
        f.write(base64.b64encode(iv + encrypted))

    print("Archivo cifrado")

# -------- DESCIFRAR --------
def descifrar(input_file, output_file):
    key = cargar_llave()

    with open(input_file, "rb") as f:
        data = base64.b64decode(f.read())

    iv = data[:16]
    encrypted = data[16:]

    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted = unpad(cipher.decrypt(encrypted))

    with open(output_file, "wb") as f:
        f.write(decrypted)

    print("Archivo descifrado")

# -------- MAIN --------
if __name__ == "__main__":
    comando = sys.argv[1]

    if comando == "generar":
        generar_llave()
    elif comando == "cifrar":
        cifrar(sys.argv[2], sys.argv[3])
    elif comando == "descifrar":
        descifrar(sys.argv[2], sys.argv[3])