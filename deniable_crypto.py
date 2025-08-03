import os
import getpass
import hashlib
import struct
import json
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt

HEADER_LEN=4096
MAGIC=b'DENIABLEENC'
VERSION=1
SALT_LEN=16
KEY_LEN=32
NONCE_LEN=12
TAG_LEN=16

def derive_key(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode(), salt, KEY_LEN, N=2**14, r=8, p=1)

def encrypt_data(key: bytes, plaintext: bytes) -> bytes:
    nonce=os.urandom(NONCE_LEN)
    cipher=AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag=cipher.encrypt_and_digest(plaintext)
    return nonce + ciphertext + tag

def decrypt_data(key: bytes, data: bytes) -> bytes:
    nonce=data[:NONCE_LEN]
    tag=data[-TAG_LEN:]
    ciphertext=data[NONCE_LEN:-TAG_LEN]
    cipher=AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext=cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext

def create_container(filepath=None):
    if not filepath or filepath.strip() == "":
        filepath="mycontainer.enc"
    if os.path.exists(filepath):
        print("File exists")
        return
    with open(filepath, 'wb') as f:
        f.write(MAGIC)
        f.write(struct.pack('>I', VERSION))
        f.write(b'\x00' * (HEADER_LEN - len(MAGIC) - 4))
    print("Created container:", filepath)

def read_header(f):
    f.seek(0)
    magic=f.read(len(MAGIC))
    if magic != MAGIC:
        raise ValueError("Not a valid container file")
    version_bytes=f.read(4)
    version=struct.unpack('>I', version_bytes)[0]
    if version != VERSION:
        raise ValueError("Unsupported container version")
    return True

def list_volumes(filepath):
    if not os.path.exists(filepath):
        print("Container file not found")
        return
    with open(filepath, 'rb') as f:
        try:
            read_header(f)
        except Exception as e:
            print("Error reading container header:", e)
            return
        f.seek(HEADER_LEN)
        index=1
        found=False
        print("Volumes (password hashes shown):")
        while True:
            length_bytes=f.read(4)
            if not length_bytes or len(length_bytes) < 4:
                break
            vol_len=struct.unpack('>I', length_bytes)[0]
            vol_data=f.read(vol_len)
            if len(vol_data) < vol_len:
                break
            salt=vol_data[:SALT_LEN]
            passhash=vol_data[SALT_LEN:SALT_LEN+32]
            print(f"  Volume #{index}: {passhash.hex()[:16]}...")
            found=True
            index += 1
        if not found:
            print("No volumes found")

def add_volume(filepath, password, input_files):
    if not os.path.exists(filepath):
        print("Container file not found")
        return
    for infile in input_files:
        if not os.path.exists(infile):
            print(f"Input file not found: {infile}")
            return

    files_data=[]
    total_data=b""
    manifest=[]

    for infile in input_files:
        filename=os.path.basename(infile)
        with open(infile, 'rb') as f:
            data=f.read()
        manifest.append({"filename": filename, "size": len(data)})
        total_data += data

    manifest_json=json.dumps(manifest).encode('utf-8')
    manifest_len=struct.pack('>I', len(manifest_json))
    payload=manifest_len + manifest_json + total_data

    salt=os.urandom(SALT_LEN)
    key=derive_key(password, salt)
    passhash=hashlib.sha256(password.encode()).digest()

    with open(filepath, 'rb+') as f:
        read_header(f)
        f.seek(HEADER_LEN)
        # Check password uniqueness
        while True:
            length_bytes=f.read(4)
            if not length_bytes or len(length_bytes) < 4:
                break
            vol_len=struct.unpack('>I', length_bytes)[0]
            vol_data=f.read(vol_len)
            if len(vol_data) < vol_len:
                break
            existing_passhash=vol_data[SALT_LEN:SALT_LEN+32]
            if existing_passhash == passhash:
                print("Error: This password already exists for another volume.")
                return

        encrypted=encrypt_data(key, payload)
        volume_payload=salt + passhash + encrypted
        f.seek(0, os.SEEK_END)
        f.write(struct.pack('>I', len(volume_payload)))
        f.write(volume_payload)
    print(f"Added volume with {len(input_files)} file(s) to container")

def find_volume_by_password(f, password):
    passhash=hashlib.sha256(password.encode()).digest()
    key=None
    volume_offset=None
    volume_length=None

    f.seek(HEADER_LEN)
    offset=HEADER_LEN
    while True:
        length_bytes=f.read(4)
        if not length_bytes or len(length_bytes) < 4:
            break
        vol_len=struct.unpack('>I', length_bytes)[0]
        vol_data=f.read(vol_len)
        if len(vol_data) < vol_len:
            break
        salt=vol_data[:SALT_LEN]
        stored_passhash=vol_data[SALT_LEN:SALT_LEN+32]
        if stored_passhash == passhash:
            key=derive_key(password, salt)
            volume_offset=offset
            volume_length=4 + vol_len
            break
        offset += 4 + vol_len
    return volume_offset, volume_length, key

def extract_volume(filepath, password):
    if not os.path.exists(filepath):
        print("Container file not found")
        return
    with open(filepath, 'rb') as f:
        try:
            read_header(f)
        except Exception as e:
            print("Error reading container header:", e)
            return
        volume_offset, volume_length, key=find_volume_by_password(f, password)
        if volume_offset is None:
            print("No volume found for given password")
            return
        f.seek(volume_offset + 4 + SALT_LEN + 32)  # skip length, salt, passhash
        encrypted_data_len=volume_length - (4 + SALT_LEN + 32)
        encrypted_data=f.read(encrypted_data_len)
        try:
            plaintext=decrypt_data(key, encrypted_data)
        except Exception as e:
            print("Decryption failed:", e)
            return

        if len(plaintext) < 4:
            print("Corrupted volume data")
            return

        manifest_len=struct.unpack('>I', plaintext[:4])[0]
        if len(plaintext) < 4 + manifest_len:
            print("Corrupted volume data")
            return
        manifest_json=plaintext[4:4+manifest_len]
        try:
            manifest=json.loads(manifest_json.decode('utf-8'))
        except Exception as e:
            print("Failed to parse manifest:", e)
            return
        file_data_blob=plaintext[4+manifest_len:]

        offset=0
        for fileinfo in manifest:
            fname=fileinfo["filename"]
            fsize=fileinfo["size"]
            file_bytes=file_data_blob[offset:offset+fsize]
            offset += fsize
            with open(fname, 'wb') as out:
                out.write(file_bytes)
            print(f"Extracted {fname} ({fsize} bytes)")

def delete_volume(filepath, password):
    if not os.path.exists(filepath):
        print("Container file not found")
        return
    with open(filepath, 'rb+') as f:
        try:
            read_header(f)
        except Exception as e:
            print("Error reading container header:", e)
            return
        volumes=[]
        found=False
        passhash=hashlib.sha256(password.encode()).digest()
        f.seek(HEADER_LEN)
        while True:
            length_bytes=f.read(4)
            if not length_bytes or len(length_bytes) < 4:
                break
            vol_len=struct.unpack('>I', length_bytes)[0]
            vol_data=f.read(vol_len)
            if len(vol_data) < vol_len:
                break
            stored_passhash=vol_data[SALT_LEN:SALT_LEN+32]
            if stored_passhash == passhash:
                found=True
                continue  # skip this volume (delete)
            volumes.append((length_bytes, vol_data))
        if not found:
            print("No volume found for given password")
            return
        f.seek(0)
        f.truncate()
        f.write(MAGIC)
        f.write(struct.pack('>I', VERSION))
        f.write(b'\x00' * (HEADER_LEN - len(MAGIC) - 4))
        for length_bytes, vol_data in volumes:
            f.write(length_bytes)
            f.write(vol_data)
    print("Deleted volume with given password")

def extract_all(filepath):
    if not os.path.exists(filepath):
        print("Container file not found")
        return
    with open(filepath, 'rb') as f:
        try:
            read_header(f)
        except Exception as e:
            print("Error reading container header:", e)
            return
        f.seek(HEADER_LEN)
        idx=1
        while True:
            length_bytes=f.read(4)
            if not length_bytes or len(length_bytes) < 4:
                break
            vol_len=struct.unpack('>I', length_bytes)[0]
            vol_data=f.read(vol_len)
            if len(vol_data) < vol_len:
                break
            salt=vol_data[:SALT_LEN]
            stored_passhash=vol_data[SALT_LEN:SALT_LEN+32]
            password=getpass.getpass(f"Password for volume #{idx}: ")
            key=derive_key(password, salt)
            try:
                encrypted_data=vol_data[SALT_LEN+32:]
                plaintext=decrypt_data(key, encrypted_data)
            except Exception as e:
                print(f"Decryption failed for volume #{idx}: {e}")
                idx += 1
                continue

            manifest_len=struct.unpack('>I', plaintext[:4])[0]
            manifest_json=plaintext[4:4+manifest_len]
            manifest=json.loads(manifest_json.decode('utf-8'))
            file_data_blob=plaintext[4+manifest_len:]
            offset=0
            for fileinfo in manifest:
                fname=fileinfo["filename"]
                fsize=fileinfo["size"]
                file_bytes=file_data_blob[offset:offset+fsize]
                offset += fsize
                with open(fname, 'wb') as out:
                    out.write(file_bytes)
                print(f"Extracted {fname} from volume #{idx}")
            idx += 1

def menu():
    print("Deniable Encryption by J~Net 2025")
    while True:
        print("\n[1] Create container")
        print("[2] Add volume")
        print("[3] Extract volume")
        print("[4] Delete volume")
        print("[5] List volumes")
        print("[6] Extract all volumes")
        print("[0] Exit")
        ch=input("> ").strip()
        if ch == "1":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            create_container(f)
        elif ch == "2":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            password=getpass.getpass("Volume password: ")
            print("Enter input files separated by commas:")
            infiles=input("Input files: ").strip()
            input_files=[x.strip() for x in infiles.split(",") if x.strip()]
            if not input_files:
                print("No input files specified")
                continue
            add_volume(f, password, input_files)
        elif ch == "3":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            password=getpass.getpass("Volume password: ")
            extract_volume(f, password)
        elif ch == "4":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            password=getpass.getpass("Volume password: ")
            delete_volume(f, password)
        elif ch == "5":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            list_volumes(f)
        elif ch == "6":
            f=input("File [mycontainer.enc]: ").strip()
            if not f:
                f="mycontainer.enc"
            extract_all(f)
        elif ch == "0":
            break
        else:
            print("Invalid option")

if __name__ == "__main__":
    menu()

