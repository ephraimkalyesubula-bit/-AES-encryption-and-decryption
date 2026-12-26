import tkinter as tk
from tkinter import messagebox
import os


# AES helper functions

def gmul(a, b):
    # Multiply two values using the AES byte rules.
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return p


def make_sbox():
    # Create the substitution table used in AES.
    sbox = []
    for x in range(256):
        inv = 0
        if x:
            for y in range(1, 256):
                if gmul(x, y) == 1:
                    inv = y
                    break
        s = inv
        for i in range(1, 5):
            s ^= ((inv << i) | (inv >> (8 - i))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = make_sbox()
INV_SBOX = [SBOX.index(i) for i in range(256)]

MIX = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
INV_MIX = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]


# AES round operations

def sub_bytes(s, box):
    return [box[b] for b in s]


def shift_rows(s):
    return [s[(i + 4 * (i % 4)) % 16] for i in range(16)]


def inv_shift_rows(s):
    return [s[(i - 4 * (i % 4)) % 16] for i in range(16)]


def mix_columns(s, m):
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for k in range(4):
                v ^= gmul(m[r][k], col[k])
            out.append(v)
    return out


def add_round_key(s, key):
    return [a ^ b for a, b in zip(s, key)]


# Round key preparation

def expand_key(key):
    nk = len(key) // 4          # 4, 6 or 8 words
    rounds = nk + 6             # 10, 12 or 14
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]  # Rotate the bytes.
            t = [SBOX[b] for b in t]  # Replace the bytes.
            t[0] ^= rcon  # Add the round constant.
            rcon = gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


# Work on one block at a time

def encrypt_block(block, keys, steps=None):
    s = add_round_key(block, keys[0])
    if steps is not None:
        steps.append("round 0:  " + bytes(s).hex())
    for r in range(1, len(keys) - 1):
        s = sub_bytes(s, SBOX)
        s = shift_rows(s)
        s = mix_columns(s, MIX)
        s = add_round_key(s, keys[r])
        if steps is not None:
            steps.append(f"round {r}:  " + bytes(s).hex())
    s = sub_bytes(s, SBOX)
    s = shift_rows(s)
    s = add_round_key(s, keys[-1])  # The final round skips MixColumns.
    if steps is not None:
        steps.append(f"round {len(keys) - 1}: " + bytes(s).hex())
    return s


def decrypt_block(block, keys):
    s = add_round_key(block, keys[-1])
    for r in range(len(keys) - 2, 0, -1):
        s = inv_shift_rows(s)
        s = sub_bytes(s, INV_SBOX)
        s = add_round_key(s, keys[r])
        s = mix_columns(s, INV_MIX)
    s = inv_shift_rows(s)
    s = sub_bytes(s, INV_SBOX)
    return add_round_key(s, keys[0])


# Encrypt or decrypt the full message

def encrypt(data, key, steps=None):
    keys = expand_key(key)
    n = 16 - len(data) % 16
    data = data + bytes([n]) * n  # Add padding bytes.
    iv = list(os.urandom(16))
    prev = iv
    out = iv[:]
    for i in range(0, len(data), 16):
        block = [a ^ b for a, b in zip(data[i:i + 16], prev)]
        prev = encrypt_block(block, keys, steps if i == 0 else None)
        out += prev
    return bytes(out)


def decrypt(data, key):
    keys = expand_key(key)
    prev = list(data[:16])
    out = []
    for i in range(16, len(data), 16):
        block = list(data[i:i + 16])
        out += [a ^ b for a, b in zip(decrypt_block(block, keys), prev)]
        prev = block
    n = out[-1]
    if n < 1 or n > 16:
        raise ValueError("bad padding")
    return bytes(out[:-n])


# Window functions

def get_key():
    key = key_entry.get().encode("utf-8")
    if len(key) not in (16, 24, 32):
        raise ValueError("The key must be 16, 24 or 32 bytes (128, 192 or 256 bits).")
    return key


def set_text(box, text):
    box.delete("1.0", "end")
    box.insert("1.0", text)


def encrypt_click():
    try:
        key = get_key()
        message = message_box.get("1.0", "end-1c")
        if not message:
            raise ValueError("Enter a message first.")
        steps = []
        result = encrypt(message.encode("utf-8"), key, steps)
        set_text(cipher_box, result.hex())
        set_text(decrypted_box, "")
        info = f"AES-{len(key) * 8}, {len(key) // 4 + 6} rounds\n"
        info += "IV: " + result[:16].hex() + "\n"
        info += "state after each round (first block):\n" + "\n".join(steps)
        set_text(details_box, info)
    except ValueError as e:
        messagebox.showerror("Error", str(e))


def decrypt_click():
    try:
        key = get_key()
        data = bytes.fromhex("".join(cipher_box.get("1.0", "end-1c").split()))
        if len(data) < 32 or len(data) % 16 != 0:
            raise ValueError("The ciphertext is not complete.")
        set_text(decrypted_box, decrypt(data, key).decode("utf-8"))
    except ValueError as e:
        messagebox.showerror("Error", str(e))
    except UnicodeDecodeError:
        messagebox.showerror("Error", "Wrong key, the result is not readable text.")


window = tk.Tk()
window.title("AES Encryption and Decryption")
window.geometry("700x720")

tk.Label(window, text="AES Encryption and Decryption", font=("Arial", 16, "bold")).pack(pady=8)

tk.Label(window, text="Plaintext message").pack()
message_box = tk.Text(window, height=4, width=75)
message_box.pack(pady=4)

tk.Label(window, text="Secret key (16, 24 or 32 bytes)").pack()
key_entry = tk.Entry(window, width=60)
key_entry.pack(pady=4)

tk.Button(window, text="Encrypt", command=encrypt_click).pack(pady=6)

tk.Label(window, text="Ciphertext (hex, first 16 bytes are the IV)").pack()
cipher_box = tk.Text(window, height=5, width=75)
cipher_box.pack(pady=4)

tk.Button(window, text="Decrypt", command=decrypt_click).pack(pady=6)

tk.Label(window, text="Decrypted message").pack()
decrypted_box = tk.Text(window, height=3, width=75)
decrypted_box.pack(pady=4)

tk.Label(window, text="Details").pack()
details_box = tk.Text(window, height=14, width=75)
details_box.pack(pady=4)

window.mainloop()
