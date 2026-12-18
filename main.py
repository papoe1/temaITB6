import hashlib
import re
from z3 import *

with open("bitcoin_challenge.sh", "r") as f:
    content = f.read()

script_match = re.search(r'"\[(.*?)\]"', content)
tokens = script_match.group(1).split()

s = Solver()
# Reprezentăm fiecare byte b_1 .. b_33 pe 32 de biți (valoare 0..255)
b = [None] + [BitVec(f"b_{i}", 32) for i in range(1, 34)]
for i in range(1, 34):
    s.add(UGE(b[i], 0), ULE(b[i], 255))

def btc_signed_byte(bv):
    # În Bitcoin Script, un singur byte are bitul 7 ca bit de semn (sign-magnitude):
    # dacă bv >= 128, valoarea este -(bv - 128) = 128 - bv
    return If((bv & 0x80) != 0, 128 - bv, bv)

PUBKEY = "PUBKEY"
stack = [PUBKEY]

i = 0
while i < len(tokens):
    t = tokens[i]

    if t == "OP_DUP" and i + 1 < len(tokens) and tokens[i + 1] == "OP_HASH160":
        break

    # Extragere byte: <idx> OP_LEFT 1 OP_RIGHT [000a OP_CAT 2 OP_LEFT]
    if (
        i + 3 < len(tokens)
        and tokens[i + 1 : i + 4] == ["OP_LEFT", "1", "OP_RIGHT"]
        and stack
        and stack[-1] == PUBKEY
    ):
        stack.pop()
        idx = int(t)
        i += 4
        if (
            i + 3 < len(tokens)
            and tokens[i : i + 4] == ["000a", "OP_CAT", "2", "OP_LEFT"]
        ):
            # Cu 0x00 concatenat -> întreg pozitiv fără semn (0..255)
            stack.append(b[idx])
            i += 4
        else:
            # Fără 0x00 -> întreg Bitcoin Script pe 1 byte (sign-magnitude)
            stack.append(btc_signed_byte(b[idx]))
        continue

    if t == "OP_SIZE":
        i += 3
        continue
    elif t == "OP_DUP":
        stack.append(stack[-1])
    elif t == "OP_SWAP":
        stack[-1], stack[-2] = stack[-2], stack[-1]
    elif t == "OP_ADD":
        y, x = stack.pop(), stack.pop()
        stack.append(x + y)
    elif t == "OP_SUB":
        y, x = stack.pop(), stack.pop()
        stack.append(x - y)
    elif t == "OP_MUL":
        y, x = stack.pop(), stack.pop()
        stack.append(x * y)
    elif t == "OP_DIV":
        y, x = stack.pop(), stack.pop()
        stack.append(x / y)  # împărțire cu semn în Z3
    elif t == "OP_XOR":
        y, x = stack.pop(), stack.pop()
        stack.append(x ^ y)
    elif t == "OP_AND":
        y, x = stack.pop(), stack.pop()
        stack.append(x & y)
    elif t == "OP_LSHIFT":
        y, x = stack.pop(), stack.pop()
        stack.append(x << y)
    elif t == "OP_RSHIFT":
        y, x = stack.pop(), stack.pop()
        stack.append(x >> y)
    elif t == "OP_0NOTEQUAL":
        x = stack.pop()
        stack.append(If(x != 0, BitVecVal(1, 32), BitVecVal(0, 32)))
    elif t in ("OP_EQUAL", "OP_NUMEQUAL"):
        y, x = stack.pop(), stack.pop()
        stack.append(If(x == y, BitVecVal(1, 32), BitVecVal(0, 32)))
    elif t == "OP_NOT":
        x = stack.pop()
        stack.append(If(x == 0, BitVecVal(1, 32), BitVecVal(0, 32)))
    elif t == "OP_GREATERTHAN":
        y, x = stack.pop(), stack.pop()
        stack.append(If(x > y, BitVecVal(1, 32), BitVecVal(0, 32)))
    elif t == "OP_EQUALVERIFY":
        rhs, lhs = stack.pop(), stack.pop()
        s.add(lhs == rhs)
    else:
        stack.append(BitVecVal(int(t), 32))
    i += 1

# Caută soluția a cărei HASH160 coincide cu ținta
target_h160 = "a28e55ca4a1afb70ffd7d72795844c7e100da5a1"
found = False
while s.check() == sat:
    m = s.model()
    pubkey_bytes = bytes([m[b[idx]].as_long() for idx in range(1, 34)])
    ripemd = hashlib.new("ripemd160", hashlib.sha256(pubkey_bytes).digest()).hexdigest()
    if ripemd == target_h160:
        print("SOLUTIE GASITA!")
        print("Solved 33-byte Public Key:", pubkey_bytes.hex())
        print("Computed HASH160:          ", ripemd)
        found = True
        break
    # Exclude această soluție dacă mai există și alte modele și continuă
    s.add(Or([b[idx] != m[b[idx]] for idx in range(1, 34)]))

if not found:
    print("Unsatisfiable")
