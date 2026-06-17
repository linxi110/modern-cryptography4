"""
rsa_full.py - 完整可运行 RSA 破解脚本
支持 Frame0-Frame20
功能：
1. GCD攻击
2. Common Modulus攻击
3. Broadcast攻击 (e=3 / e=5)
4. Pollard p-1攻击
5. Fermat攻击
每个分片单独打印，最后拼接完整明文
"""

import gmpy2
from gmpy2 import powmod, invert, iroot
from pathlib import Path

# -----------------------------
# 工具函数
# -----------------------------
def int_to_bytes(m: int) -> bytes:
    return m.to_bytes((m.bit_length() + 7) // 8, byteorder='big')

def bytes_to_readable(b: bytes) -> str:
    return ''.join([chr(c) if 32 <= c <= 126 else '.' for c in b])

def egcd(a, b):
    if a == 0:
        return b, 0, 1
    else:
        g, y, x = egcd(b % a, a)
        return g, x - (b // a) * y, y

def compute_private_key(e, p, q):
    phi = (p - 1) * (q - 1)
    return invert(e, phi)

def rsa_decrypt(c, d, n):
    return powmod(c, d, n)

# -----------------------------
# Frame 数据读取
# -----------------------------
def load_frames(frame_dir):
    ns, es, cs, seqs = [], [], [], []
    for i in range(21):
        path = Path(frame_dir) / f"Frame{i}"
        with open(path, "r") as f:
            tmp = f.read().strip()
            ns.append(int(tmp[0:256],16))
            es.append(int(tmp[256:512],16))
            cs.append(int(tmp[512:768],16))
            seqs.append(i)
    frames = []
    for i in range(21):
        frames.append({
            'id': i,
            'n': ns[i],
            'e': es[i],
            'c': cs[i],
            'seq': seqs[i],
            'solved': False,
            'payload_bytes': b'',
            'm_text': ''
        })
    return frames

# -----------------------------
# GCD 攻击
# -----------------------------
def gcd_attack(frames):
    n = len(frames)
    attack_count = 0
    for i in range(n):
        if frames[i]['solved']:
            continue
        Ni = frames[i]['n']
        for j in range(i + 1, n):
            if frames[j]['solved']:
                continue
            Nj = frames[j]['n']
            g = gmpy2.gcd(Ni, Nj)
            if g > 1:
                p = g
                qi = Ni // p
                qj = Nj // p
                # Frame i
                try:
                    ei, ci = frames[i]['e'], frames[i]['c']
                    di = compute_private_key(ei, p, qi)
                    mi = rsa_decrypt(ci, di, Ni)
                    mi_bytes = int_to_bytes(mi)
                    payload = mi_bytes[-8:]  # 只取最后8字节
                    frames[i].update({
                        'solved': True,
                        'attack_method': 'GCD',
                        'p': p,
                        'q': qi,
                        'd': di,
                        'payload_bytes': payload,
                        'm_text': payload.decode(errors='ignore')
                    })
                    attack_count += 1
                    print(f"[GCD] Frame {frames[i]['id']} 明文片段:", frames[i]['m_text'])
                except:
                    continue
                # Frame j
                try:
                    ej, cj = frames[j]['e'], frames[j]['c']
                    dj = compute_private_key(ej, p, qj)
                    mj = rsa_decrypt(cj, dj, Nj)
                    mj_bytes = int_to_bytes(mj)
                    payload = mj_bytes[-8:]
                    frames[j].update({
                        'solved': True,
                        'attack_method': 'GCD',
                        'p': p,
                        'q': qj,
                        'd': dj,
                        'payload_bytes': payload,
                        'm_text': payload.decode(errors='ignore')
                    })
                    attack_count += 1
                    print(f"[GCD] Frame {frames[j]['id']} 明文片段:", frames[j]['m_text'])
                except:
                    continue
    print(f"[GCD攻击] 共破解 {attack_count} 个 Frame")
    return attack_count

# -----------------------------
# Common Modulus 攻击
# -----------------------------
def same_modulus(frames):
    n = len(frames)
    for i in range(n):
        for j in range(i + 1, n):
            if frames[i]['solved'] or frames[j]['solved']:
                continue
            if frames[i]['n'] == frames[j]['n']:
                n_common = frames[i]['n']
                e1, e2 = frames[i]['e'], frames[j]['e']
                c1, c2 = frames[i]['c'], frames[j]['c']
                g, s1, s2 = egcd(e1, e2)
                if s1 < 0:
                    s1 = -s1
                    c1 = gmpy2.invert(c1, n_common)
                if s2 < 0:
                    s2 = -s2
                    c2 = gmpy2.invert(c2, n_common)
                m = (powmod(c1, s1, n_common) * powmod(c2, s2, n_common)) % n_common
                m_bytes = int_to_bytes(m)
                payload = m_bytes[-8:]  # 只取最后8字节
                for f in [frames[i], frames[j]]:
                    f.update({
                        'solved': True,
                        'attack_method': 'Same Modulus',
                        'payload_bytes': payload,
                        'm_text': payload.decode(errors='ignore')
                    })
                    print(f"[Same Modulus] Frame {f['id']} 明文片段:", f['m_text'])
                return payload
    return None

# -----------------------------
# Broadcast 攻击 (CRT)
# -----------------------------
def crt(items):
    N = 1
    for n, _ in items:
        N *= n
    result = 0
    for n, c in items:
        m = N // n
        result += c * invert(m, n) * m
    return result % N

def broadcast_attack(frames, e_value, frame_ids):
    items = []
    for fid in frame_ids:
        f = frames[fid]
        items.append((f['n'], f['c']))
    C = crt(items)
    m, exact = iroot(C, e_value)
    if not exact:
        print(f"[Broadcast e={e_value}] failed")
        return
    plaintext = int_to_bytes(int(m))
    payload = plaintext[-8:]  # 只取最后8字节
    print(f"[Broadcast e={e_value}] 明文片段:")
    for fid in frame_ids:
        frames[fid]["solved"] = True
        frames[fid]["payload_bytes"] = payload
        frames[fid]["m_text"] = payload.decode(errors='ignore')
        print(f"Frame {fid}:", frames[fid]["m_text"])

# -----------------------------
# Pollard p-1 攻击
# -----------------------------
def pollard_p1_factor(n, B=1000000):
    a = 2
    for j in range(2, B):
        a = pow(a, j, n)
        d = gmpy2.gcd(a - 1, n)
        if 1 < d < n:
            return int(d)
    return None

def pollard_attack(frames):
    targets = [2, 6, 19]
    print("\n[Pollard p-1]")
    for fid in targets:
        frame = frames[fid]
        n = frame["n"]
        e = frame["e"]
        c = frame["c"]
        p = pollard_p1_factor(n)
        if p is None:
            print(f"Frame {fid} factor failed")
            continue
        q = n // p
        phi = (p - 1) * (q - 1)
        d = invert(e, phi)
        m = pow(c, d, n)
        m_bytes = int_to_bytes(int(m))
        payload = m_bytes[-8:]  # 只取最后8字节
        frame["solved"] = True
        frame["payload_bytes"] = payload
        frame["m_text"] = payload.decode(errors='ignore')
        print(f"\nFrame {fid} TEXT:", frame["m_text"])

# -----------------------------
# Fermat 攻击
# -----------------------------
def fermat_factor(n):
    a = gmpy2.isqrt(n)
    if a * a < n:
        a += 1
    while True:
        b2 = a * a - n
        b = gmpy2.isqrt(b2)
        if b * b == b2:
            p = a - b
            q = a + b
            return int(p), int(q)
        a += 1

def fermat_attack(frames):
    print("\n[Fermat Attack]")
    fid = 10
    frame = frames[fid]
    n = frame["n"]
    e = frame["e"]
    c = frame["c"]
    p, q = fermat_factor(n)
    phi = (p - 1) * (q - 1)
    d = invert(e, phi)
    m = pow(c, d, n)
    m_bytes = int_to_bytes(int(m))
    payload = m_bytes[-8:]  # 只取最后8字节
    frame["solved"] = True
    frame["payload_bytes"] = payload
    frame["m_text"] = payload.decode(errors='ignore')
    print(f"Frame {fid} TEXT:", frame["m_text"])

# -----------------------------
# 拼接完整明文
# -----------------------------
def assemble_message(frames):
    print("\n==============================")
    print("Frame恢复结果")
    print("==============================")

    for i in range(21):
        frame = frames[i]
        if frame["solved"]:
            try:
                txt = frame["payload_bytes"].decode(
                    errors="ignore"
                )
                txt = txt.rstrip("\x00")
            except:
                txt = ""
        else:
            txt = ""

        print(f"Frame{i:<2} {txt}")

# -----------------------------
# 运行
# -----------------------------
if __name__ == "__main__":
    frames = load_frames("D:/Desktop/密码学/实验4/密码挑战赛赛题三/附件3-2（发布截获数据）")
    print(f"读取到 {len(frames)} 个 Frame")
    gcd_attack(frames)
    same_modulus(frames)
    broadcast_attack(frames, 3, [7, 11, 15])
    broadcast_attack(frames, 5, [3, 8, 12, 16, 20])
    pollard_attack(frames)
    fermat_attack(frames)
    assemble_message(frames)