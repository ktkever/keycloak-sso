"""게시글 작성자 서명 (가점 #2 응용)

- 사용자(Keycloak sub)마다 P-256 키 쌍을 하나 만든다.
- 글을 저장·수정할 때 작성자의 개인키로 글 내용에 ECDSA 서명을 붙인다.
- 글을 볼 때마다 작성자의 공개키로 서명을 검증한다.
  → DB를 직접 고쳐 내용을 바꾸면 서명이 맞지 않아 "변조 감지"가 표시된다.

개인키 보관
- 개인키 d는 DB에 그대로 저장하지 않고, .env의 SIGNING_MASTER_KEY로 만든 마스크와 XOR해서 저장한다.
  마스크 = HMAC-SHA256(SIGNING_MASTER_KEY, sub)
- 그래서 DB 파일만 손에 넣은 공격자는 개인키를 몰라 내용을 바꾼 뒤 다시 서명할 수 없다.
- 시연용 단순화: 실제 서비스라면 개인키는 사용자 기기(패스키 등)나 HSM에 두는 것이 맞다.
"""
import hashlib
import hmac
import json
import os
import time

import ecdsa_manual as ec

KEY_SCHEMA = """
CREATE TABLE IF NOT EXISTS user_keys (
    sub TEXT PRIMARY KEY,
    d_wrapped TEXT NOT NULL,   -- 개인키 d XOR HMAC 마스크 (hex)
    qx TEXT NOT NULL,          -- 공개키 Q = dG 의 x (hex)
    qy TEXT NOT NULL,          -- 공개키 Q = dG 의 y (hex)
    created_at INTEGER NOT NULL
);
"""
POST_SIG_COLUMNS = {"sig_r": "TEXT", "sig_s": "TEXT", "signed_at": "INTEGER"}


def migrate(conn):
    """user_keys 테이블을 만들고, 기존 posts 테이블에 서명 칼럼을 추가"""
    conn.executescript(KEY_SCHEMA)
    have = {row[1] for row in conn.execute("PRAGMA table_info(posts)")}
    for col, typ in POST_SIG_COLUMNS.items():
        if col not in have:
            conn.execute(f"ALTER TABLE posts ADD COLUMN {col} {typ}")
    conn.commit()


# ── 개인키 감싸기 / 풀기 ────────────────────────────────────────────
def _mask(sub: str) -> int:
    master = (os.environ.get("SIGNING_MASTER_KEY") or os.environ["FLASK_SECRET_KEY"]).encode()
    return int.from_bytes(hmac.new(master, sub.encode(), hashlib.sha256).digest(), "big")


def get_or_create_key(db, sub):
    """(d, Q) 반환. 처음 글을 쓰는 사용자면 키 쌍을 새로 만든다."""
    row = db.execute("SELECT * FROM user_keys WHERE sub = ?", (sub,)).fetchone()
    if row is None:
        d, Q = ec.generate_keypair()
        db.execute(
            "INSERT INTO user_keys (sub, d_wrapped, qx, qy, created_at) VALUES (?, ?, ?, ?, ?)",
            (sub, format(d ^ _mask(sub), "064x"), format(Q[0], "064x"), format(Q[1], "064x"), int(time.time())),
        )
        return d, Q
    d = int(row["d_wrapped"], 16) ^ _mask(sub)
    return d, (int(row["qx"], 16), int(row["qy"], 16))


def get_public_key(db, sub):
    row = db.execute("SELECT qx, qy FROM user_keys WHERE sub = ?", (sub,)).fetchone()
    return None if row is None else (int(row["qx"], 16), int(row["qy"], 16))


# ── 서명 대상 메시지 m ─────────────────────────────────────────────
def canonical_message(post, signed_at) -> bytes:
    """서명할 필드를 정해진 순서의 JSON으로 직렬화 → 같은 글이면 항상 같은 바이트열"""
    return json.dumps(
        {
            "post_id": post["id"],
            "category": post["category"],
            "title": post["title"],
            "body": post["body"],
            "author_sub": post["author_sub"],
            "signed_at": signed_at,
        },
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


# ── 서명 / 검증 ─────────────────────────────────────────────────────
def sign_post(db, post_id):
    """저장된 글을 작성자의 개인키로 서명하고 (r, s)를 posts에 기록"""
    post = db.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    d, _ = get_or_create_key(db, post["author_sub"])
    signed_at = int(time.time())
    r, s = ec.ecdsa_sign(canonical_message(post, signed_at), d)
    db.execute(
        "UPDATE posts SET sig_r = ?, sig_s = ?, signed_at = ? WHERE id = ?",
        (format(r, "064x"), format(s, "064x"), signed_at, post_id),
    )


_cache = {}  # (서명 대상 바이트열, r, s, Q) → 검증 결과. 목록 화면에서 같은 글을 반복 계산하지 않도록


def verify_post(db, post, detail=False):
    """반환: {"status": "valid" | "tampered" | "unsigned" | "nokey", ...}"""
    if not post["sig_r"]:
        return {"status": "unsigned"}
    Q = get_public_key(db, post["author_sub"])
    if Q is None:
        return {"status": "nokey"}
    m = canonical_message(post, post["signed_at"])
    r, s = int(post["sig_r"], 16), int(post["sig_s"], 16)
    key = (m, r, s, Q)
    if detail or key not in _cache:
        steps = ec.ecdsa_verify(m, r, s, Q)
        _cache[key] = steps["valid"]
    else:
        steps = {"valid": _cache[key]}
    result = {"status": "valid" if steps["valid"] else "tampered"}
    if detail:
        e = int.from_bytes(hashlib.sha256(m).digest(), "big")
        result.update(steps=steps, message=m.decode("utf-8"), Q=Q, e=e)
    return result
