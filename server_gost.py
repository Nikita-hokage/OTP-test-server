#!/usr/bin/env python3
"""
ГОСТ OTP/TOTP TEST SERVER — standard-like protocol trace edition

Похож на обычный OTP/TOTP test server, но криптография заменена на ГОСТ:
  • TOTP-механика: RFC 6238
  • Dynamic truncation: RFC 4226
  • HMAC: ГОСТ Р 34.11-2012-256 / Стрибог-256
  • Хранение секрета: ГОСТ Р 34.12-2015 / Кузнечик в режиме CBC
  • Base32 secret для otpauth:// URI
  • WebSocket live audit
  • Debug endpoint текущего кода сервера

ВНИМАНИЕ:
  Это тестовый стенд. Он намеренно логирует полный secret, полный URI и полный OTP-код.
  Не используйте такой режим в продакшене.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import re
import secrets
import struct
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import quote

import gostcrypto
import qrcode
import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field, field_validator


# ═══════════════════════════════════════════════════════════════
#  CONFIG
# ═══════════════════════════════════════════════════════════════

TOTP_STEP = int(os.getenv("TOTP_STEP", "30"))
TOTP_DIGITS = int(os.getenv("TOTP_DIGITS", "6"))

# Для строгой проверки только текущего кода — 0.
# Для тестирования рассинхрона можно запустить: TOTP_WINDOW=1 python server_gost_standard_like.py
TOTP_WINDOW = int(os.getenv("TOTP_WINDOW", "0"))

SECRET_SIZE = int(os.getenv("SECRET_SIZE", "32"))  # 256-bit secret
KUZNYECHIK_BLOCK = 16
OTP_ALGORITHM = "GOST_STREEBOG_256"
ISSUER_DEFAULT = "ГОСТ OTP Test Server"

OTP_RE = re.compile(r"^[0-9]{6,8}$")
USER_ID_RE = re.compile(r"^[A-Za-z0-9_.@:+\-]{1,128}$")

DEMO_MASTER_KEY_HEX = "ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"


def load_master_key() -> bytearray:
    value = os.getenv("MASTER_KEY_HEX") or os.getenv("MASTER_KEY")
    if not value:
        value = DEMO_MASTER_KEY_HEX
        print("[WARNING] MASTER_KEY_HEX не задан. Используется DEMO мастер-ключ. Только для тестов.")

    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise RuntimeError("MASTER_KEY_HEX должен быть HEX-строкой") from exc

    if len(raw) != 32:
        raise RuntimeError("MASTER_KEY_HEX должен содержать 32 байта / 256 бит")

    return bytearray(raw)


MASTER_KEY = load_master_key()


# ═══════════════════════════════════════════════════════════════
#  AUDIT
# ═══════════════════════════════════════════════════════════════

@dataclass
class AuditEvent:
    event_id: str
    timestamp: str
    event_type: str
    level: str
    phase: str
    user_id: str
    description: str
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class AuditLogger:
    def __init__(self) -> None:
        self.events: List[AuditEvent] = []
        self._subscribers: List[WebSocket] = []
        self._lock = asyncio.Lock()

    async def subscribe(self, ws: WebSocket) -> None:
        async with self._lock:
            self._subscribers.append(ws)

    async def unsubscribe(self, ws: WebSocket) -> None:
        async with self._lock:
            if ws in self._subscribers:
                self._subscribers.remove(ws)

    def log(
        self,
        event_type: str,
        level: str,
        phase: str,
        user_id: str,
        description: str,
        details: Optional[dict] = None,
    ) -> AuditEvent:
        event = AuditEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=event_type,
            level=level,
            phase=phase,
            user_id=user_id,
            description=description,
            details=details or {},
        )
        self.events.append(event)
        try:
            asyncio.create_task(self._broadcast(event))
        except RuntimeError:
            pass
        return event

    async def _broadcast(self, event: AuditEvent) -> None:
        async with self._lock:
            subscribers = list(self._subscribers)

        dead: List[WebSocket] = []
        for ws in subscribers:
            try:
                await ws.send_json(event.to_dict())
            except Exception:
                dead.append(ws)

        for ws in dead:
            await self.unsubscribe(ws)

    def system_start(self) -> None:
        self.log(
            "SERVER_START",
            "INFO",
            "SYSTEM",
            "SYSTEM",
            "ГОСТ TOTP test server запущен",
            {
                "totp_base": "RFC 6238 / RFC 4226",
                "hmac_algorithm": "HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256",
                "secret_encoding": "Base32 RFC 4648",
                "secret_storage": "Кузнечик CBC, ГОСТ Р 34.12-2015 / 34.13-2015",
                "digits": TOTP_DIGITS,
                "period_sec": TOTP_STEP,
                "window": TOTP_WINDOW,
                "master_key_source": "env" if os.getenv("MASTER_KEY_HEX") or os.getenv("MASTER_KEY") else "demo_key",
                "warning": "Тестовый режим: полный secret, URI и OTP логируются",
            },
        )


audit = AuditLogger()


# ═══════════════════════════════════════════════════════════════
#  STORE
# ═══════════════════════════════════════════════════════════════

class UserStore:
    def __init__(self) -> None:
        self._store: Dict[str, dict] = {}

    def save(self, user_id: str, encrypted_secret: bytes, iv: bytes, secret_b32: str, issuer: str) -> None:
        self._store[user_id] = {
            "encrypted_secret": encrypted_secret,
            "iv": iv,
            "secret_b32": secret_b32,
            "issuer": issuer,
            "created_at": time.time(),
        }

    def get(self, user_id: str) -> Optional[dict]:
        return self._store.get(user_id)

    def exists(self, user_id: str) -> bool:
        return user_id in self._store

    def all_users(self) -> List[str]:
        return sorted(self._store.keys())


store = UserStore()


# ═══════════════════════════════════════════════════════════════
#  KUZNYECHIK CBC + PKCS#7
# ═══════════════════════════════════════════════════════════════

def pkcs7_pad(data: bytes, block_size: int = KUZNYECHIK_BLOCK) -> bytes:
    if block_size <= 0 or block_size > 255:
        raise ValueError("Invalid block_size")
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = KUZNYECHIK_BLOCK) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Invalid padded data length")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Invalid PKCS#7 padding length")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding bytes")
    return data[:-pad_len]


def kuznyechik_encrypt_cbc(plaintext: bytes, key: bytearray, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Kuznyechik key must be 32 bytes")
    if len(iv) != KUZNYECHIK_BLOCK:
        raise ValueError("CBC IV must be 16 bytes")

    cipher = gostcrypto.gostcipher.new(
        "kuznechik",
        key,
        gostcrypto.gostcipher.MODE_CBC,
        init_vect=bytearray(iv),
    )
    padded = pkcs7_pad(plaintext)
    return bytes(cipher.encrypt(bytearray(padded)))


def kuznyechik_decrypt_cbc(ciphertext: bytes, key: bytearray, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("Kuznyechik key must be 32 bytes")
    if len(iv) != KUZNYECHIK_BLOCK:
        raise ValueError("CBC IV must be 16 bytes")
    if len(ciphertext) == 0 or len(ciphertext) % KUZNYECHIK_BLOCK != 0:
        raise ValueError("Ciphertext length must be multiple of 16 bytes")

    cipher = gostcrypto.gostcipher.new(
        "kuznechik",
        key,
        gostcrypto.gostcipher.MODE_CBC,
        init_vect=bytearray(iv),
    )
    padded = bytes(cipher.decrypt(bytearray(ciphertext)))
    return pkcs7_unpad(padded)


# ═══════════════════════════════════════════════════════════════
#  GOST TOTP: RFC 6238 + HMAC-STRIBOG-256
# ═══════════════════════════════════════════════════════════════

def normalize_base32_no_padding(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def current_counter() -> int:
    return int(time.time()) // TOTP_STEP


def hmac_stribog256(secret: bytes, message: bytes) -> bytes:
    hmac_obj = gostcrypto.gosthmac.new(
        "HMAC_GOSTR3411_2012_256",
        bytearray(secret),
        data=bytearray(message),
    )
    return bytes(hmac_obj.digest())


def hotp_gost(secret: bytes, counter: int) -> tuple[str, str, int, int, str, str]:
    """
    ГОСТ-вариант HOTP/TOTP:
      1. msg = 8-byte big-endian counter
      2. HMAC-Стрибог-256(secret, msg)
      3. dynamic truncation RFC 4226
      4. modulo 10^digits

    Возвращает:
      code, hmac_hex, offset, truncated_int, counter_hex, selected_4bytes_hex
    """
    msg = struct.pack(">Q", counter)
    digest = hmac_stribog256(secret, msg)

    offset = digest[-1] & 0x0F
    four_bytes = digest[offset : offset + 4]
    truncated_int = struct.unpack(">I", four_bytes)[0] & 0x7FFFFFFF
    code = str(truncated_int % (10 ** TOTP_DIGITS)).zfill(TOTP_DIGITS)

    return code, digest.hex(), offset, truncated_int, msg.hex(), four_bytes.hex()


def make_otpauth_uri(issuer: str, user_id: str, secret_b32: str) -> str:
    label = f"{issuer}:{user_id}"
    return (
        f"otpauth://totp/{quote(label)}"
        f"?secret={quote(secret_b32)}"
        f"&issuer={quote(issuer)}"
        f"&algorithm={OTP_ALGORITHM}"
        f"&digits={TOTP_DIGITS}"
        f"&period={TOTP_STEP}"
    )


def make_qr_png_base64(data: str) -> str:
    img = qrcode.make(data)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def validate_user_id(user_id: str) -> str:
    user_id = user_id.strip()
    if not user_id:
        raise HTTPException(400, detail="user_id is required")
    if not USER_ID_RE.fullmatch(user_id):
        raise HTTPException(400, detail="user_id contains invalid characters")
    return user_id


def validate_otp_code(code: str) -> str:
    code = code.strip().replace(" ", "")
    if not OTP_RE.fullmatch(code) or len(code) != TOTP_DIGITS:
        raise HTTPException(400, detail=f"OTP must be exactly {TOTP_DIGITS} digits")
    return code


# ═══════════════════════════════════════════════════════════════
#  FASTAPI APP
# ═══════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    audit.system_start()
    yield


app = FastAPI(
    title="GOST OTP Protocol Trace Server",
    version="1.0.0-standard-like",
    docs_url="/docs",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ProvisionRequest(BaseModel):
    user_id: str = Field(..., examples=["alice"])
    issuer: str = Field(ISSUER_DEFAULT, examples=[ISSUER_DEFAULT])

    @field_validator("user_id")
    @classmethod
    def _user_id(cls, value: str) -> str:
        if not USER_ID_RE.fullmatch(value.strip()):
            raise ValueError("user_id contains invalid characters")
        return value.strip()

    @field_validator("issuer")
    @classmethod
    def _issuer(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("issuer is required")
        return value


class ValidateRequest(BaseModel):
    user_id: str = Field(..., examples=["alice"])
    code: str = Field(..., examples=["123456"])

    @field_validator("user_id")
    @classmethod
    def _user_id(cls, value: str) -> str:
        if not USER_ID_RE.fullmatch(value.strip()):
            raise ValueError("user_id contains invalid characters")
        return value.strip()

    @field_validator("code")
    @classmethod
    def _code(cls, value: str) -> str:
        code = value.strip().replace(" ", "")
        if not OTP_RE.fullmatch(code) or len(code) != TOTP_DIGITS:
            raise ValueError(f"OTP must be exactly {TOTP_DIGITS} digits")
        return code


@app.middleware("http")
async def trace_http(request: Request, call_next):
    start = time.time()
    body_preview = None

    if request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH"}:
        body = await request.body()
        try:
            body_preview = json.loads(body.decode("utf-8")) if body else None
        except Exception:
            body_preview = body.decode("utf-8", errors="replace")[:1000]

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        request = Request(request.scope, receive)

    if request.url.path.startswith("/api/"):
        audit.log(
            "API_REQUEST",
            "INFO",
            "API",
            "SYSTEM",
            f"HTTP {request.method} {request.url.path}",
            {
                "method": request.method,
                "path": request.url.path,
                "query": str(request.url.query),
                "client": request.client.host if request.client else None,
                "body": body_preview,
            },
        )

    response = await call_next(request)

    if request.url.path.startswith("/api/"):
        audit.log(
            "API_RESPONSE",
            "INFO",
            "API",
            "SYSTEM",
            f"HTTP response {response.status_code} for {request.method} {request.url.path}",
            {
                "status_code": response.status_code,
                "duration_ms": round((time.time() - start) * 1000, 2),
                "path": request.url.path,
            },
        )

    return response


@app.post("/api/provision")
async def provision(req: ProvisionRequest):
    user_id = validate_user_id(req.user_id)
    issuer = req.issuer.strip() or ISSUER_DEFAULT

    audit.log(
        "PROVISION_START",
        "INFO",
        "PROVISION",
        user_id,
        "Начата регистрация ГОСТ TOTP-токена",
        {"user_id": user_id, "issuer": issuer},
    )

    raw_secret = secrets.token_bytes(SECRET_SIZE)
    secret_b32 = normalize_base32_no_padding(raw_secret)

    audit.log(
        "SECRET_GENERATED",
        "INFO",
        "PROVISION",
        user_id,
        "Сгенерирован общий secret через CSPRNG",
        {
            "source": "secrets.token_bytes / os.urandom",
            "secret_hex": raw_secret.hex(),
            "secret_size_bytes": len(raw_secret),
            "secret_size_bits": len(raw_secret) * 8,
            "warning": "TEST MODE: полный secret логируется",
        },
    )

    audit.log(
        "SECRET_ENCODED",
        "INFO",
        "PROVISION",
        user_id,
        "Secret закодирован в Base32 для OTP-приложения",
        {
            "encoding": "Base32 RFC 4648 without padding",
            "secret_b32": secret_b32,
        },
    )

    iv = secrets.token_bytes(KUZNYECHIK_BLOCK)
    audit.log(
        "ENCRYPT_START",
        "INFO",
        "ENCRYPT",
        user_id,
        "Начато шифрование secret алгоритмом Кузнечик-CBC",
        {
            "cipher": "ГОСТ Р 34.12-2015 / Кузнечик",
            "mode": "CBC / ГОСТ Р 34.13-2015",
            "iv_hex": iv.hex(),
            "block_size_bytes": KUZNYECHIK_BLOCK,
        },
    )

    encrypted_secret = kuznyechik_encrypt_cbc(raw_secret, MASTER_KEY, iv)

    for index in range(0, len(encrypted_secret), KUZNYECHIK_BLOCK):
        block_no = index // KUZNYECHIK_BLOCK + 1
        total = len(encrypted_secret) // KUZNYECHIK_BLOCK
        audit.log(
            "ENCRYPT_BLOCK",
            "INFO",
            "ENCRYPT",
            user_id,
            f"Зашифрован блок {block_no}/{total}",
            {
                "block": block_no,
                "total_blocks": total,
                "ciphertext_block_hex": encrypted_secret[index : index + KUZNYECHIK_BLOCK].hex(),
            },
        )

    store.save(user_id, encrypted_secret, iv, secret_b32, issuer)

    audit.log(
        "SECRET_STORED",
        "INFO",
        "PROVISION",
        user_id,
        "Secret сохранён в тестовом in-memory хранилище в зашифрованном виде",
        {
            "storage": "in-memory dict",
            "encrypted_secret_hex": encrypted_secret.hex(),
            "iv_hex": iv.hex(),
            "warning": "После перезапуска сервера данные исчезнут",
        },
    )

    uri = make_otpauth_uri(issuer, user_id, secret_b32)
    audit.log(
        "URI_FORMED",
        "INFO",
        "EXCHANGE",
        user_id,
        "Сформирован otpauth:// URI для ГОСТ OTP-клиента",
        {
            "uri": uri,
            "scheme": "otpauth://totp",
            "algorithm": OTP_ALGORITHM,
            "digits": TOTP_DIGITS,
            "period": TOTP_STEP,
            "note": "Именно этот URI попадает в QR-код",
            "warning": "Стандартные OTP-приложения обычно не поддерживают algorithm=GOST_STREEBOG_256",
        },
    )

    qr_b64 = make_qr_png_base64(uri)

    audit.log(
        "QR_GENERATED",
        "SUCCESS",
        "EXCHANGE",
        user_id,
        "QR-код PNG Base64 сформирован",
        {
            "content": "otpauth URI",
            "png_base64_length": len(qr_b64),
            "what_app_receives": {
                "secret": secret_b32,
                "algorithm": OTP_ALGORITHM,
                "digits": TOTP_DIGITS,
                "period": TOTP_STEP,
                "issuer": issuer,
                "account": user_id,
            },
        },
    )

    return {
        "status": "registered",
        "user_id": user_id,
        "issuer": issuer,
        "secret_b32": secret_b32,
        "secret_hex": raw_secret.hex(),
        "uri": uri,
        "qr_code_png_b64": qr_b64,
        "algorithm": "HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256",
        "cipher": "ГОСТ Р 34.12-2015 / Кузнечик CBC",
        "digits": TOTP_DIGITS,
        "period_sec": TOTP_STEP,
        "window": TOTP_WINDOW,
        "warning": "Test mode: secret is returned and logged fully",
    }


@app.post("/api/validate")
async def validate(req: ValidateRequest):
    user_id = validate_user_id(req.user_id)
    code_in = validate_otp_code(req.code)

    audit.log(
        "VALIDATE_START",
        "INFO",
        "VALIDATE",
        user_id,
        "Получен OTP-код для проверки",
        {
            "received_code": code_in,
            "received_code_length": len(code_in),
            "unix_time": int(time.time()),
            "utc_time": datetime.now(timezone.utc).isoformat(),
            "warning": "TEST MODE: введённый OTP логируется полностью",
        },
    )

    user = store.get(user_id)
    if not user:
        audit.log(
            "VALIDATE_FAIL",
            "ERROR",
            "VALIDATE",
            user_id,
            "Пользователь не найден",
            {"received_code": code_in, "reason": "user_not_found"},
        )
        raise HTTPException(404, detail="User not found. Run /api/provision first")

    audit.log(
        "SECRET_LOAD_START",
        "INFO",
        "ENCRYPT",
        user_id,
        "Загружен encrypted secret и IV из хранилища",
        {
            "encrypted_secret_hex": user["encrypted_secret"].hex(),
            "iv_hex": user["iv"].hex(),
        },
    )

    try:
        secret = kuznyechik_decrypt_cbc(user["encrypted_secret"], MASTER_KEY, user["iv"])
    except Exception as exc:
        audit.log(
            "SECRET_DECRYPT_FAIL",
            "ERROR",
            "ENCRYPT",
            user_id,
            "Не удалось расшифровать secret",
            {"reason": str(exc)},
        )
        raise HTTPException(500, detail="Secret decrypt error")

    audit.log(
        "SECRET_LOADED",
        "INFO",
        "VALIDATE",
        user_id,
        "Secret расшифрован из Кузнечик-CBC и загружен для вычисления TOTP",
        {
            "secret_hex": secret.hex(),
            "secret_b32": normalize_base32_no_padding(secret),
            "storage": "encrypted in-memory dict",
            "warning": "TEST MODE: расшифрованный secret показан в audit",
        },
    )

    T = current_counter()
    counters = list(range(T - TOTP_WINDOW, T + TOTP_WINDOW + 1))

    audit.log(
        "TOTP_WINDOW",
        "INFO",
        "VALIDATE",
        user_id,
        "Определено окно проверки TOTP",
        {
            "current_counter": T,
            "window": TOTP_WINDOW,
            "accepted_counters": counters,
            "step_sec": TOTP_STEP,
            "strict_current_only": TOTP_WINDOW == 0,
        },
    )

    for delta, counter in ((c - T, c) for c in counters):
        expected_code, hmac_hex, offset, trunc_int, counter_hex, selected_hex = hotp_gost(secret, counter)

        audit.log(
            "HMAC_COMPUTED",
            "INFO",
            "VALIDATE",
            user_id,
            f"Вычислен HMAC-Стрибог-256 для counter={counter}",
            {
                "counter": counter,
                "delta": delta,
                "counter_8byte_big_endian_hex": counter_hex,
                "algorithm": "HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256",
                "hmac_hex": hmac_hex,
            },
        )

        audit.log(
            "TRUNCATION_DONE",
            "INFO",
            "VALIDATE",
            user_id,
            "Выполнено dynamic truncation по RFC 4226",
            {
                "counter": counter,
                "offset": offset,
                "offset_formula": "hmac[-1] & 0x0F",
                "selected_4bytes_hex": selected_hex,
                "truncated_int": trunc_int,
                "modulo": 10 ** TOTP_DIGITS,
                "computed_otp": expected_code,
                "received_otp": code_in,
            },
        )

        if secrets.compare_digest(expected_code, code_in):
            audit.log(
                "CODE_MATCH",
                "SUCCESS",
                "VALIDATE",
                user_id,
                "Полученный OTP совпал с вычисленным сервером",
                {
                    "counter": counter,
                    "delta": delta,
                    "received_otp": code_in,
                    "computed_otp": expected_code,
                    "comparison": "secrets.compare_digest",
                },
            )
            audit.log(
                "VALIDATE_SUCCESS",
                "SUCCESS",
                "VALIDATE",
                user_id,
                "Аутентификация успешна",
                {
                    "result": "ALLOWED",
                    "code": code_in,
                    "counter": counter,
                    "delta": delta,
                },
            )
            return {
                "valid": True,
                "user_id": user_id,
                "message": "OTP accepted",
                "counter": counter,
                "delta": delta,
            }

    audit.log(
        "VALIDATE_FAIL",
        "ERROR",
        "VALIDATE",
        user_id,
        "OTP не совпал ни с одним допустимым counter",
        {
            "result": "DENIED",
            "received_code": code_in,
            "checked_counters": counters,
            "reason": "invalid_or_expired_code",
        },
    )

    return {
        "valid": False,
        "user_id": user_id,
        "message": "Invalid or expired OTP",
    }


@app.get("/api/debug/current-code/{user_id}")
async def debug_current_code(user_id: str):
    user_id = validate_user_id(user_id)
    user = store.get(user_id)
    if not user:
        raise HTTPException(404, detail="User not found")

    secret = kuznyechik_decrypt_cbc(user["encrypted_secret"], MASTER_KEY, user["iv"])
    counter = current_counter()
    code, hmac_hex, offset, trunc_int, counter_hex, selected_hex = hotp_gost(secret, counter)
    now = int(time.time())
    remaining = TOTP_STEP - (now % TOTP_STEP)

    audit.log(
        "DEBUG_CURRENT_CODE",
        "WARNING",
        "DEBUG",
        user_id,
        "Запрошен текущий OTP-код, который ожидает сервер",
        {
            "current_code": code,
            "counter": counter,
            "counter_hex": counter_hex,
            "hmac_hex": hmac_hex,
            "offset": offset,
            "selected_4bytes_hex": selected_hex,
            "truncated_int": trunc_int,
            "seconds_remaining": remaining,
            "secret_hex": secret.hex(),
            "secret_b32": normalize_base32_no_padding(secret),
            "warning": "Debug endpoint only for testing",
        },
    )

    return {
        "user_id": user_id,
        "current_code": code,
        "counter": counter,
        "counter_8byte_big_endian_hex": counter_hex,
        "hmac_hex": hmac_hex,
        "offset": offset,
        "selected_4bytes_hex": selected_hex,
        "truncated_int": trunc_int,
        "seconds_remaining": remaining,
        "algorithm": "HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256",
        "digits": TOTP_DIGITS,
        "period_sec": TOTP_STEP,
        "secret_hex": secret.hex(),
        "secret_b32": normalize_base32_no_padding(secret),
    }


@app.get("/api/audit")
async def get_audit(limit: int = 500):
    return [e.to_dict() for e in audit.events[-limit:]]


@app.get("/api/users")
async def get_users():
    return {"users": store.all_users(), "count": len(store.all_users())}


@app.get("/api/status")
async def get_status():
    return {
        "status": "online",
        "users": len(store.all_users()),
        "events": len(audit.events),
        "standard_base": "RFC 6238 / RFC 4226",
        "algorithm": "HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256",
        "cipher": "ГОСТ Р 34.12-2015 / Кузнечик CBC",
        "digits": TOTP_DIGITS,
        "period_sec": TOTP_STEP,
        "window": TOTP_WINDOW,
    }


@app.get("/api/protocol")
async def get_protocol():
    return {
        "important_note": "ГОСТ TOTP-приложение не обязано общаться с сервером после сканирования QR. Оно получает secret из otpauth:// URI и генерирует коды локально.",
        "compatibility_note": "Обычные Google/Microsoft Authenticator чаще всего не поддерживают algorithm=GOST_STREEBOG_256. Нужен кастомный OTP-клиент с HMAC-Стрибог-256.",
        "flow": [
            {
                "step": 1,
                "phase": "PROVISION",
                "actor": "server",
                "action": "generate secret using CSPRNG",
                "visible_in_audit": ["SECRET_GENERATED", "SECRET_ENCODED"],
            },
            {
                "step": 2,
                "phase": "ENCRYPT",
                "actor": "server",
                "action": "encrypt secret using Kuznyechik CBC and store ciphertext+IV",
                "visible_in_audit": ["ENCRYPT_START", "ENCRYPT_BLOCK", "SECRET_STORED"],
            },
            {
                "step": 3,
                "phase": "EXCHANGE",
                "actor": "server -> browser -> GOST OTP app",
                "action": "create otpauth:// URI and QR code",
                "visible_in_audit": ["URI_FORMED", "QR_GENERATED"],
                "payload": {
                    "secret": "Base32 secret",
                    "algorithm": OTP_ALGORITHM,
                    "digits": TOTP_DIGITS,
                    "period": TOTP_STEP,
                },
            },
            {
                "step": 4,
                "phase": "LOCAL_APP_COMPUTE",
                "actor": "GOST OTP app",
                "action": "compute TOTP locally every 30 seconds via HMAC-Стрибог-256",
                "network": "no server call",
            },
            {
                "step": 5,
                "phase": "VALIDATE",
                "actor": "browser/user -> server",
                "action": "send OTP to /api/validate",
                "visible_in_audit": ["VALIDATE_START", "SECRET_LOADED", "HMAC_COMPUTED", "TRUNCATION_DONE", "CODE_MATCH", "VALIDATE_SUCCESS"],
            },
        ],
        "algorithm_steps": [
            "counter = floor(unix_time / 30)",
            "message = counter encoded as 8-byte big-endian",
            "hmac = HMAC-Стрибог-256(secret, message)",
            "offset = hmac[-1] & 0x0F",
            "truncated = 31-bit integer from hmac[offset:offset+4]",
            "otp = truncated mod 10^6",
        ],
    }


@app.websocket("/ws/audit")
async def audit_websocket(websocket: WebSocket):
    await websocket.accept()
    await audit.subscribe(websocket)
    try:
        for event in audit.events:
            await websocket.send_json(event.to_dict())
        while True:
            await asyncio.sleep(5)
            await websocket.send_json({"type": "ping"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        await audit.unsubscribe(websocket)


# ═══════════════════════════════════════════════════════════════
#  DASHBOARD — deliberately close to standard server UI
# ═══════════════════════════════════════════════════════════════

DASHBOARD_HTML = r"""
<!doctype html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GOST OTP Protocol Trace</title>
<style>
:root{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;--text:#c9d1d9;--text2:#8b949e;--accent:#58a6ff;--green:#3fb950;--red:#f85149;--yellow:#d29922;--purple:#bc8cff;--cyan:#39d353}*{box-sizing:border-box;margin:0;padding:0}body{background:var(--bg);color:var(--text);font-family:Segoe UI,system-ui,sans-serif;font-size:14px}.header{height:58px;background:var(--bg2);border-bottom:1px solid var(--border);display:flex;align-items:center;padding:10px 20px;gap:16px}.logo{font-weight:800;color:var(--accent);font-size:19px}.sub{font-size:12px;color:var(--text2)}.right{margin-left:auto;display:flex;gap:10px}.badge{background:var(--bg3);border:1px solid var(--border);padding:4px 10px;border-radius:999px;font-size:12px;color:var(--text2)}.main{display:grid;grid-template-columns:360px 360px 1fr;height:calc(100vh - 58px)}.panel{background:var(--bg2);border-right:1px solid var(--border);overflow:auto}.title{padding:14px 18px;border-bottom:1px solid var(--border);font-size:12px;font-weight:800;color:var(--text2);text-transform:uppercase;letter-spacing:.8px}.body{padding:18px}label{display:block;font-size:11px;color:var(--text2);font-weight:700;text-transform:uppercase;margin:10px 0 5px}input{width:100%;padding:9px 11px;background:var(--bg3);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px}button{width:100%;margin-top:12px;padding:9px 12px;border:0;border-radius:6px;font-weight:800;cursor:pointer}.primary{background:var(--accent);color:#000}.success{background:var(--green);color:#000}.ghost{background:var(--bg3);color:var(--text);border:1px solid var(--border)}.box{margin-top:16px;background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:13px;display:none}.box img{background:#fff;padding:8px;border-radius:4px;max-width:190px;display:block;margin:0 auto}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--cyan);font-size:11px;word-break:break-all;background:var(--bg);border:1px solid var(--border);padding:8px;border-radius:4px;margin-top:8px}.hint{color:var(--text2);font-size:12px;line-height:1.7;margin-top:10px}.result{display:none;margin-top:16px;border-left:4px solid;padding:14px;border-radius:8px}.ok{background:rgba(63,185,80,.12);border-color:var(--green)}.err{background:rgba(248,81,73,.12);border-color:var(--red)}.audit{background:var(--bg);display:flex;flex-direction:column;overflow:hidden}.toolbar{padding:9px 12px;background:var(--bg2);border-bottom:1px solid var(--border);display:flex;gap:7px;align-items:center;flex-wrap:wrap}.filter{width:auto;margin:0;padding:4px 9px;background:transparent;color:var(--text2);border:1px solid var(--border);border-radius:999px;font-size:11px}.filter.active{color:var(--accent);border-color:var(--accent);background:rgba(88,166,255,.1)}.list{flex:1;overflow:auto;padding:8px 0}.event{border-bottom:1px solid var(--border);padding:8px 14px;cursor:pointer}.event:hover{background:var(--bg2)}.eh{display:flex;align-items:center;gap:8px;margin-bottom:4px}.time{font-family:monospace;color:var(--text2);font-size:11px;min-width:86px}.phase{font-size:10px;font-weight:900;padding:2px 6px;border-radius:4px;background:var(--bg3);color:var(--accent)}.level{font-size:10px;font-weight:900}.SUCCESS{color:var(--green)}.ERROR{color:var(--red)}.WARNING{color:var(--yellow)}.INFO{color:var(--accent)}.user{font-family:monospace;color:var(--purple);font-size:11px}.desc{font-size:12px;line-height:1.4}.details{display:none;margin-top:8px;background:var(--bg);border:1px solid var(--border);border-radius:6px;overflow:hidden}.event.expanded .details{display:block}.kv{display:grid;grid-template-columns:190px 1fr}.k,.v{border-bottom:1px solid var(--border);padding:5px 8px;font-size:11px;font-family:monospace}.k{color:var(--text2);background:rgba(255,255,255,.025)}.v{color:var(--cyan);word-break:break-all}.timer{display:flex;gap:10px;align-items:center;background:var(--bg3);border:1px solid var(--border);padding:10px;border-radius:8px}.barwrap{flex:1;height:7px;background:var(--bg);border-radius:4px;overflow:hidden}.bar{height:100%;background:var(--green)}.sec{font-family:monospace;font-size:18px;font-weight:900;color:var(--green);min-width:26px;text-align:right}
</style>
</head>
<body>
<div class="header"><div><div class="logo">GOST OTP Protocol Trace</div><div class="sub">RFC 6238 · RFC 4226 · HMAC-Стрибог-256 · Кузнечик-CBC storage</div></div><div class="right"><span class="badge">Events: <b id="evCount">0</b></span><span class="badge">Users: <b id="userCount">0</b></span><span class="badge" id="wsState">WS...</span></div></div>
<div class="main">
  <div class="panel"><div class="title">① Provision</div><div class="body">
    <label>User ID</label><input id="pUser" value="alice">
    <label>Issuer</label><input id="issuer" value="ГОСТ OTP Test Server">
    <button class="primary" onclick="provision()">Create QR / Secret</button>
    <div class="box" id="qrBox"><img id="qr"><div class="hint"><b>Secret Base32:</b><div class="mono" id="secret"></div><b>otpauth URI:</b><div class="mono" id="uri"></div></div><button class="ghost" onclick="copySecret()">Copy secret</button></div>
  </div></div>
  <div class="panel"><div class="title">② Validate</div><div class="body">
    <div class="timer"><span class="hint">TOTP</span><div class="barwrap"><div class="bar" id="bar"></div></div><span class="sec" id="sec">30</span></div>
    <label>User ID</label><input id="vUser" value="alice">
    <label>OTP code</label><input id="code" maxlength="6" placeholder="123456" oninput="this.value=this.value.replace(/\D/g,'')" onkeydown="if(event.key==='Enter')validate()">
    <button class="success" onclick="validate()">Validate OTP</button>
    <button class="ghost" onclick="debugCode()">Show server current code</button>
    <div class="result" id="res"><b id="resTitle"></b><div id="resText"></div></div>
    <div class="hint">ГОСТ TOTP-приложение получает secret из QR и локально считает код. Сервер видит только код, отправленный на /api/validate.</div>
  </div></div>
  <div class="audit"><div class="title">③ Live audit / protocol trace</div><div class="toolbar"><button class="filter active" onclick="setFilter('ALL',this)">ALL</button><button class="filter" onclick="setFilter('API',this)">API</button><button class="filter" onclick="setFilter('PROVISION',this)">PROVISION</button><button class="filter" onclick="setFilter('ENCRYPT',this)">ENCRYPT</button><button class="filter" onclick="setFilter('EXCHANGE',this)">EXCHANGE</button><button class="filter" onclick="setFilter('VALIDATE',this)">VALIDATE</button><button class="filter" onclick="setFilter('DEBUG',this)">DEBUG</button><label class="hint"><input type="checkbox" id="auto" checked> auto-scroll</label></div><div class="list" id="list"></div></div>
</div>
<script>
let events=[];let filter='ALL';let lastSecret='';
const ws=new WebSocket(`ws://${location.host}/ws/audit`);
ws.onopen=()=>{wsState.textContent='WS connected';wsState.style.color='var(--green)'};
ws.onclose=()=>{wsState.textContent='WS closed';wsState.style.color='var(--red)'};
ws.onmessage=({data})=>{const ev=JSON.parse(data);if(ev.type==='ping')return;events.push(ev);evCount.textContent=events.length;render(ev);};
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}
function render(ev){if(filter!=='ALL'&&ev.phase!==filter)return;const el=document.createElement('div');el.className='event';let d='';for(const [k,v] of Object.entries(ev.details||{})){d+=`<div class="k">${esc(k)}</div><div class="v">${esc(typeof v==='object'?JSON.stringify(v):v)}</div>`}const t=new Date(ev.timestamp);const ts=t.toLocaleTimeString('ru-RU',{hour12:false})+'.'+String(t.getMilliseconds()).padStart(3,'0');el.innerHTML=`<div class="eh"><span class="time">${ts}</span><span class="phase">${esc(ev.phase)}</span><span class="level ${esc(ev.level)}">${esc(ev.level)}</span><span class="user">${esc(ev.user_id)}</span></div><div class="desc">${esc(ev.description)}</div>${d?`<div class="details"><div class="kv">${d}</div></div>`:''}`;el.onclick=()=>el.classList.toggle('expanded');list.appendChild(el);if(auto.checked)list.scrollTop=list.scrollHeight;}
function redraw(){list.innerHTML='';for(const ev of events)render(ev)}
function setFilter(f,b){filter=f;document.querySelectorAll('.filter').forEach(x=>x.classList.remove('active'));b.classList.add('active');redraw()}
async function provision(){const user_id=pUser.value.trim(), iss=issuer.value.trim();const r=await fetch('/api/provision',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_id,issuer:iss})});const d=await r.json();if(!r.ok)return alert(d.detail||'error');lastSecret=d.secret_b32;qr.src='data:image/png;base64,'+d.qr_code_png_b64;secret.textContent=d.secret_b32;uri.textContent=d.uri;qrBox.style.display='block';vUser.value=user_id;updateUsers();}
async function validate(){const user_id=vUser.value.trim(), code=window.code.value.trim();const r=await fetch('/api/validate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_id,code})});const d=await r.json();res.style.display='block';res.className='result '+(d.valid?'ok':'err');resTitle.textContent=d.valid?'✓ Accepted':'✗ Rejected';resText.textContent=d.message||JSON.stringify(d);if(d.valid)window.code.value='';}
async function debugCode(){const user_id=vUser.value.trim();const r=await fetch('/api/debug/current-code/'+encodeURIComponent(user_id));const d=await r.json();if(!r.ok)return alert(d.detail||'error');res.style.display='block';res.className='result ok';resTitle.textContent='Server current code: '+d.current_code;resText.textContent=`counter=${d.counter}, remaining=${d.seconds_remaining}s`;}
async function updateUsers(){try{const r=await fetch('/api/users');const d=await r.json();userCount.textContent=d.count}catch{}}
function copySecret(){navigator.clipboard.writeText(lastSecret);alert('Secret copied')}
function timer(){const now=Math.floor(Date.now()/1000), rem=30-(now%30), pct=rem/30*100;sec.textContent=rem;bar.style.width=pct+'%';const c=rem<=5?'var(--red)':rem<=10?'var(--yellow)':'var(--green)';bar.style.background=c;sec.style.color=c}
setInterval(timer,500);timer();updateUsers();
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return DASHBOARD_HTML


if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════════╗
║          GOST OTP/TOTP TEST SERVER — STANDARD-LIKE           ║
║                                                              ║
║  RFC 6238 / RFC 4226 mechanics                               ║
║  HMAC-ГОСТ Р 34.11-2012-256 / Стрибог-256                    ║
║  ГОСТ Р 34.12-2015 / Кузнечик CBC secret storage             ║
║                                                              ║
║  Dashboard: http://localhost:8000                            ║
║  API Docs:  http://localhost:8000/docs                       ║
╚══════════════════════════════════════════════════════════════╝
""")
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=False, log_level="info")
