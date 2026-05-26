"""
Lambda handler para procesar SMS de tarjetas de crédito (BAC, Banpro, Avanz)
y persistirlos en S3 en formato JSON, particionado por fecha.

Variables de entorno requeridas:
    BUCKET_NAME       Nombre del bucket S3 destino.

Variables de entorno opcionales:
    WEBHOOK_SECRET    Si está seteada, se valida contra el header
                      X-Webhook-Secret en la request entrante.
    LOG_LEVEL         Nivel de logging (DEBUG, INFO, WARNING, ERROR).
                      Default: INFO.

Layout en S3:
    raw/sms/year=YYYY/month=MM/day=DD/<raw_hash>.json
    curated/transactions/year=YYYY/month=MM/day=DD/<transaction_id>.json
    errors/sms/year=YYYY/month=MM/day=DD/<raw_hash>.json
"""

import os
import re
import json
import base64
import hashlib
import logging
from decimal import Decimal
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError, BotoCoreError


# -----------------------------
# Logging
# -----------------------------

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO").upper())


# -----------------------------
# Configuración / clientes
# -----------------------------

BUCKET_NAME = os.environ.get("BUCKET_NAME")
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")

if not BUCKET_NAME:
    # No reventamos en import-time para que la Lambda igual cargue y podamos
    # ver el error en CloudWatch al primer invoke.
    logger.error("BUCKET_NAME environment variable is not set")

s3 = boto3.client("s3")


# -----------------------------
# HTTP / API Gateway helpers
# -----------------------------

def api_response(status_code: int, body: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {
            "Content-Type": "application/json"
        },
        "body": json.dumps(body, ensure_ascii=False, default=str)
    }


def normalize_headers(headers: dict) -> dict:
    return {k.lower(): v for k, v in (headers or {}).items()}


def parse_api_gateway_body(event: dict) -> dict:
    body = event.get("body")

    if not body:
        return {}

    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode("utf-8")

    return json.loads(body)


def get_source_ip(event: dict) -> str:
    request_context = event.get("requestContext") or {}

    # API Gateway HTTP API (v2)
    http_ctx = request_context.get("http") or {}
    if http_ctx.get("sourceIp"):
        return http_ctx["sourceIp"]

    # API Gateway REST API (v1)
    identity = request_context.get("identity") or {}
    return identity.get("sourceIp")


def build_hash(*values) -> str:
    raw = "|".join([str(v or "").strip() for v in values])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def put_json_s3(key: str, payload: dict) -> None:
    if not BUCKET_NAME:
        raise RuntimeError("BUCKET_NAME environment variable is not set")

    body = json.dumps(payload, ensure_ascii=False, indent=2, default=str).encode("utf-8")

    try:
        s3.put_object(
            Bucket=BUCKET_NAME,
            Key=key,
            Body=body,
            ContentType="application/json"
        )
        logger.info("S3 put OK s3://%s/%s (%d bytes)", BUCKET_NAME, key, len(body))
    except (ClientError, BotoCoreError) as ex:
        logger.exception(
            "S3 put FAILED s3://%s/%s: %s",
            BUCKET_NAME, key, ex
        )
        raise


# -----------------------------
# Parsing helpers
# -----------------------------

def normalize_currency(raw_currency: str):
    value = (raw_currency or "").upper().strip()

    if value in ("USD", "US$", "$"):
        return "USD"

    if value in ("COR", "NIO", "C$", "CORDOBAS", "CÓRDOBAS"):
        return "NIO"

    return value or None


def clean_amount(raw_amount: str):
    if not raw_amount:
        return None

    return str(Decimal(raw_amount.replace(",", "").strip()))


def detect_bank(sender: str, message: str) -> str:
    text = f"{sender} {message}".upper()

    if "BAC" in text:
        return "BAC"

    if "BANPRO" in text or "PROMERICA" in text or "COMPRA TARJETA" in text:
        return "BANPRO"

    if "AVANZ" in text or "HAS REALIZADO UNA COMPRA" in text:
        return "AVANZ"

    return "UNKNOWN"


# -----------------------------
# BAC parser
# -----------------------------

def parse_bac_sms(message: str) -> dict:
    normalized = message.replace("\\/", "/").strip()

    pattern = re.compile(
        r"tarjeta\s+BAC\s+(?P<card_digits>\d{4,6}).*?"
        r"compra\s+de\s+(?P<currency>USD|US\$|COR|C\$|NIO|\$)\s*"
        r"(?P<amount>[0-9,]+(?:\.[0-9]{1,2})?)\s+"
        r"en\s+(?P<merchant>.*?)\s+"
        r"(?P<tx_datetime>\d{4}/\d{2}/\d{2}-\d{2}:\d{2}:\d{2})",
        re.IGNORECASE
    )

    match = pattern.search(normalized)

    if not match:
        return {
            "parsed": False,
            "bank_name": "BAC",
            "parse_error": "BAC_PATTERN_NOT_MATCHED"
        }

    tx_datetime_raw = match.group("tx_datetime")
    tx_datetime = datetime.strptime(tx_datetime_raw, "%Y/%m/%d-%H:%M:%S")
    card_digits = match.group("card_digits")

    return {
        "parsed": True,
        "bank_name": "BAC",
        "card_masked": card_digits,
        "card_last4": card_digits[-4:],
        "amount": clean_amount(match.group("amount")),
        "currency": normalize_currency(match.group("currency")),
        "merchant_name": match.group("merchant").strip(" ."),
        "transaction_date": tx_datetime.strftime("%Y-%m-%d"),
        "transaction_time": tx_datetime.strftime("%H:%M:%S"),
        "transaction_datetime_raw": tx_datetime_raw,
        "movement_type": "purchase",
        "status": "sms_alert"
    }


# -----------------------------
# Banpro parser
# -----------------------------

def parse_banpro_sms(message: str) -> dict:
    normalized = message.replace("\\/", "/").strip()

    card_match = re.search(
        r"Compra\s+Tarjeta\s+(?P<card_masked>[\*\dXx]+)",
        normalized,
        re.IGNORECASE
    )

    amount_match = re.search(
        r"(?P<currency>USD|US\$|COR|C\$|NIO|\$)\s*"
        r"(?P<amount>[0-9,]+(?:\.[0-9]{1,2})?)",
        normalized,
        re.IGNORECASE
    )

    merchant_match = re.search(
        r"\ben\s+(?P<merchant>.*?)(?:\s+\d{4}/\d{2}/\d{2}|\s+\d{2}/\d{2}/\d{4}|\.|$)",
        normalized,
        re.IGNORECASE
    )

    date_match = re.search(
        r"(?P<date1>\d{4}/\d{2}/\d{2})(?:[-\s](?P<time1>\d{2}:\d{2}:\d{2}))?"
        r"|(?P<date2>\d{2}/\d{2}/\d{4})(?:[-\s](?P<time2>\d{2}:\d{2}:\d{2}))?",
        normalized
    )

    if not card_match or not amount_match:
        return {
            "parsed": False,
            "bank_name": "BANPRO",
            "parse_error": "BANPRO_PATTERN_NOT_MATCHED"
        }

    card_masked = card_match.group("card_masked")
    card_digits = re.sub(r"\D", "", card_masked)

    transaction_date = None
    transaction_time = None

    if date_match:
        if date_match.group("date1"):
            transaction_date = date_match.group("date1").replace("/", "-")
            transaction_time = date_match.group("time1")
        elif date_match.group("date2"):
            raw_date = date_match.group("date2")
            parsed_date = datetime.strptime(raw_date, "%d/%m/%Y")
            transaction_date = parsed_date.strftime("%Y-%m-%d")
            transaction_time = date_match.group("time2")

    return {
        "parsed": True,
        "bank_name": "BANPRO",
        "card_masked": card_masked,
        "card_last4": card_digits[-4:] if card_digits else None,
        "amount": clean_amount(amount_match.group("amount")),
        "currency": normalize_currency(amount_match.group("currency")),
        "merchant_name": merchant_match.group("merchant").strip(" .") if merchant_match else None,
        "transaction_date": transaction_date,
        "transaction_time": transaction_time,
        "transaction_datetime_raw": date_match.group(0) if date_match else None,
        "movement_type": "purchase",
        "status": "sms_alert"
    }


# -----------------------------
# Avanz parser
# -----------------------------

def parse_avanz_sms(message: str) -> dict:
    normalized = message.replace("\\/", "/").strip()

    amount_match = re.search(
        r"compra\s+de\s+(?P<currency>USD|US\$|COR|C\$|NIO|\$)\s*"
        r"(?P<amount>[0-9,]+(?:\.[0-9]{1,2})?)",
        normalized,
        re.IGNORECASE
    )

    merchant_match = re.search(
        r"\ben\s+(?P<merchant>.*?)(?:\s+\d{4}/\d{2}/\d{2}|\s+\d{2}/\d{2}/\d{4}|\.|$)",
        normalized,
        re.IGNORECASE
    )

    card_match = re.search(
        r"(?:tarjeta|cta|cuenta)\D*(?P<card_digits>\d{4,6})",
        normalized,
        re.IGNORECASE
    )

    date_match = re.search(
        r"(?P<date1>\d{4}/\d{2}/\d{2})(?:[-\s](?P<time1>\d{2}:\d{2}:\d{2}))?"
        r"|(?P<date2>\d{2}/\d{2}/\d{4})(?:[-\s](?P<time2>\d{2}:\d{2}:\d{2}))?",
        normalized
    )

    if not amount_match:
        return {
            "parsed": False,
            "bank_name": "AVANZ",
            "parse_error": "AVANZ_PATTERN_NOT_MATCHED"
        }

    transaction_date = None
    transaction_time = None

    if date_match:
        if date_match.group("date1"):
            transaction_date = date_match.group("date1").replace("/", "-")
            transaction_time = date_match.group("time1")
        elif date_match.group("date2"):
            raw_date = date_match.group("date2")
            parsed_date = datetime.strptime(raw_date, "%d/%m/%Y")
            transaction_date = parsed_date.strftime("%Y-%m-%d")
            transaction_time = date_match.group("time2")

    card_digits = card_match.group("card_digits") if card_match else None

    return {
        "parsed": True,
        "bank_name": "AVANZ",
        "card_masked": card_digits,
        "card_last4": card_digits[-4:] if card_digits else None,
        "amount": clean_amount(amount_match.group("amount")),
        "currency": normalize_currency(amount_match.group("currency")),
        "merchant_name": merchant_match.group("merchant").strip(" .") if merchant_match else None,
        "transaction_date": transaction_date,
        "transaction_time": transaction_time,
        "transaction_datetime_raw": date_match.group(0) if date_match else None,
        "movement_type": "purchase",
        "status": "sms_alert"
    }


def parse_sms(sender: str, message: str) -> dict:
    bank = detect_bank(sender, message)

    if bank == "BAC":
        return parse_bac_sms(message)

    if bank == "BANPRO":
        return parse_banpro_sms(message)

    if bank == "AVANZ":
        return parse_avanz_sms(message)

    return {
        "parsed": False,
        "bank_name": bank,
        "parse_error": "UNSUPPORTED_BANK_OR_FORMAT"
    }


# -----------------------------
# Lambda handler
# -----------------------------

def _handle(event: dict, context) -> dict:
    headers = normalize_headers(event.get("headers"))

    incoming_secret = headers.get("x-webhook-secret")

    if WEBHOOK_SECRET and incoming_secret != WEBHOOK_SECRET:
        logger.warning(
            "Unauthorized request: header_present=%s incoming_len=%d expected_len=%d "
            "header_names=%s",
            incoming_secret is not None,
            len(incoming_secret or ""),
            len(WEBHOOK_SECRET),
            sorted(headers.keys())
        )
        return api_response(401, {
            "error": "Unauthorized",
            "hint": "Missing or invalid X-Webhook-Secret header"
        })

    try:
        body = parse_api_gateway_body(event)
    except Exception as ex:
        logger.exception("Invalid JSON body: %s", ex)
        return api_response(400, {
            "error": "Invalid JSON body",
            "details": str(ex)
        })

    logger.info("Parsed body: %s", json.dumps(body, ensure_ascii=False, default=str))

    message = (body.get("message") or "").strip()
    sender = (body.get("sender") or "").strip()
    source = (body.get("source") or "iphone_shortcuts").strip()
    received_at = (body.get("received_at") or "").strip()

    if not message:
        logger.warning("Request rejected: 'message' is required")
        return api_response(400, {
            "error": "message is required"
        })

    now = datetime.now(timezone.utc)
    created_at = now.isoformat()

    request_id = (event.get("requestContext") or {}).get("requestId")

    raw_hash = build_hash(sender, message, received_at)

    raw_event = {
        "raw_hash": raw_hash,
        "source": source,
        "sender": sender,
        "message": message,
        "received_at": received_at,
        "created_at": created_at,
        "api_gateway_request_id": request_id,
        "user_agent": headers.get("user-agent"),
        "source_ip": get_source_ip(event)
    }

    parsed = parse_sms(sender, message)
    logger.info(
        "Parser result: bank=%s parsed=%s error=%s",
        parsed.get("bank_name"),
        parsed.get("parsed"),
        parsed.get("parse_error")
    )

    # Si el parser no trae fecha, usamos la fecha actual UTC como fallback.
    if parsed.get("parsed"):
        if not parsed.get("transaction_date"):
            parsed["transaction_date"] = now.strftime("%Y-%m-%d")

        if not parsed.get("transaction_time"):
            parsed["transaction_time"] = now.strftime("%H:%M:%S")

    # Partición por fecha del movimiento si existe; si no, fecha actual.
    partition_date = (
        parsed.get("transaction_date")
        if parsed.get("parsed") and parsed.get("transaction_date")
        else now.strftime("%Y-%m-%d")
    )

    year, month, day = partition_date.split("-")

    raw_key = f"raw/sms/year={year}/month={month}/day={day}/{raw_hash}.json"
    put_json_s3(raw_key, raw_event)

    if not parsed.get("parsed"):
        error_event = {
            "raw": raw_event,
            "parser_result": parsed
        }

        error_key = f"errors/sms/year={year}/month={month}/day={day}/{raw_hash}.json"
        put_json_s3(error_key, error_event)

        return api_response(202, {
            "status": "received_but_not_parsed",
            "raw_hash": raw_hash,
            "raw_s3_key": raw_key,
            "error_s3_key": error_key,
            "parse_error": parsed.get("parse_error"),
            "bank_name": parsed.get("bank_name")
        })

    transaction_id = build_hash(
        parsed.get("bank_name"),
        parsed.get("card_last4"),
        parsed.get("transaction_date"),
        parsed.get("transaction_time"),
        parsed.get("amount"),
        parsed.get("currency"),
        parsed.get("merchant_name")
    )

    transaction = {
        "transaction_id": transaction_id,
        "raw_hash": raw_hash,
        "bank_name": parsed.get("bank_name"),
        "card_masked": parsed.get("card_masked"),
        "card_last4": parsed.get("card_last4"),
        "transaction_date": parsed.get("transaction_date"),
        "transaction_time": parsed.get("transaction_time"),
        "transaction_datetime_raw": parsed.get("transaction_datetime_raw"),
        "received_at": received_at,
        "merchant_name": parsed.get("merchant_name"),
        "description": message,
        "amount": parsed.get("amount"),
        "currency": parsed.get("currency"),
        "movement_type": parsed.get("movement_type"),
        "status": parsed.get("status"),
        "source_type": "sms",
        "source": source,
        "created_at": created_at
    }

    curated_key = (
        "curated/transactions/"
        f"year={year}/month={month}/day={day}/"
        f"{transaction_id}.json"
    )

    put_json_s3(curated_key, transaction)

    return api_response(200, {
        "status": "received_and_parsed",
        "raw_hash": raw_hash,
        "transaction_id": transaction_id,
        "raw_s3_key": raw_key,
        "curated_s3_key": curated_key,
        "transaction": {
            "bank_name": transaction["bank_name"],
            "card_masked": transaction["card_masked"],
            "card_last4": transaction["card_last4"],
            "transaction_date": transaction["transaction_date"],
            "transaction_time": transaction["transaction_time"],
            "merchant_name": transaction["merchant_name"],
            "amount": transaction["amount"],
            "currency": transaction["currency"]
        }
    })


def lambda_handler(event, context):
    """Entry point. Loguea SIEMPRE el evento entrante y captura cualquier
    excepción no manejada para que quede registrada en CloudWatch."""

    request_id = getattr(context, "aws_request_id", None) if context else None
    logger.info(
        "Lambda invoked request_id=%s event=%s",
        request_id,
        json.dumps(event, ensure_ascii=False, default=str)
    )

    try:
        response = _handle(event, context)
        logger.info("Lambda response status=%s", response.get("statusCode"))
        return response
    except Exception as ex:
        logger.exception("Unhandled exception in lambda_handler: %s", ex)
        return api_response(500, {
            "error": "Internal Server Error",
            "details": str(ex),
            "request_id": request_id
        })
