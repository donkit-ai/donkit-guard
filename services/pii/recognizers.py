"""Pure-Python deterministic recognizers for structured PII (zero spaCy / Presidio dependencies).

Covers checksum-validated identifiers (SNILS, INN, OGRN, credit cards), contact formats
(RU/US phones, emails, US SSN), Russian passports, DOB dates, Cyrillic name initials, and
Russian street addresses. Semantic PERSON and postal LOCATION spans come from the ONNX BIO-NER
model in ``services.pii.engine``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CONTEXT_WINDOW = 60


@dataclass(frozen=True, slots=True)
class EntitySpan:
    """One detected PII span (character offsets into the analyzed text)."""

    start: int
    end: int
    entity_type: str
    score: float


def _digits(raw: str) -> str:
    return "".join(ch for ch in raw if ch.isdigit())


def _has_context(text: str, start: int, end: int, pattern: re.Pattern[str]) -> bool:
    lo = max(0, start - CONTEXT_WINDOW)
    hi = min(len(text), end + CONTEXT_WINDOW)
    return pattern.search(text[lo:hi]) is not None


def _valid_snils(digits: str) -> bool:
    if len(digits) != 11 or not digits.isdigit():
        return False
    body, check = digits[:9], int(digits[9:])
    if body <= "001001998":
        return False
    total = sum(int(ch) * (9 - idx) for idx, ch in enumerate(body))
    if total < 100:
        expected = total
    elif total in (100, 101):
        expected = 0
    else:
        rem = total % 101
        expected = 0 if rem == 100 else rem
    return check == expected


def _valid_inn10(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit():
        return False
    weights = (2, 4, 10, 3, 5, 9, 4, 6, 8)
    total = sum(int(digits[i]) * w for i, w in enumerate(weights))
    return (total % 11) % 10 == int(digits[9])


def _valid_inn(digits: str) -> bool:
    if len(digits) == 10:
        return _valid_inn10(digits)
    if len(digits) != 12 or not digits.isdigit():
        return False
    w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
    d11 = (sum(int(digits[i]) * w for i, w in enumerate(w11)) % 11) % 10
    d12 = (sum(int(digits[i]) * w for i, w in enumerate(w12)) % 11) % 10
    return d11 == int(digits[10]) and d12 == int(digits[11])


def _valid_ogrn(digits: str) -> bool:
    if len(digits) == 13 and digits.isdigit():
        return (int(digits[:12]) % 11) % 10 == int(digits[12])
    if len(digits) == 15 and digits.isdigit():
        return (int(digits[:14]) % 13) % 10 == int(digits[14])
    return False


_ISSUER_PREFIXES: tuple[tuple[int, int, int], ...] = (
    (1, 4, 4),  # Visa
    (2, 51, 55),  # Mastercard
    (4, 2221, 2720),  # Mastercard (2-series)
    (2, 34, 34),  # Amex
    (2, 37, 37),
    (4, 6011, 6011),  # Discover
    (2, 65, 65),
    (3, 644, 649),
    (4, 3528, 3589),  # JCB
    (3, 300, 305),  # Diners Club
    (2, 36, 36),
    (2, 38, 39),
    (4, 2200, 2204),  # Mir
    (2, 62, 62),  # UnionPay
)
_CARD_SEP = re.compile(r"[ -]")


def _valid_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _valid_card(raw: str) -> bool:
    digits = _digits(raw)
    if len(set(_CARD_SEP.findall(raw))) > 1:
        return False
    if not _valid_luhn(digits):
        return False
    return any(low <= int(digits[:length]) <= high for length, low, high in _ISSUER_PREFIXES)


_SNILS_RE = re.compile(r"\b\d{3}[- ]?\d{3}[- ]?\d{3}[- ]?\d{2}\b")
_INN_RE = re.compile(r"\b\d{10}(?:\d{2})?\b")
_OGRN_RE = re.compile(r"\b\d{13}(?:\d{2})?\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RU_RE = re.compile(r"(?<!\d)(?:\+7|8)[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}(?!\d)")
_PHONE_US_RE = re.compile(
    r"(?<!\d)(?:\+1[\s.-]?)?\(?[2-9]\d{2}\)?[\s.-][2-9]\d{2}[\s.-]\d{4}(?!\d)"
)
_US_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")

_PASSPORT_PATTERNS: tuple[tuple[re.Pattern[str], float, bool], ...] = (
    (
        re.compile(
            r"(?:серия|сер\.)\s*\d{2}\s?\d{2}\s*(?:,?\s*(?:номер|№|N|No\.?)\s*)\d{6}\b",
            re.IGNORECASE,
        ),
        0.9,
        False,
    ),
    (re.compile(r"\b\d{4}\s*(?:№|N|No\.?)\s*\d{6}\b", re.IGNORECASE), 0.9, False),
    (re.compile(r"\b\d{2}\s?\d{2}[\s\-]\d{6}\b"), 0.85, True),
    (re.compile(r"(?<!\d)\d{10}(?!\d)"), 0.8, True),
)

_RU_MONTHS = "января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря"
_EN_MONTHS = (
    "january|february|march|april|may|june|july|august|september|october|november|december|"
    "jan|feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec"
)
_DATE_PATTERNS: tuple[tuple[re.Pattern[str], bool], ...] = (
    (re.compile(r"(?:год|года)\s+рождения[:\s]+\d{4}\b", re.IGNORECASE), False),
    (
        re.compile(rf"\b\d{{1,2}}\s+(?:{_RU_MONTHS})\s+\d{{4}}(?:\s?г\.|\sгода)?", re.IGNORECASE),
        True,
    ),
    (re.compile(rf"\b(?:{_EN_MONTHS})\.?\s+\d{{1,2}},?\s+\d{{4}}\b", re.IGNORECASE), True),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), True),
    (re.compile(r"\b\d{2}\.\d{2}\.\d{4}\b"), True),
)

_INITIALS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b[А-ЯЁ][а-яё]+(?:-[А-ЯЁ][а-яё]+)?\s[А-ЯЁ]\.\s?[А-ЯЁ]\."),
    re.compile(r"\b[А-ЯЁ]\.\s?[А-ЯЁ]\.\s?[А-ЯЁ][а-яё]+(?:-[А-ЯЁ][а-яё]+)?\b"),
)

_STREET = r"(?:ул\.|улица|пр-т|пр\.|проспект|пер\.|переулок|наб\.|набережная|бульвар|б-р|шоссе|ш\.|площадь|пл\.)"
_HOUSE = r"(?:,?\s*(?:д\.|дом)?\s*\d{1,4}[а-яА-Я]?(?:/\d+)?)"
_KORP = r"(?:,?\s*(?:к\.|корп\.|корпус|стр\.|строение)\s*\d+)?"
_FLAT = r"(?:,?\s*(?:кв\.|квартира|оф\.|офис|пом\.)\s*\d+)?"
_CITY = r"(?:(?:г\.|город)\s*[А-ЯЁ][а-яё\-]+|[А-ЯЁ][а-яё]+-[А-ЯЁ][а-яё]+|[А-ЯЁ][а-яё]+)"
_RU_ADDRESS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        rf"{_CITY},\s*(?:{_STREET}\s*[А-ЯЁ][а-яё\-]+(?:\s[А-ЯЁ][а-яё\-]+)?|[А-ЯЁ][а-яё\-]+\s{_STREET}){_HOUSE}{_KORP}{_FLAT}"
    ),
    re.compile(
        rf"(?:{_STREET}\s*[А-ЯЁ][а-яё\-]+(?:\s[А-ЯЁ][а-яё\-]+)?|[А-ЯЁ][а-яё\-]+\s{_STREET}){_HOUSE}{_KORP}{_FLAT}"
    ),
)

_CTX_SNILS = re.compile(r"\b(?:снилс|snils)\b", re.IGNORECASE)
_CTX_INN = re.compile(r"\b(?:инн|inn|налог\w*|tax|taxes|taxpayer)\b", re.IGNORECASE)
_CTX_OGRN = re.compile(r"\b(?:огрн|огрнип|ogrn|ogrnip)\b", re.IGNORECASE)
_CTX_PASSPORT = re.compile(
    r"\b(?:паспорт\w*|серия|выдан|документ|удостоверение|passport)\b", re.IGNORECASE
)
_CTX_DOB = re.compile(
    r"(?:рожд\w*|родил\w*|родит\w*|\bд\.\s?р\.|\bдр\.|\bbirth\w*|\bborn\b|\bdob\b)", re.IGNORECASE
)


def _overlaps(start: int, end: int, spans: list[EntitySpan]) -> bool:
    return any(s.start < end and start < s.end for s in spans)


def recognize_structured(text: str) -> list[EntitySpan]:
    """Run all deterministic structured PII recognizers on ``text``."""
    found: list[EntitySpan] = []

    for m in _EMAIL_RE.finditer(text):
        found.append(EntitySpan(m.start(), m.end(), "EMAIL", 0.95))

    for m in _SNILS_RE.finditer(text):
        s, e = m.span()
        raw = m.group(0)
        d = _digits(raw)
        if not _valid_snils(d) or _overlaps(s, e, found):
            continue
        if _has_context(text, s, e, _CTX_SNILS) or raw != d:
            found.append(EntitySpan(s, e, "SNILS", 1.0))

    for m in _CARD_RE.finditer(text):
        s, e = m.span()
        if not _overlaps(s, e, found) and _valid_card(m.group(0)):
            found.append(EntitySpan(s, e, "CREDIT_CARD", 1.0))

    for m in _OGRN_RE.finditer(text):
        s, e = m.span()
        if (
            not _overlaps(s, e, found)
            and _valid_ogrn(_digits(m.group(0)))
            and _has_context(text, s, e, _CTX_OGRN)
        ):
            found.append(EntitySpan(s, e, "OGRN", 1.0))

    for m in _INN_RE.finditer(text):
        s, e = m.span()
        if (
            not _overlaps(s, e, found)
            and _valid_inn(_digits(m.group(0)))
            and _has_context(text, s, e, _CTX_INN)
        ):
            found.append(EntitySpan(s, e, "INN", 1.0))

    for pattern in (_PHONE_RU_RE, _PHONE_US_RE):
        for m in pattern.finditer(text):
            s, e = m.span()
            if not _overlaps(s, e, found):
                found.append(EntitySpan(s, e, "PHONE", 0.85))

    for m in _US_SSN_RE.finditer(text):
        s, e = m.span()
        if not _overlaps(s, e, found):
            found.append(EntitySpan(s, e, "US_SSN", 0.85))

    for pattern, score, needs_ctx in _PASSPORT_PATTERNS:
        for m in pattern.finditer(text):
            s, e = m.span()
            if _overlaps(s, e, found):
                continue
            raw = m.group(0)
            d = _digits(raw)
            if len(d) == 10 and raw.isdigit() and _valid_inn10(d):
                continue
            if needs_ctx and not _has_context(text, s, e, _CTX_PASSPORT):
                continue
            found.append(EntitySpan(s, e, "PASSPORT", score))

    for pattern, needs_ctx in _DATE_PATTERNS:
        for m in pattern.finditer(text):
            s, e = m.span()
            if _overlaps(s, e, found):
                continue
            if needs_ctx and not _has_context(text, s, e, _CTX_DOB):
                continue
            found.append(EntitySpan(s, e, "DATE_TIME", 0.9))

    for pattern in _INITIALS_PATTERNS:
        for m in pattern.finditer(text):
            s, e = m.span()
            if not _overlaps(s, e, found):
                found.append(EntitySpan(s, e, "PERSON", 0.8))

    for pattern in _RU_ADDRESS_PATTERNS:
        for m in pattern.finditer(text):
            s, e = m.span()
            if not _overlaps(s, e, found):
                found.append(EntitySpan(s, e, "LOCATION", 0.75))

    found.sort(key=lambda sp: sp.start)
    return found
