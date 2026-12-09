"""
Philippine / Academic ID Name & Metadata Parser
Parses raw ID card text or OCR output into structured member fields:
- student_id
- first_name, middle_name, last_name, suffix
- full_name ("Surname, First M. Suffix")
- display_name ("First M. Surname Suffix")
- department ("BSIT" | "BSBA" | "BSED" | "Faculty" | None)
"""

from __future__ import annotations

import base64
import io
import re
from typing import Any, Dict, List, Optional, Tuple

try:
    from nameparser import HumanName  # type: ignore
except ImportError:
    HumanName = None  # type: ignore

THREE_PART_INITIAL_RE = re.compile(
    r"^[A-Za-zÀ-ÖØ-öø-ÿ'-]+(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ'-]+)*\s+[A-Za-z]\.\s+[A-Za-zÀ-ÖØ-öø-ÿ'-]+(?:\s+[A-Za-zÀ-ÖØ-öø-ÿ'-]+)?(?:\s+(?:Jr\.?|Sr\.?|II|III|IV|V))?$",
    re.I,
)
ADDRESS_NOISE_RE = re.compile(
    r"\b(?:AVE\.?|AVENUE|ST\.?|STREET|RD\.?|ROAD|BRGY\.?|BARANGAY|CITY|LEYTE|PHILIPPINES|PROVINCE|ZIP|TEL\.?|PHONE|EMAIL|SIGNATURE|VALID|UNTIL|EXPIRES|SCHOOL\s*YEAR|SEMESTER|DIRECTOR|REGISTRAR)\b",
    re.I,
)

SUFFIX_MAP = {
    "JR": "Jr.",
    "JR.": "Jr.",
    "SR": "Sr.",
    "SR.": "Sr.",
    "II": "II",
    "III": "III",
    "IV": "IV",
    "V": "V",
    "VI": "VI",
}

MULTI_WORD_SURNAMES = {
    "DE LA CRUZ",
    "DELA CRUZ",
    "DE LOS SANTOS",
    "DELOS SANTOS",
    "DE LOS REYES",
    "DELOS REYES",
    "DE GUZMAN",
    "DE LEON",
    "DE JESUS",
    "DE CASTRO",
    "DE VERA",
    "DE MESA",
    "DE ASIS",
    "DE OCAMPO",
    "DE LUNA",
    "DEL ROSARIO",
    "DEL CARMEN",
    "DEL MUNDO",
    "DELA ROSA",
    "DE LA ROSA",
    "DELA TORRE",
    "DE LA TORRE",
    "DELA PENA",
    "DELA PEÑA",
    "DE LA PENA",
    "DE LA PEÑA",
    "SAN JUAN",
    "SAN JOSE",
    "SAN MIGUEL",
    "SAN ANTONIO",
    "SAN PEDRO",
    "SAN AGUSTIN",
    "SAN DIEGO",
    "SAN LUIS",
    "SAN MATEO",
    "STA. MARIA",
    "STA MARIA",
    "SANTA MARIA",
    "STA. ANA",
    "STA ANA",
    "SANTA ANA",
    "STO. DOMINGO",
    "STO DOMINGO",
    "SANTO DOMINGO",
}

SURNAME_PARTICLES = {
    "DE",
    "DEL",
    "DELA",
    "DELOS",
    "LA",
    "LAS",
    "LOS",
    "SAN",
    "SANTA",
    "SANTO",
    "STA",
    "STA.",
    "STO",
    "STO.",
}

DEPT_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bBSIT\b", re.I), "BSIT"),
    (re.compile(r"\bBACHELOR\s+OF\s+SCIENCE\s+IN\s+INFORMATION\s+TECHNOLOGY\b", re.I), "BSIT"),
    (re.compile(r"\bB\.?\s*S\.?\s*(?:IN\s+)?INFORMATION\s+TECHNOLOGY\b", re.I), "BSIT"),
    (re.compile(r"\bINFORMATION\s+TECHNOLOGY\b", re.I), "BSIT"),
    (re.compile(r"\bBSBA\b", re.I), "BSBA"),
    (re.compile(r"\bBACHELOR\s+OF\s+SCIENCE\s+IN\s+BUSINESS\s+ADMINISTRATION\b", re.I), "BSBA"),
    (re.compile(r"\bB\.?\s*S\.?\s*(?:IN\s+)?BUSINESS\s+ADMINISTRATION\b", re.I), "BSBA"),
    (re.compile(r"\bBUSINESS\s+ADMINISTRATION\b", re.I), "BSBA"),
    (re.compile(r"\bBSED\b", re.I), "BSED"),
    (re.compile(r"\bBACHELOR\s+OF\s+(?:SCIENCE\s+IN\s+)?SECONDARY\s+EDUCATION\b", re.I), "BSED"),
    (re.compile(r"\bSECONDARY\s+EDUCATION\b", re.I), "BSED"),
    (re.compile(r"\b(?:FACULTY|INSTRUCTOR|PROFESSOR|TEACHER)\b", re.I), "Faculty"),
]

STUDENT_ID_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"(?:STUDENT\s*(?:ID|NO\.?)|EMP(?:LOYEE)?\s*(?:ID|NO\.?)|ID\s*(?:NO\.?)?)\s*[:#-]?\s*([A-Z0-9]{2,6}-\d{3,6}|\d{4}-\d{3,6}|\d{7,10})", re.I),
    re.compile(r"\b(\d{4}-\d{3,6})\b"),
    re.compile(r"\b((?:EMP|FAC|STU)-\d{3,6})\b", re.I),
]

NOISE_LINE_RE = re.compile(
    r"^(?:"
    r"aclc(?:\s+college)?(?:\s+ormoc(?:\s+city)?)?|"
    r"ormoc\s+city|"
    r"republic\s+of\s+the\s+philippines|"
    r"library\s+(?:card|id)|"
    r"student\s+(?:id|identification)\s*(?:card)?|"
    r"employee\s+id(?:\s+card)?|"
    r"valid\s+(?:until|thru).*|"
    r"s\.?\s*y\.?\s*\d{4}\s*-\s*\d{4}|"
    r"a\.?\s*y\.?\s*\d{4}\s*-\s*\d{4}|"
    r"semester.*|"
    r"campus.*"
    r")$",
    re.I,
)


def _title_token(tok: str) -> str:
    clean = tok.strip()
    if not clean:
        return ""
    upper = clean.upper()
    if upper in SUFFIX_MAP:
        return SUFFIX_MAP[upper]
    # Preserve initials like "M." or "A."
    if re.fullmatch(r"[A-Za-z]\.?", clean):
        return f"{clean[0].upper()}."
    # Handle hyphenated names like "Anne-Marie"
    if "-" in clean:
        return "-".join(_title_token(part) for part in clean.split("-") if part)
    return clean[0].upper() + clean[1:].lower()


def _title_phrase(phrase: str) -> str:
    return " ".join(_title_token(t) for t in phrase.split() if t)


def _extract_suffix(tokens: List[str]) -> Tuple[List[str], str]:
    if not tokens:
        return tokens, ""
    last_clean = tokens[-1].upper().rstrip(",")
    if last_clean in SUFFIX_MAP:
        return tokens[:-1], SUFFIX_MAP[last_clean]
    return tokens, ""


def _split_first_middle(tokens: List[str]) -> Tuple[str, str]:
    if not tokens:
        return "", ""
    if len(tokens) == 1:
        return _title_token(tokens[0]), ""
    last = tokens[-1]
    # If last token is a single letter or initial (e.g. "M" or "M."), treat as middle initial
    if re.fullmatch(r"[A-Za-z]\.?", last):
        return _title_phrase(" ".join(tokens[:-1])), _title_token(last)
    return _title_phrase(" ".join(tokens)), ""


def _extract_department(text: str) -> Optional[str]:
    for pattern, dept in DEPT_PATTERNS:
        if pattern.search(text):
            return dept
    return None


def _extract_student_id(text: str) -> str:
    for pattern in STUDENT_ID_PATTERNS:
        m = pattern.search(text)
        if m:
            return m.group(1).upper()
    return ""


def _strip_metadata_from_line(line: str, student_id: str) -> str:
    cleaned = re.sub(r"^(?:name|full\s*name|student\s*name|borrower)\s*[:\-]\s*", "", line, flags=re.I)
    cleaned = re.sub(r"\b(?:course|program|dept\.?|department)\s*[:\-]?\s*", " ", cleaned, flags=re.I)
    if student_id:
        cleaned = re.sub(re.escape(student_id), " ", cleaned, flags=re.I)
    for pattern, _ in DEPT_PATTERNS:
        cleaned = pattern.sub(" ", cleaned)
    cleaned = re.sub(r"\b(?:STUDENT|EMP(?:LOYEE)?)\s*(?:ID|NO\.?)\s*[:#-]?\b", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"\bID\s*(?:NO\.?)?\s*[:#-]\s*", " ", cleaned, flags=re.I)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" |·•-–—")
    return cleaned


def _pick_name_candidate(raw_text: str, student_id: str) -> str:
    lines = [ln.strip() for ln in re.split(r"[\r\n]+", raw_text) if ln.strip()]
    candidates: List[str] = []
    for ln in lines:
        if NOISE_LINE_RE.match(ln) or ADDRESS_NOISE_RE.search(ln):
            continue
        stripped = _strip_metadata_from_line(ln, student_id)
        if not stripped:
            continue
        # Skip pure numbers or punctuation
        if not re.search(r"[A-Za-z]{2,}", stripped):
            continue
        candidates.append(stripped)

    if not candidates:
        return ""
    # 1. Strongly prefer 3-component names with a middle initial (e.g. "Lawrence M. Cortes")
    for c in candidates:
        if THREE_PART_INITIAL_RE.match(c):
            return c
    # 2. Prefer a clean "Surname, First M." line
    for c in candidates:
        if "," in c and len(c.split()) >= 2:
            return c
    # 3. Any multi-word line (using HumanName if available to confirm first + last)
    if HumanName is not None:
        for c in candidates:
            if len(c.split()) >= 2:
                hn = HumanName(c)
                if hn.first and hn.last:
                    return c
    for c in candidates:
        if len(c.split()) >= 2:
            return c
    return candidates[0]


def _parse_comma_format(name_str: str) -> Tuple[str, str, str, str]:
    parts = [p.strip() for p in name_str.split(",") if p.strip()]
    surname_raw = parts[0]
    rest_tokens = " ".join(parts[1:]).split()
    rest_tokens, suffix = _extract_suffix(rest_tokens)
    first_name, middle_name = _split_first_middle(rest_tokens)
    last_name = _title_phrase(surname_raw)
    return first_name, middle_name, last_name, suffix


def _parse_natural_format(name_str: str) -> Tuple[str, str, str, str]:
    tokens = [t.strip() for t in name_str.split() if t.strip()]
    tokens, suffix = _extract_suffix(tokens)
    if len(tokens) == 0:
        return "", "", "", suffix
    if len(tokens) == 1:
        return _title_token(tokens[0]), "", "", suffix

    upper_tokens = [t.upper() for t in tokens]

    # Check multi-word surnames from longest (3 words) to shortest (2 words)
    surname_len = 1
    for width in (3, 2):
        if len(upper_tokens) > width:
            tail = " ".join(upper_tokens[-width:])
            if tail in MULTI_WORD_SURNAMES:
                surname_len = width
                break

    # Fallback particle check (e.g. "DE LA <Word>", "SAN <Word>", "DEL <Word>")
    if surname_len == 1 and len(upper_tokens) >= 3:
        if upper_tokens[-3] in {"DE", "DEL", "SAN", "STA.", "SANTA"} and upper_tokens[-2] in SURNAME_PARTICLES:
            surname_len = 3
        elif upper_tokens[-2] in SURNAME_PARTICLES:
            surname_len = 2
    elif surname_len == 1 and len(upper_tokens) == 2 and upper_tokens[0] in SURNAME_PARTICLES:
        # Rare 2-token input like "DELA CRUZ" without first name
        return "", "", _title_phrase(" ".join(tokens)), suffix

    first_middle_tokens = tokens[:-surname_len]
    surname_tokens = tokens[-surname_len:]
    first_name, middle_name = _split_first_middle(first_middle_tokens)
    last_name = _title_phrase(" ".join(surname_tokens))
    return first_name, middle_name, last_name, suffix


def parse_id_text(raw_text: str) -> Dict[str, Any]:
    """Parse raw ID card text into structured academic member fields."""
    text = str(raw_text or "").strip()
    if not text:
        return {
            "ok": False,
            "error": "No ID text provided.",
            "raw": "",
            "student_id": "",
            "first_name": "",
            "middle_name": "",
            "last_name": "",
            "suffix": "",
            "full_name": "",
            "display_name": "",
            "department": None,
            "confidence": 0.0,
        }

    student_id = _extract_student_id(text)
    department = _extract_department(text)
    candidate = _pick_name_candidate(text, student_id)

    first_name = middle_name = last_name = suffix = ""
    if candidate:
        if "," in candidate:
            first_name, middle_name, last_name, suffix = _parse_comma_format(candidate)
        else:
            first_name, middle_name, last_name, suffix = _parse_natural_format(candidate)

    given_parts = [p for p in (first_name, middle_name) if p]
    given_str = " ".join(given_parts)

    if last_name and given_str:
        full_name = f"{last_name}, {given_str}" + (f" {suffix}" if suffix else "")
        display_name = f"{given_str} {last_name}" + (f" {suffix}" if suffix else "")
    elif last_name:
        full_name = last_name + (f" {suffix}" if suffix else "")
        display_name = full_name
    elif given_str:
        full_name = given_str + (f" {suffix}" if suffix else "")
        display_name = full_name
    else:
        full_name = ""
        display_name = ""

    confidence = 0.0
    if full_name:
        confidence += 0.65
    if student_id:
        confidence += 0.2
    if department:
        confidence += 0.15

    return {
        "ok": bool(full_name or student_id),
        "raw": text,
        "student_id": student_id,
        "first_name": first_name,
        "middle_name": middle_name,
        "last_name": last_name,
        "suffix": suffix,
        "full_name": full_name,
        "display_name": display_name,
        "department": department,
        "confidence": round(min(confidence, 1.0), 2),
    }


def is_ocr_available() -> bool:
    try:
        import pytesseract  # type: ignore  # noqa: F401
        from PIL import Image  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


def extract_text_from_image_base64(image_b64: str) -> Dict[str, Any]:
    """Run OCR on a base64 image when pytesseract + Pillow are installed, else graceful fallback."""
    if not is_ocr_available():
        return {
            "ok": False,
            "ocr_available": False,
            "error": "OCR engine (pytesseract) is not installed on this server. Paste ID text or enter details manually.",
        }

    try:
        import pytesseract  # type: ignore
        from PIL import Image  # type: ignore

        payload = image_b64.split(",", 1)[-1].strip()
        raw_bytes = base64.b64decode(payload)
        img = Image.open(io.BytesIO(raw_bytes))
        extracted = pytesseract.image_to_string(img)
        parsed = parse_id_text(extracted)
        parsed["ocr_available"] = True
        return parsed
    except Exception as exc:
        return {
            "ok": False,
            "ocr_available": True,
            "error": f"Failed to read ID image: {exc}",
        }
