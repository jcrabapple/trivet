"""Zero-cost local instant widgets for Trivet.

Pure Python stdlib, zero network calls, zero JS required. Handles unambiguous
utility queries (math, unit conversions, world clock/timezones, Unix epochs,
colors + WCAG contrast, CIDR subnets, HTTP status codes, cron expressions,
base conversions, encodings/hashes, and UUIDs) before hitting paid search APIs.
"""
from __future__ import annotations

import ast
import base64
import colorsys
import hashlib
import http
import ipaddress
import math
import operator
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, unquote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


@dataclass(frozen=True)
class InstantAnswer:
    kind: str
    label: str
    headline: str
    subline: str = ""
    rows: tuple[tuple[str, str], ...] = ()
    swatch: str = ""            # strictly validated "#rrggbb" for color preview
    skip_engines: bool = True   # bypass paid engines by default unless ?web=1


def _fmt_num(val: float, max_dec: int = 6) -> str:
    if not math.isfinite(val):
        raise ValueError("non-finite")
    if abs(val) < 1e-12:
        return "0"
    if abs(val) >= 1e15 or (0 < abs(val) < 1e-6):
        return f"{val:.6g}"
    rounded = round(val, max_dec)
    if rounded == int(rounded):
        return f"{int(rounded):,}"
    text = f"{rounded:,.{max_dec}f}".rstrip("0").rstrip(".")
    return text


# ------------------------------------------------------------------ calculator
_DATE_LIKE_RE = re.compile(
    r"^\d{4}[-/]\d{1,2}(?:[-/]\d{1,2})?$|^\d{1,2}[-/]\d{1,2}(?:[-/]\d{2,4})?$|^\d{4}-\d{4}$"
)
_PHONE_LIKE_RE = re.compile(r"^\d{3}-\d{3,4}(?:-\d{4})?$")
_VERSION_LIKE_RE = re.compile(r"^\d+(?:\.\d+){2,}$")
# Reject model/product names like "Phi-3", "Pi-5", "E-3" (not scientific notation like 1e-5).
_ALPHA_DASH_NUM_RE = re.compile(r"(?<![0-9])[a-zA-Z]+-\d")
_PCT_OF_RE = re.compile(
    r"^(?:what\s+is\s+)?([+-]?\d[\d,]*(?:\.\d+)?)\s*%\s+of\s+([+-]?\d[\d,]*(?:\.\d+)?)\??$", re.I
)
_PCT_OFF_RE = re.compile(
    r"^([+-]?\d[\d,]*(?:\.\d+)?)\s*%\s+off\s+\$?([+-]?\d[\d,]*(?:\.\d+)?)\??$", re.I
)
_PCT_TIP_RE = re.compile(
    r"^([+-]?\d[\d,]*(?:\.\d+)?)\s*%\s+tip\s+(?:on|for)\s+\$?([+-]?\d[\d,]*(?:\.\d+)?)\??$", re.I
)
_WHAT_PCT_RE = re.compile(
    r"^([+-]?\d[\d,]*(?:\.\d+)?)\s+is\s+what\s*(?:%|percent)\s+of\s+([+-]?\d[\d,]*(?:\.\d+)?)\??$", re.I
)
_THOUSANDS_COMMA_RE = re.compile(r"(?<=\d),(?=\d{3}(?!\d))")

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}
_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
_MATH_CONSTS = {
    "pi": math.pi,
    "e": math.e,
    "tau": math.tau,
    "phi": (1.0 + math.sqrt(5.0)) / 2.0,
}


def _safe_factorial(x: float) -> float:
    if not float(x).is_integer() or x < 0 or x > 170:
        raise ValueError("factorial out of range")
    return float(math.factorial(int(x)))


def _safe_pow(a: float, b: float) -> float:
    if abs(b) > 1000 or (abs(a) > 1e6 and abs(b) > 50):
        raise ValueError("exponent too large")
    return float(a ** b)


def _safe_round(x: float, ndigits: float | None = None) -> float:
    if ndigits is None:
        return float(round(x))
    n = int(ndigits)
    if abs(n) > 15:
        raise ValueError("ndigits out of range")
    return float(round(x, n))


_MATH_FUNCS: dict[str, Any] = {
    "sqrt": math.sqrt,
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "asin": math.asin,
    "acos": math.acos,
    "atan": math.atan,
    "log": math.log10,
    "log10": math.log10,
    "log2": math.log2,
    "ln": math.log,
    "exp": math.exp,
    "abs": abs,
    "round": _safe_round,
    "ceil": math.ceil,
    "floor": math.floor,
    "factorial": _safe_factorial,
    "pow": _safe_pow,
    "min": min,
    "max": max,
    "degrees": math.degrees,
    "radians": math.radians,
}


def _eval_ast(node: ast.AST) -> float:
    if isinstance(node, ast.Expression):
        return _eval_ast(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise ValueError("unsupported constant")
        return float(node.value)
    if isinstance(node, ast.Name):
        key = node.id.lower()
        if key in _MATH_CONSTS:
            return _MATH_CONSTS[key]
        raise ValueError(f"unknown identifier {node.id}")
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return float(_UNARY_OPS[type(node.op)](_eval_ast(node.operand)))
    if isinstance(node, ast.BinOp):
        left = _eval_ast(node.left)
        right = _eval_ast(node.right)
        if isinstance(node.op, ast.Pow):
            return _safe_pow(left, right)
        op = _BIN_OPS.get(type(node.op))
        if op is None:
            raise ValueError("unsupported operator")
        return float(op(left, right))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fn = _MATH_FUNCS.get(node.func.id.lower())
        if fn is None or node.keywords or not (1 <= len(node.args) <= 4):
            raise ValueError("unsupported call")
        args = [_eval_ast(a) for a in node.args]
        return float(fn(*args))
    raise ValueError("unsupported expression")


def _try_calculator(q: str) -> InstantAnswer | None:
    if len(q) > 160:
        return None

    m = _PCT_OF_RE.match(q)
    if m:
        p = float(m.group(1).replace(",", ""))
        base = float(m.group(2).replace(",", ""))
        res = (p / 100.0) * base
        return InstantAnswer("calculator", "Calculator", _fmt_num(res),
                             f"{_fmt_num(p)}% of {_fmt_num(base)}")

    m = _PCT_OFF_RE.match(q)
    if m:
        p = float(m.group(1).replace(",", ""))
        base = float(m.group(2).replace(",", ""))
        saved = (p / 100.0) * base
        final = base - saved
        return InstantAnswer("calculator", "Calculator", _fmt_num(final),
                             f"{_fmt_num(p)}% off {_fmt_num(base)}",
                             rows=(("Savings", _fmt_num(saved)), ("Original", _fmt_num(base))))

    m = _PCT_TIP_RE.match(q)
    if m:
        p = float(m.group(1).replace(",", ""))
        base = float(m.group(2).replace(",", ""))
        tip = (p / 100.0) * base
        return InstantAnswer("calculator", "Calculator", _fmt_num(tip, 2),
                             f"{_fmt_num(p)}% tip on {_fmt_num(base, 2)}",
                             rows=(("Total with tip", _fmt_num(base + tip, 2)),))

    m = _WHAT_PCT_RE.match(q)
    if m:
        part = float(m.group(1).replace(",", ""))
        whole = float(m.group(2).replace(",", ""))
        if whole == 0:
            return None
        pct = (part / whole) * 100.0
        return InstantAnswer("calculator", "Calculator", f"{_fmt_num(pct)}%",
                             f"{_fmt_num(part)} / {_fmt_num(whole)}")

    raw = q.strip()
    explicit_calc = False
    if raw.lower().startswith(("calc ", "calculate ", "eval ")):
        raw = raw.split(" ", 1)[1].strip()
        explicit_calc = True
    if raw.endswith("="):
        raw = raw[:-1].strip()
        explicit_calc = True
    if not raw or _VERSION_LIKE_RE.match(raw):
        return None
    if not explicit_calc and (
        _DATE_LIKE_RE.match(raw)
        or _PHONE_LIKE_RE.match(raw)
        or _ALPHA_DASH_NUM_RE.search(raw)
        or re.match(r"^\d{1,2}/\d{1,2}$", raw)
    ):
        return None

    # Allow only math-safe characters before parsing.
    cleaned = raw.replace("×", "*").replace("÷", "/").replace("−", "-").replace("^", "**")
    cleaned = _THOUSANDS_COMMA_RE.sub("", cleaned)
    if not re.match(r"^[0-9a-zA-Z_+\-*/%().,\s]+$", cleaned):
        return None
    # Require at least one operator or function call (never swallow bare numbers or plain words).
    if not (re.search(r"[+\-*/%]", cleaned) or "(" in cleaned):
        return None
    # Reject expressions that look like hyphenated words ("self-hosted", "peer-to-peer").
    if re.search(r"[a-zA-Z]\s*-\s*[a-zA-Z]", raw) and not any(
            k in raw.lower() for k in _MATH_FUNCS):
        return None

    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None
    nodes = list(ast.walk(tree))
    if len(nodes) > 64:
        return None
    # Must contain at least one binary op or math function call.
    if not any(isinstance(n, (ast.BinOp, ast.Call)) for n in nodes):
        return None
    try:
        val = _eval_ast(tree)
        if not math.isfinite(val):
            return None
    except (ValueError, ZeroDivisionError, OverflowError, TypeError):
        return None

    rows: list[tuple[str, str]] = []
    if val == int(val) and abs(val) < (1 << 53):
        iv = int(val)
        if 0 <= iv <= 0xFFFFFFFF:
            rows.append(("Hex", hex(iv)))
    return InstantAnswer("calculator", "Calculator", _fmt_num(val), raw, tuple(rows))


# ------------------------------------------------------------ unit conversions
_UNIT_RE = re.compile(
    r"^(?:convert\s+)?([+-]?\d[\d,]*(?:\.\d+)?)\s*"
    r"([°a-zA-Zµμ/²2.\-]+(?:\s+[a-zA-Z²2]+)?)\s+"
    r"(?:to|in|into|as)\s+"
    r"([°a-zA-Zµμ/²2.\-]+(?:\s+[a-zA-Z²2]+)?)\??$",
    re.I,
)

# (category, factor_to_base, canonical_label)
_LINEAR_UNITS: dict[str, tuple[str, float, str]] = {
    # length (base: meter)
    "mm": ("length", 0.001, "mm"), "millimeter": ("length", 0.001, "mm"),
    "millimeters": ("length", 0.001, "mm"), "millimetre": ("length", 0.001, "mm"),
    "millimetres": ("length", 0.001, "mm"),
    "cm": ("length", 0.01, "cm"), "centimeter": ("length", 0.01, "cm"),
    "centimeters": ("length", 0.01, "cm"), "centimetre": ("length", 0.01, "cm"),
    "centimetres": ("length", 0.01, "cm"),
    "m": ("length", 1.0, "m"), "meter": ("length", 1.0, "m"), "meters": ("length", 1.0, "m"),
    "metre": ("length", 1.0, "m"), "metres": ("length", 1.0, "m"),
    "km": ("length", 1000.0, "km"), "kilometer": ("length", 1000.0, "km"),
    "kilometers": ("length", 1000.0, "km"), "kilometre": ("length", 1000.0, "km"),
    "kilometres": ("length", 1000.0, "km"),
    "in": ("length", 0.0254, "in"), "inch": ("length", 0.0254, "in"),
    "inches": ("length", 0.0254, "in"),
    "ft": ("length", 0.3048, "ft"), "foot": ("length", 0.3048, "ft"), "feet": ("length", 0.3048, "ft"),
    "yd": ("length", 0.9144, "yd"), "yard": ("length", 0.9144, "yd"), "yards": ("length", 0.9144, "yd"),
    "mi": ("length", 1609.344, "mi"), "mile": ("length", 1609.344, "mi"), "miles": ("length", 1609.344, "mi"),
    "nmi": ("length", 1852.0, "nmi"),
    # mass (base: gram)
    "mg": ("mass", 0.001, "mg"), "milligram": ("mass", 0.001, "mg"), "milligrams": ("mass", 0.001, "mg"),
    "g": ("mass", 1.0, "g"), "gram": ("mass", 1.0, "g"), "grams": ("mass", 1.0, "g"),
    "kg": ("mass", 1000.0, "kg"), "kilogram": ("mass", 1000.0, "kg"), "kilograms": ("mass", 1000.0, "kg"),
    "t": ("mass", 1e6, "t"), "tonne": ("mass", 1e6, "t"), "tonnes": ("mass", 1e6, "t"),
    "oz": ("mass", 28.349523125, "oz"), "ounce": ("mass", 28.349523125, "oz"), "ounces": ("mass", 28.349523125, "oz"),
    "lb": ("mass", 453.59237, "lb"), "lbs": ("mass", 453.59237, "lb"),
    "pound": ("mass", 453.59237, "lb"), "pounds": ("mass", 453.59237, "lb"),
    "st": ("mass", 6350.29318, "st"), "stone": ("mass", 6350.29318, "st"),
    # volume (base: liter)
    "ml": ("volume", 0.001, "mL"), "milliliter": ("volume", 0.001, "mL"), "milliliters": ("volume", 0.001, "mL"),
    "l": ("volume", 1.0, "L"), "liter": ("volume", 1.0, "L"), "liters": ("volume", 1.0, "L"),
    "litre": ("volume", 1.0, "L"), "litres": ("volume", 1.0, "L"),
    "tsp": ("volume", 0.00492892159375, "tsp"), "teaspoon": ("volume", 0.00492892159375, "tsp"),
    "teaspoons": ("volume", 0.00492892159375, "tsp"),
    "tbsp": ("volume", 0.01478676478125, "tbsp"), "tablespoon": ("volume", 0.01478676478125, "tbsp"),
    "tablespoons": ("volume", 0.01478676478125, "tbsp"),
    "fl oz": ("volume", 0.0295735295625, "fl oz"), "floz": ("volume", 0.0295735295625, "fl oz"),
    "cup": ("volume", 0.2365882365, "cup"), "cups": ("volume", 0.2365882365, "cups"),
    "pt": ("volume", 0.473176473, "pt"), "pint": ("volume", 0.473176473, "pt"), "pints": ("volume", 0.473176473, "pt"),
    "qt": ("volume", 0.946352946, "qt"), "quart": ("volume", 0.946352946, "qt"), "quarts": ("volume", 0.946352946, "qt"),
    "gal": ("volume", 3.785411784, "gal"), "gallon": ("volume", 3.785411784, "gal"), "gallons": ("volume", 3.785411784, "gal"),
    # time (base: second)
    "ns": ("time", 1e-9, "ns"), "us": ("time", 1e-6, "µs"), "µs": ("time", 1e-6, "µs"),
    "ms": ("time", 1e-3, "ms"), "millisecond": ("time", 1e-3, "ms"), "milliseconds": ("time", 1e-3, "ms"),
    "s": ("time", 1.0, "s"), "sec": ("time", 1.0, "s"), "secs": ("time", 1.0, "s"),
    "second": ("time", 1.0, "s"), "seconds": ("time", 1.0, "s"),
    "min": ("time", 60.0, "min"), "mins": ("time", 60.0, "min"),
    "minute": ("time", 60.0, "min"), "minutes": ("time", 60.0, "min"),
    "h": ("time", 3600.0, "hr"), "hr": ("time", 3600.0, "hr"), "hrs": ("time", 3600.0, "hr"),
    "hour": ("time", 3600.0, "hr"), "hours": ("time", 3600.0, "hr"),
    "d": ("time", 86400.0, "days"), "day": ("time", 86400.0, "days"), "days": ("time", 86400.0, "days"),
    "wk": ("time", 604800.0, "weeks"), "week": ("time", 604800.0, "weeks"), "weeks": ("time", 604800.0, "weeks"),
    "yr": ("time", 31557600.0, "years"), "year": ("time", 31557600.0, "years"), "years": ("time", 31557600.0, "years"),
    # speed (base: m/s)
    "m/s": ("speed", 1.0, "m/s"), "mps": ("speed", 1.0, "m/s"),
    "km/h": ("speed", 1.0 / 3.6, "km/h"), "kph": ("speed", 1.0 / 3.6, "km/h"),
    "kmh": ("speed", 1.0 / 3.6, "km/h"),
    "mph": ("speed", 0.44704, "mph"),
    "kn": ("speed", 0.5144444444444445, "knots"), "knot": ("speed", 0.5144444444444445, "knots"),
    "knots": ("speed", 0.5144444444444445, "knots"),
    # area (base: m²)
    "mm2": ("area", 1e-6, "mm²"), "cm2": ("area", 1e-4, "cm²"),
    "m2": ("area", 1.0, "m²"), "sq m": ("area", 1.0, "m²"), "sqm": ("area", 1.0, "m²"),
    "km2": ("area", 1e6, "km²"), "sq km": ("area", 1e6, "km²"),
    "ft2": ("area", 0.09290304, "sq ft"), "sqft": ("area", 0.09290304, "sq ft"),
    "sq ft": ("area", 0.09290304, "sq ft"),
    "acre": ("area", 4046.8564224, "acres"), "acres": ("area", 4046.8564224, "acres"),
    "ha": ("area", 10000.0, "ha"), "hectare": ("area", 10000.0, "ha"), "hectares": ("area", 10000.0, "ha"),
    # CSS / typography (base: px, 16px root)
    "px": ("css", 1.0, "px"),
    "rem": ("css", 16.0, "rem"),
    "em": ("css", 16.0, "em"),
    "pt": ("css", 96.0 / 72.0, "pt"),
    "pc": ("css", 16.0, "pc"),
    # data (base: bits)
    "bit": ("data", 1.0, "bits"), "bits": ("data", 1.0, "bits"),
    "byte": ("data", 8.0, "B"), "bytes": ("data", 8.0, "B"),
    "kb": ("data", 8e3, "KB"), "mb": ("data", 8e6, "MB"), "gb": ("data", 8e9, "GB"),
    "tb": ("data", 8e12, "TB"), "pb": ("data", 8e15, "PB"),
    "kib": ("data", 8.0 * 1024, "KiB"), "mib": ("data", 8.0 * 1024**2, "MiB"),
    "gib": ("data", 8.0 * 1024**3, "GiB"), "tib": ("data", 8.0 * 1024**4, "TiB"),
    "pib": ("data", 8.0 * 1024**5, "PiB"),
    "kbps": ("bitrate", 1e3, "Kbps"), "mbps": ("bitrate", 1e6, "Mbps"),
    "gbps": ("bitrate", 1e9, "Gbps"), "mb/s": ("bitrate", 8e6, "MB/s"),
    "kb/s": ("bitrate", 8e3, "KB/s"), "gb/s": ("bitrate", 8e9, "GB/s"),
}

_TEMP_ALIASES = {
    "c": "C", "°c": "C", "celsius": "C", "centigrade": "C",
    "f": "F", "°f": "F", "fahrenheit": "F",
    "k": "K", "kelvin": "K",
}


_PT_VOLUME = ("volume", 0.473176473, "pt")
_PT_CSS = ("css", 96.0 / 72.0, "pt")


def _lookup_unit(raw: str) -> tuple[str, float, str] | None:
    stripped = " ".join(raw.strip().split()).replace("\u03bc", "\u00b5")
    # Preserve exact case for bits vs bytes ("b" vs "B", "Mb" vs "MB") and avoid
    # matching uppercase "US" (United States) as microseconds ("5 days in US").
    if stripped == "US":
        return None
    if stripped == "b":
        return ("data", 1.0, "bits")
    if stripped == "B":
        return ("data", 8.0, "B")
    if stripped == "Kb":
        return ("data", 1e3, "Kb")
    if stripped == "Mb":
        return ("data", 1e6, "Mb")
    if stripped == "Gb":
        return ("data", 1e9, "Gb")
    if stripped == "Tb":
        return ("data", 1e12, "Tb")
    if stripped == "Pb":
        return ("data", 1e15, "Pb")
    low = stripped.lower().replace("²", "2")
    return _LINEAR_UNITS.get(low)


def _try_units(q: str) -> InstantAnswer | None:
    m = _UNIT_RE.match(q)
    if not m:
        return None
    val = float(m.group(1).replace(",", ""))
    src_raw, dst_raw = m.group(2).strip(), m.group(3).strip()
    src_t = _TEMP_ALIASES.get(src_raw.lower())
    dst_t = _TEMP_ALIASES.get(dst_raw.lower())
    if src_t and dst_t:
        if src_t == "C":
            c = val
        elif src_t == "F":
            c = (val - 32.0) * 5.0 / 9.0
        else:
            c = val - 273.15
        f = c * 9.0 / 5.0 + 32.0
        k = c + 273.15
        out = {"C": c, "F": f, "K": k}[dst_t]
        sym = {"C": "°C", "F": "°F", "K": "K"}
        return InstantAnswer(
            "units", "Unit conversion",
            f"{_fmt_num(out, 2)} {sym[dst_t]}",
            f"{_fmt_num(val, 2)} {sym[src_t]} → {sym[dst_t]}",
            rows=(("Celsius", f"{_fmt_num(c, 2)} °C"),
                  ("Fahrenheit", f"{_fmt_num(f, 2)} °F"),
                  ("Kelvin", f"{_fmt_num(k, 2)} K")),
        )

    u1 = _lookup_unit(src_raw)
    u2 = _lookup_unit(dst_raw)
    # Disambiguate "pt" (CSS point vs volume pint) against the counterpart unit.
    if (u1 is None or u2 is None or u1[0] != u2[0]) and ("pt" in (src_raw.lower(), dst_raw.lower())):
        if u1 and u1[0] == "volume" and dst_raw.lower() == "pt":
            u2 = _PT_VOLUME
        elif u2 and u2[0] == "volume" and src_raw.lower() == "pt":
            u1 = _PT_VOLUME
    if not u1 or not u2 or u1[0] != u2[0]:
        return None
    cat, f1, lbl1 = u1
    _, f2, lbl2 = u2
    res = val * f1 / f2
    rows: list[tuple[str, str]] = []
    if cat == "css":
        rows.append(("Base size", "16 px root font size"))
    elif cat == "data":
        total_bytes = (val * f1) / 8.0
        rows.append(("Bytes", _fmt_num(total_bytes, 2)))
    return InstantAnswer(
        "units", "Unit conversion",
        f"{_fmt_num(res, 4)} {lbl2}",
        f"{_fmt_num(val, 4)} {lbl1} = {_fmt_num(res, 4)} {lbl2}",
        tuple(rows),
    )


# --------------------------------------------------------------- world clock
_TZ_MAP: dict[str, tuple[str, str]] = {
    "utc": ("UTC", "UTC"), "gmt": ("Etc/GMT", "GMT"),
    "est": ("America/New_York", "US Eastern"), "edt": ("America/New_York", "US Eastern"),
    "et": ("America/New_York", "US Eastern"), "eastern": ("America/New_York", "US Eastern"),
    "cst": ("America/Chicago", "US Central"), "cdt": ("America/Chicago", "US Central"),
    "ct": ("America/Chicago", "US Central"), "central": ("America/Chicago", "US Central"),
    "mst": ("America/Denver", "US Mountain"), "mdt": ("America/Denver", "US Mountain"),
    "mt": ("America/Denver", "US Mountain"), "mountain": ("America/Denver", "US Mountain"),
    "pst": ("America/Los_Angeles", "US Pacific"), "pdt": ("America/Los_Angeles", "US Pacific"),
    "pt": ("America/Los_Angeles", "US Pacific"), "pacific": ("America/Los_Angeles", "US Pacific"),
    "akst": ("America/Anchorage", "Alaska"), "hst": ("Pacific/Honolulu", "Hawaii"),
    "bst": ("Europe/London", "London"), "cet": ("Europe/Paris", "Central Europe"),
    "cest": ("Europe/Paris", "Central Europe"), "eet": ("Europe/Athens", "Eastern Europe"),
    "ist": ("Asia/Kolkata", "India"), "jst": ("Asia/Tokyo", "Japan"),
    "kst": ("Asia/Seoul", "Korea"), "sgt": ("Asia/Singapore", "Singapore"),
    "hkt": ("Asia/Hong_Kong", "Hong Kong"), "aest": ("Australia/Sydney", "Sydney"),
    "aedt": ("Australia/Sydney", "Sydney"), "nzst": ("Pacific/Auckland", "Auckland"),
    # Cities
    "new york": ("America/New_York", "New York"), "nyc": ("America/New_York", "New York"),
    "boston": ("America/New_York", "Boston"), "miami": ("America/New_York", "Miami"),
    "atlanta": ("America/New_York", "Atlanta"), "washington": ("America/New_York", "Washington, DC"),
    "toronto": ("America/Toronto", "Toronto"), "montreal": ("America/Toronto", "Montreal"),
    "chicago": ("America/Chicago", "Chicago"), "dallas": ("America/Chicago", "Dallas"),
    "austin": ("America/Chicago", "Austin"), "houston": ("America/Chicago", "Houston"),
    "denver": ("America/Denver", "Denver"), "phoenix": ("America/Phoenix", "Phoenix"),
    "los angeles": ("America/Los_Angeles", "Los Angeles"), "la": ("America/Los_Angeles", "Los Angeles"),
    "san francisco": ("America/Los_Angeles", "San Francisco"), "sf": ("America/Los_Angeles", "San Francisco"),
    "seattle": ("America/Los_Angeles", "Seattle"), "vancouver": ("America/Vancouver", "Vancouver"),
    "honolulu": ("Pacific/Honolulu", "Honolulu"), "mexico city": ("America/Mexico_City", "Mexico City"),
    "sao paulo": ("America/Sao_Paulo", "São Paulo"), "buenos aires": ("America/Argentina/Buenos_Aires", "Buenos Aires"),
    "london": ("Europe/London", "London"), "dublin": ("Europe/Dublin", "Dublin"),
    "lisbon": ("Europe/Lisbon", "Lisbon"), "paris": ("Europe/Paris", "Paris"),
    "berlin": ("Europe/Berlin", "Berlin"), "amsterdam": ("Europe/Amsterdam", "Amsterdam"),
    "madrid": ("Europe/Madrid", "Madrid"), "rome": ("Europe/Rome", "Rome"),
    "zurich": ("Europe/Zurich", "Zurich"), "stockholm": ("Europe/Stockholm", "Stockholm"),
    "warsaw": ("Europe/Warsaw", "Warsaw"), "athens": ("Europe/Athens", "Athens"),
    "helsinki": ("Europe/Helsinki", "Helsinki"), "istanbul": ("Europe/Istanbul", "Istanbul"),
    "moscow": ("Europe/Moscow", "Moscow"), "cairo": ("Africa/Cairo", "Cairo"),
    "johannesburg": ("Africa/Johannesburg", "Johannesburg"), "lagos": ("Africa/Lagos", "Lagos"),
    "dubai": ("Asia/Dubai", "Dubai"), "mumbai": ("Asia/Kolkata", "Mumbai"),
    "delhi": ("Asia/Kolkata", "Delhi"), "bengaluru": ("Asia/Kolkata", "Bengaluru"),
    "bangalore": ("Asia/Kolkata", "Bengaluru"), "bangkok": ("Asia/Bangkok", "Bangkok"),
    "singapore": ("Asia/Singapore", "Singapore"), "hong kong": ("Asia/Hong_Kong", "Hong Kong"),
    "shanghai": ("Asia/Shanghai", "Shanghai"), "beijing": ("Asia/Shanghai", "Beijing"),
    "taipei": ("Asia/Taipei", "Taipei"), "seoul": ("Asia/Seoul", "Seoul"),
    "tokyo": ("Asia/Tokyo", "Tokyo"), "osaka": ("Asia/Tokyo", "Osaka"),
    "sydney": ("Australia/Sydney", "Sydney"), "melbourne": ("Australia/Melbourne", "Melbourne"),
    "auckland": ("Pacific/Auckland", "Auckland"),
}

_TIME_IN_RE = re.compile(
    r"^(?:(?:what\s+time\s+is\s+it|current\s+time|local\s+time|time)\s+(?:in|at)\s+(.+?)"
    r"|(.+?)\s+(?:current\s+|local\s+)?time)\??$",
    re.I,
)
_TIME_CONV_RE = re.compile(
    r"^(\d{1,2})(?::(\d{2}))?\s*(am|pm)?\s+([a-zA-Z/_ -]{2,32}?)\s+(?:to|in)\s+([a-zA-Z/_ -]{2,32})\??$",
    re.I,
)


# Explicit fixed-offset abbreviations (never shift seasonally like civil zones).
_FIXED_TZ_MAP: dict[str, tuple[int, str, str]] = {
    "est": (-300, "UTC-05:00", "EST"), "edt": (-240, "UTC-04:00", "EDT"),
    "cst": (-360, "UTC-06:00", "CST"), "cdt": (-300, "UTC-05:00", "CDT"),
    "mst": (-420, "UTC-07:00", "MST"), "mdt": (-360, "UTC-06:00", "MDT"),
    "pst": (-480, "UTC-08:00", "PST"), "pdt": (-420, "UTC-07:00", "PDT"),
    "akst": (-540, "UTC-09:00", "AKST"), "akdt": (-480, "UTC-08:00", "AKDT"),
    "hst": (-600, "UTC-10:00", "HST"),
    "bst": (60, "UTC+01:00", "BST"), "cet": (60, "UTC+01:00", "CET"),
    "cest": (120, "UTC+02:00", "CEST"), "eet": (120, "UTC+02:00", "EET"),
    "eest": (180, "UTC+03:00", "EEST"),
    "ist": (330, "UTC+05:30", "IST"), "jst": (540, "UTC+09:00", "JST"),
    "kst": (540, "UTC+09:00", "KST"), "sgt": (480, "UTC+08:00", "SGT"),
    "hkt": (480, "UTC+08:00", "HKT"),
    "aest": (600, "UTC+10:00", "AEST"), "aedt": (660, "UTC+11:00", "AEDT"),
    "nzst": (720, "UTC+12:00", "NZST"), "nzdt": (780, "UTC+13:00", "NZDT"),
}


def _resolve_tz(name: str) -> tuple[Any, str, str] | None:
    key = " ".join(name.strip().lower().split())
    if key in _FIXED_TZ_MAP:
        mins, iana, label = _FIXED_TZ_MAP[key]
        return timezone(timedelta(minutes=mins), name=label), iana, label
    if key in _TZ_MAP:
        iana, label = _TZ_MAP[key]
        try:
            return ZoneInfo(iana), iana, label
        except ZoneInfoNotFoundError:
            return None
    if "/" in name:
        clean_tz = name.strip()
        if not re.match(r"^[A-Za-z]+(?:_[A-Za-z]+)*(?:/[A-Za-z0-9_+-]+)+$", clean_tz):
            return None
        try:
            zi = ZoneInfo(clean_tz)
            return zi, clean_tz, clean_tz.split("/")[-1].replace("_", " ")
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            return None
    return None


def _fmt_offset(dt: datetime) -> str:
    off = dt.utcoffset()
    if off is None:
        return "UTC"
    total_min = int(off.total_seconds() // 60)
    sign = "+" if total_min >= 0 else "-"
    hh, mm = divmod(abs(total_min), 60)
    return f"UTC{sign}{hh:02d}:{mm:02d}"


def _try_timezone(q: str, now: datetime | None = None) -> InstantAnswer | None:
    ref = now or datetime.now(timezone.utc)

    m = _TIME_CONV_RE.match(q)
    if m:
        hh, mm_s, ampm, src_s, dst_s = m.groups()
        hour = int(hh)
        minute = int(mm_s or 0)
        if minute > 59:
            return None
        if ampm:
            if not (1 <= hour <= 12):
                return None
            ap = ampm.lower()
            if ap == "pm" and hour != 12:
                hour += 12
            elif ap == "am" and hour == 12:
                hour = 0
        elif hour > 23:
            return None
        src_tz = _resolve_tz(src_s)
        dst_tz = _resolve_tz(dst_s)
        if not src_tz or not dst_tz:
            return None
        s_zi, s_iana, s_lbl = src_tz
        d_zi, d_iana, d_lbl = dst_tz
        src_now = ref.astimezone(s_zi)
        src_dt = src_now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        dst_dt = src_dt.astimezone(d_zi)
        day_diff = (dst_dt.date() - src_dt.date()).days
        day_note = (" (+1 day)" if day_diff == 1 else
                    " (-1 day)" if day_diff == -1 else "")
        return InstantAnswer(
            "timezone", "Time conversion",
            f"{dst_dt.strftime('%H:%M')} ({dst_dt.strftime('%I:%M %p').lstrip('0')}){day_note}",
            f"{src_dt.strftime('%H:%M')} {s_lbl} → {d_lbl}",
            rows=(
                (s_lbl, f"{src_dt.strftime('%a %d %b, %H:%M')} ({s_iana}, {_fmt_offset(src_dt)})"),
                (d_lbl, f"{dst_dt.strftime('%a %d %b, %H:%M')} ({d_iana}, {_fmt_offset(dst_dt)})"),
            ),
        )

    m = _TIME_IN_RE.match(q)
    if m:
        place = (m.group(1) or m.group(2) or "").strip()
        resolved = _resolve_tz(place)
        if not resolved:
            return None
        zi, iana, label = resolved
        local_dt = ref.astimezone(zi)
        return InstantAnswer(
            "timezone", "World clock",
            f"{local_dt.strftime('%H:%M')} · {local_dt.strftime('%I:%M %p').lstrip('0')}",
            f"{label} — {local_dt.strftime('%A, %d %b %Y')}",
            rows=(
                ("Timezone", f"{local_dt.tzname() or iana} ({_fmt_offset(local_dt)})"),
                ("IANA zone", iana),
                ("UTC", ref.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
            ),
        )
    return None


# --------------------------------------------------------------- Unix epoch
# Require an explicit time/timestamp/now qualifier so bare "unix" or "epoch" still runs web search.
_EPOCH_NOW_RE = re.compile(
    r"^(?:current\s+)?(?:unix|epoch)\s+(?:time|timestamp|now)(?:\s+now)?$",
    re.I,
)
_EPOCH_NUM_RE = re.compile(r"^(?:unix|epoch|timestamp)\s+(-?\d{9,19})$", re.I)
_EPOCH_DATE_RE = re.compile(
    r"^(?:unix|epoch|timestamp)\s+(\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2})?)?Z?)$", re.I
)


def _human_rel(delta_s: float) -> str:
    future = delta_s > 0
    s = abs(delta_s)
    if s < 60:
        span = f"{int(s)}s"
    elif s < 3600:
        span = f"{int(s // 60)}m"
    elif s < 86400:
        span = f"{int(s // 3600)}h"
    elif s < 86400 * 365:
        span = f"{int(s // 86400)}d"
    else:
        span = f"{s / (86400 * 365.25):.1f}y"
    return f"in {span}" if future else f"{span} ago"


def _try_epoch(q: str, now: datetime | None = None) -> InstantAnswer | None:
    ref = now or datetime.now(timezone.utc)
    if _EPOCH_NOW_RE.match(q):
        sec = int(ref.timestamp())
        return InstantAnswer(
            "epoch", "Unix timestamp",
            str(sec),
            ref.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            rows=(("Milliseconds", str(sec * 1000)),
                  ("RFC 2822", ref.astimezone(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT"))),
        )

    m = _EPOCH_NUM_RE.match(q)
    if m:
        raw_n = int(m.group(1))
        abs_n = abs(raw_n)
        if abs_n >= 10**17:
            unit, sec = "nanoseconds", raw_n / 1e9
        elif abs_n >= 10**14:
            unit, sec = "microseconds", raw_n / 1e6
        elif abs_n >= 10**11:
            unit, sec = "milliseconds", raw_n / 1e3
        else:
            unit, sec = "seconds", float(raw_n)
        try:
            dt = datetime.fromtimestamp(sec, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return InstantAnswer(
            "epoch", "Unix timestamp",
            dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
            f"{raw_n} ({unit}) · {_human_rel(sec - ref.timestamp())}",
            rows=(
                ("ISO 8601", dt.strftime("%Y-%m-%dT%H:%M:%SZ")),
                ("RFC 2822", dt.strftime("%a, %d %b %Y %H:%M:%S GMT")),
                ("Seconds", str(int(sec))),
            ),
        )

    m = _EPOCH_DATE_RE.match(q)
    if m:
        raw_dt = m.group(1).replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(raw_dt)
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        sec = int(dt.timestamp())
        return InstantAnswer(
            "epoch", "Unix timestamp",
            str(sec),
            dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            rows=(("Milliseconds", str(sec * 1000)),
                  ("Relative", _human_rel(sec - ref.timestamp()))),
        )
    return None


# --------------------------------------------------------------- color swatch
_HEX_COLOR_RE = re.compile(r"^(?:colou?r\s+|hex\s+)?#([0-9a-f]{3}|[0-9a-f]{6}|[0-9a-f]{8})$", re.I)
_RGB_COLOR_RE = re.compile(
    r"^(?:colou?r\s+)?rgb\(\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*\)$", re.I
)
_HSL_COLOR_RE = re.compile(
    r"^(?:colou?r\s+)?hsl\(\s*(\d{1,3})(?:deg)?\s*[,\s]\s*(\d{1,3})%\s*[,\s]\s*(\d{1,3})%\s*\)$", re.I
)


def _rel_luminance(r: int, g: int, b: int) -> float:
    def _lin(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _wcag_grade(ratio: float) -> str:
    if ratio >= 7.0:
        return "AAA"
    if ratio >= 4.5:
        return "AA"
    if ratio >= 3.0:
        return "AA Large"
    return "Fail"


def _try_color(q: str) -> InstantAnswer | None:
    r = g = b = 0
    alpha: float | None = None

    m = _HEX_COLOR_RE.match(q)
    if m:
        hx = m.group(1).lower()
        if len(hx) == 3:
            hx = "".join(c * 2 for c in hx)
        r, g, b = int(hx[0:2], 16), int(hx[2:4], 16), int(hx[4:6], 16)
        if len(hx) == 8:
            alpha = int(hx[6:8], 16) / 255.0
    else:
        m = _RGB_COLOR_RE.match(q)
        if m:
            r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if not all(0 <= c <= 255 for c in (r, g, b)):
                return None
        else:
            m = _HSL_COLOR_RE.match(q)
            if not m:
                return None
            h_deg, sat, lit = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if not (0 <= h_deg <= 360 and 0 <= sat <= 100 and 0 <= lit <= 100):
                return None
            rf, gf, bf = colorsys.hls_to_rgb((h_deg % 360) / 360.0, lit / 100.0, sat / 100.0)
            r, g, b = round(rf * 255), round(gf * 255), round(bf * 255)

    hex_str = f"#{r:02x}{g:02x}{b:02x}"
    h, l_val, s_val = colorsys.rgb_to_hls(r / 255.0, g / 255.0, b / 255.0)
    hsl_str = f"hsl({round(h * 360)}, {round(s_val * 100)}%, {round(l_val * 100)}%)"
    lum = _rel_luminance(r, g, b)
    c_white = (1.0 + 0.05) / (lum + 0.05)
    c_black = (lum + 0.05) / 0.05
    rows = [
        ("HEX", hex_str.upper() + (f" (alpha {alpha:.0%})" if alpha is not None else "")),
        ("RGB", f"rgb({r}, {g}, {b})"),
        ("HSL", hsl_str),
        ("Contrast vs white", f"{c_white:.2f}:1 ({_wcag_grade(c_white)})"),
        ("Contrast vs black", f"{c_black:.2f}:1 ({_wcag_grade(c_black)})"),
    ]
    return InstantAnswer("color", "Color", hex_str.upper(), f"rgb({r}, {g}, {b}) · {hsl_str}",
                         tuple(rows), swatch=hex_str)


# -------------------------------------------------------------- CIDR / subnet
_CIDR_RE = re.compile(r"^(?:(?:cidr|subnet|ip)\s+)?([0-9a-fA-F:.]+/\d{1,3})$", re.I)


def _try_cidr(q: str) -> InstantAnswer | None:
    m = _CIDR_RE.match(q)
    if not m:
        return None
    try:
        net = ipaddress.ip_network(m.group(1), strict=False)
    except ValueError:
        return None
    _DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")
    _CGNAT_V4 = ipaddress.IPv4Network("100.64.0.0/10")
    if net.prefixlen == 0:
        scope = "Unspecified / Default route"
    elif isinstance(net, ipaddress.IPv6Network) and net.subnet_of(_DOC_V6):
        scope = "Documentation (RFC 3849)"
    elif isinstance(net, ipaddress.IPv4Network) and net.subnet_of(_CGNAT_V4):
        scope = "Shared / CGNAT (RFC 6598)"
    else:
        scope = (
            "Loopback" if net.is_loopback else
            "Link-local" if net.is_link_local else
            "Multicast" if net.is_multicast else
            "Private" if net.is_private else
            "Global / Public" if net.is_global else "Reserved"
        )
    if isinstance(net, ipaddress.IPv4Network):
        total = net.num_addresses
        if net.prefixlen == 32:
            usable = 1
            host_range = f"{net.network_address}"
        elif net.prefixlen == 31:
            usable = 2
            host_range = f"{net.network_address} – {net.broadcast_address} (RFC 3021)"
        else:
            usable = total - 2
            host_range = f"{net.network_address + 1} – {net.broadcast_address - 1}"
        rows = (
            ("Network", str(net.network_address)),
            ("Broadcast", str(net.broadcast_address)),
            ("Netmask", str(net.netmask)),
            ("Wildcard", str(net.hostmask)),
            ("Usable range", host_range),
            ("Hosts", f"{usable:,} usable ({total:,} total)"),
            ("Scope", scope),
        )
    else:
        rows = (
            ("Network", str(net.network_address)),
            ("Last address", str(net.broadcast_address)),
            ("Netmask", str(net.netmask)),
            ("Addresses", f"2^{128 - net.prefixlen} ({net.num_addresses:,})"
             if net.prefixlen >= 96 else f"2^{128 - net.prefixlen}"),
            ("Scope", scope),
        )
    return InstantAnswer("cidr", f"IPv{net.version} subnet", str(net),
                         f"/{net.prefixlen} · {scope}", rows)


# --------------------------------------------------------------- HTTP status
_HTTP_RE = re.compile(
    r"^(?:http(?:\s+(?:status|code|error))?|status\s+code)\s+(\d{3})$", re.I
)
_HTTP_CLASS = {
    1: "1xx Informational",
    2: "2xx Success",
    3: "3xx Redirection",
    4: "4xx Client Error",
    5: "5xx Server Error",
}
_HTTP_EXTRA = {
    418: ("I'm a Teapot", "RFC 2324 Easter egg: the server refuses to brew coffee with a teapot."),
    429: ("Too Many Requests", "The client exceeded a rate limit; inspect Retry-After before retrying."),
    451: ("Unavailable For Legal Reasons", "Access is denied due to a legal demand or censorship order."),
}


def _try_http_status(q: str) -> InstantAnswer | None:
    m = _HTTP_RE.match(q)
    if not m:
        return None
    code = int(m.group(1))
    cls = _HTTP_CLASS.get(code // 100)
    if not cls:
        return None
    try:
        st = http.HTTPStatus(code)
        phrase = st.phrase
        desc = _HTTP_EXTRA.get(code, (phrase, st.description))[1] or st.description
    except ValueError:
        if code not in _HTTP_EXTRA:
            return None
        phrase, desc = _HTTP_EXTRA[code]
    return InstantAnswer(
        "http", "HTTP status",
        f"{code} {phrase}",
        cls,
        rows=(("Meaning", desc),),
    )


# ------------------------------------------------------------ cron explainer
_CRON_MACROS = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}
_DOW_NAMES = {"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
_MON_NAMES = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_DOW_LABELS = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
_MON_LABELS = ("", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _parse_cron_field(raw: str, lo: int, hi: int, names: dict[str, int] | None = None) -> set[int] | None:
    out: set[int] = set()
    for part in raw.lower().split(","):
        if not part:
            return None
        step = 1
        if "/" in part:
            base, step_s = part.split("/", 1)
            if not step_s.isdigit() or int(step_s) <= 0:
                return None
            step = int(step_s)
        else:
            base = part
        if base == "*":
            start, end = lo, hi
        elif "-" in base:
            a_s, b_s = base.split("-", 1)
            a = _cron_atom(a_s, lo, hi, names)
            b = _cron_atom(b_s, lo, hi, names)
            if hi == 7 and b == 0 and a is not None and a > 0:
                b = 7  # allow mon-sun / sat-sun ranges
            if a is None or b is None or a > b:
                return None
            start, end = a, b
        else:
            a = _cron_atom(base, lo, hi, names)
            if a is None:
                return None
            start, end = (a, hi) if "/" in part else (a, a)
        for v in range(start, end + 1, step):
            out.add(0 if (hi == 7 and v == 7) else v)
    return out or None


def _cron_atom(token: str, lo: int, hi: int, names: dict[str, int] | None) -> int | None:
    if names and token in names:
        return names[token]
    if token.isdigit():
        v = int(token)
        if lo <= v <= hi:
            return v
    return None


def _describe_cron(fields: list[str], mins: set[int], hrs: set[int],
                   doms: set[int], mons: set[int], dows: set[int]) -> str:
    m_f, h_f, dom_f, mon_f, dow_f = fields
    parts: list[str] = []
    if m_f == "*" and h_f == "*":
        parts.append("Every minute")
    elif m_f.startswith("*/") and m_f[2:].isdigit() and 0 < int(m_f[2:]) < 60 and h_f == "*":
        parts.append(f"Every {m_f[2:]} minutes")
    elif len(mins) == 1 and h_f == "*":
        m0 = next(iter(mins))
        parts.append("Every hour" if m0 == 0 else f"At minute {m0:02d} past every hour")
    elif len(mins) == 1 and h_f.startswith("*/") and h_f[2:].isdigit() and 0 < int(h_f[2:]) < 24:
        m0 = next(iter(mins))
        parts.append(f"Every {h_f[2:]} hours at :{m0:02d}")
    elif len(mins) == 1 and len(hrs) == 1:
        parts.append(f"At {next(iter(hrs)):02d}:{next(iter(mins)):02d} UTC")
    else:
        parts.append(f"Minutes {m_f}, hours {h_f} UTC")

    if dom_f != "*":
        parts.append(f"on day {dom_f} of the month")
    if mon_f != "*":
        mon_txt = ", ".join(_MON_LABELS[m] for m in sorted(mons)) if len(mons) <= 4 else mon_f
        parts.append(f"in {mon_txt}")
    if dow_f != "*":
        or_prefix = "or " if dom_f != "*" else ""
        if dows == {1, 2, 3, 4, 5}:
            parts.append(f"{or_prefix}Monday through Friday")
        elif dows == {0, 6}:
            parts.append(f"{or_prefix}on weekends")
        else:
            dow_txt = ", ".join(_DOW_LABELS[d] for d in sorted(dows))
            parts.append(f"{or_prefix}on {dow_txt}")
    return ", ".join(parts)


def _next_cron_runs(mins: set[int], hrs: set[int], doms: set[int],
                    mons: set[int], dows: set[int], dom_star: bool,
                    dow_star: bool, ref: datetime, count: int = 5) -> list[str]:
    cur = ref.astimezone(timezone.utc).replace(second=0, microsecond=0) + timedelta(minutes=1)
    years = 8 if (len(mons) <= 2 or not dom_star) else 2
    limit = cur + timedelta(days=366 * years)
    out: list[str] = []
    steps = 0
    while cur < limit and len(out) < count and steps < 50000:
        steps += 1
        if cur.month not in mons:
            nxt_m = cur.month + 1
            cur = cur.replace(year=cur.year + (1 if nxt_m > 12 else 0),
                              month=1 if nxt_m > 12 else nxt_m, day=1, hour=0, minute=0)
            continue
        # Python weekday(): Mon=0..Sun=6 -> cron Sun=0, Mon=1..Sat=6
        cron_dow = (cur.weekday() + 1) % 7
        if dom_star and dow_star:
            day_ok = True
        elif dom_star:
            day_ok = cron_dow in dows
        elif dow_star:
            day_ok = cur.day in doms
        else:
            day_ok = (cur.day in doms) or (cron_dow in dows)
        if not day_ok:
            cur = (cur + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cur.hour not in hrs:
            cur = (cur + timedelta(hours=1)).replace(minute=0)
            continue
        if cur.minute not in mins:
            cur += timedelta(minutes=1)
            continue
        out.append(cur.strftime("%a %Y-%m-%d %H:%M UTC"))
        cur += timedelta(minutes=1)
    return out


def _try_cron(q: str, now: datetime | None = None) -> InstantAnswer | None:
    text = q.strip()
    prefixed = False
    if text.lower().startswith("cron "):
        text = text[5:].strip()
        prefixed = True
    low = text.lower()
    if low in _CRON_MACROS:
        expr = _CRON_MACROS[low]
        prefixed = True
    else:
        expr = text
    fields = expr.split()
    if len(fields) != 5:
        return None
    # Unprefixed queries must visibly contain cron punctuation so normal 5-word queries never match.
    if not prefixed and not any(ch in expr for ch in ("*", "/", ",")):
        return None
    mins = _parse_cron_field(fields[0], 0, 59)
    hrs = _parse_cron_field(fields[1], 0, 23)
    doms = _parse_cron_field(fields[2], 1, 31)
    mons = _parse_cron_field(fields[3], 1, 12, _MON_NAMES)
    dows = _parse_cron_field(fields[4], 0, 7, _DOW_NAMES)
    if not (mins and hrs and doms and mons and dows):
        return None
    desc = _describe_cron(fields, mins, hrs, doms, mons, dows)
    ref = now or datetime.now(timezone.utc)
    runs = _next_cron_runs(mins, hrs, doms, mons, dows,
                           fields[2] == "*", fields[4] == "*", ref)
    rows = [("Next runs", " · ".join(runs[:3]))] if runs else []
    if len(runs) > 3:
        rows.append(("Following", " · ".join(runs[3:5])))
    return InstantAnswer("cron", "Cron schedule", desc, expr, tuple(rows))


# -------------------------------------------- dev utilities (base/hash/encode)
_BASE_TO_RE = re.compile(
    r"^(0x[0-9a-f]+|0b[01]+|0o[0-7]+|\d+)\s+(?:to|in)\s+(dec|decimal|hex|hexadecimal|bin|binary|oct|octal)$",
    re.I,
)
# Exclude bare `oct <num>` so calendar dates like "Oct 31" or "Oct 2026" don't trigger octal conversion.
_BASE_PREFIX_RE = re.compile(r"^(hex|bin|octal)\s+(\d+)$", re.I)

# Topic words that signal a web search ("sha256 python", "md5 collision") rather than hashing a literal.
_HASH_TOPIC_WORDS = frozenset({
    "python", "rust", "go", "golang", "java", "javascript", "js", "node", "nodejs",
    "php", "ruby", "bash", "linux", "macos", "windows", "openssl", "cli", "command",
    "collision", "collisions", "algorithm", "tutorial", "example", "vs", "benchmark",
    "library", "package", "function", "hashlib", "crypto", "security", "checksum",
})


def _unwrap_dev_payload(raw_payload: str) -> tuple[str, bool]:
    """Return (payload, is_explicit) — explicit when quoted or preceded by ':'."""
    p = raw_payload.strip()
    if p.startswith(":"):
        return p[1:].lstrip(), True
    if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'"):
        return p[1:-1], True
    return raw_payload, False


def _is_topic_query(payload: str) -> bool:
    toks = [t.lower() for t in payload.split()]
    return bool(toks) and any(t in _HASH_TOPIC_WORDS for t in toks)


def _try_dev_utils(q: str, raw_q: str = "") -> InstantAnswer | None:
    src = (raw_q or q).strip()
    low = src.lower()
    if low in ("uuid", "uuid4", "generate uuid", "random uuid"):
        val = str(uuid.uuid4())
        return InstantAnswer("uuid", "UUID v4", val, "Random version-4 identifier",
                             rows=(("Uppercase", val.upper()), ("Compact", val.replace("-", ""))))

    if low.startswith(("base64 encode ", "b64 encode ")):
        raw_p = src.split(" ", 2)[2]
        payload, explicit = _unwrap_dev_payload(raw_p)
        skip = explicit or not _is_topic_query(payload)
        enc = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        return InstantAnswer("encode", "Base64 encode", enc, f"{len(payload)} chars → {len(enc)} chars",
                             skip_engines=skip)

    if low.startswith(("base64 decode ", "b64 decode ")):
        payload = src.split(" ", 2)[2].strip()
        try:
            padded = payload + "=" * ((4 - len(payload) % 4) % 4)
            raw = base64.b64decode(padded, validate=True)
            dec = raw.decode("utf-8")
        except Exception:  # noqa: BLE001
            return None
        return InstantAnswer("encode", "Base64 decode", dec, f"{len(raw)} bytes")

    if low.startswith(("url encode ", "urlencode ")):
        raw_p = src.split(" ", 2)[2] if low.startswith("url encode ") else src.split(" ", 1)[1]
        payload, explicit = _unwrap_dev_payload(raw_p)
        skip = explicit or not _is_topic_query(payload)
        return InstantAnswer("encode", "URL encode", quote(payload, safe=""), payload,
                             skip_engines=skip)

    if low.startswith(("url decode ", "urldecode ")):
        raw_p = src.split(" ", 2)[2] if low.startswith("url decode ") else src.split(" ", 1)[1]
        payload, explicit = _unwrap_dev_payload(raw_p)
        skip = explicit or not _is_topic_query(payload)
        return InstantAnswer("encode", "URL decode", unquote(payload), payload,
                             skip_engines=skip)

    if low.startswith(("sha256 ", "sha256:")):
        raw_p = src[7:] if low.startswith("sha256 ") else src[6:]
        payload, explicit = _unwrap_dev_payload(raw_p)
        if not payload:
            return None
        skip = explicit or not _is_topic_query(payload)
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return InstantAnswer("hash", "SHA-256", digest, f"UTF-8 digest ({len(payload)} chars)",
                             skip_engines=skip)

    if low.startswith(("md5 ", "md5:")):
        raw_p = src[4:] if low.startswith("md5 ") else src[3:]
        payload, explicit = _unwrap_dev_payload(raw_p)
        if not payload:
            return None
        skip = explicit or not _is_topic_query(payload)
        digest = hashlib.md5(payload.encode("utf-8")).hexdigest()
        return InstantAnswer("hash", "MD5", digest, f"UTF-8 digest ({len(payload)} chars)",
                             skip_engines=skip)

    m = _BASE_TO_RE.match(q)
    if m:
        raw_num, target = m.group(1), m.group(2).lower()
        # Avoid false positive on date-like "15 to dec" (plain decimal to "dec") unless prefixed 0x/0b/0o.
        if raw_num.isdigit() and target == "dec":
            return None
        try:
            n = int(raw_num, 0)
        except ValueError:
            return None
        if n > (1 << 128):
            return None
        tmap = {"dec": str(n), "decimal": str(n), "hex": hex(n), "hexadecimal": hex(n),
                "bin": bin(n), "binary": bin(n), "oct": oct(n), "octal": oct(n)}
        return InstantAnswer(
            "base", "Base conversion", tmap[target], f"{raw_num} → {target}",
            rows=(("Decimal", f"{n:,}"), ("Hex", hex(n)), ("Binary", bin(n)), ("Octal", oct(n))),
        )

    m = _BASE_PREFIX_RE.match(q)
    if m:
        target, raw_num = m.group(1).lower(), m.group(2)
        n = int(raw_num)
        if n > (1 << 128):
            return None
        tmap = {"hex": hex(n), "bin": bin(n), "octal": oct(n)}
        return InstantAnswer(
            "base", "Base conversion", tmap[target], f"{raw_num} → {target}",
            rows=(("Decimal", f"{n:,}"), ("Hex", hex(n)), ("Binary", bin(n)), ("Octal", oct(n))),
        )

    return None


# --------------------------------------------------------------- dispatcher
def evaluate(query: str, *, now: datetime | None = None) -> InstantAnswer | None:
    """Return a local zero-cost InstantAnswer if query matches a utility widget."""
    raw = (query or "").strip()
    q = " ".join(raw.split())
    if not q or len(q) > 256 or q.startswith("!"):
        return None
    for fn in (
        _try_color,
        _try_cidr,
        _try_http_status,
        lambda s: _try_epoch(s, now=now),
        lambda s: _try_cron(s, now=now),
        lambda s: _try_dev_utils(s, raw_q=raw),
        _try_units,
        lambda s: _try_timezone(s, now=now),
        _try_calculator,
    ):
        ans = fn(q)
        if ans is not None:
            return ans
    return None
