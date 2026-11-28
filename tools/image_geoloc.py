# tools/image_geoloc.py — Image Geolocation Helper.
#
# This is a *helper*, not an autopilot:
#   • EXIF/GPS is extracted as-is (Pillow);
#   • OCR is performed by the local Tesseract binary;
#   • geolens is used only when it is installed, and shadow estimation is
#     explicitly marked as requiring manual measurements;
#   • no location is guessed from pixels, and the LLM is not asked to guess.
#
# Public API:
#   analyze_image_geo(image_path) -> dict
#
# Return shape:
#   {
#     "exif": {...},
#     "shadow_analysis": {...},
#     "ocr_text": "...",
#     "ocr": {...},
#     "disclaimer": "...",
#     "warnings": [...]
#   }
#
# All optional dependencies are handled gracefully: missing Pillow, Tesseract
# or geolens produce a descriptive result instead of an exception.

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import config
from logger import get_logger


logger = get_logger("tools.image_geoloc")

DISCLAIMER = (
    "Это помощник. Точное место определяет человек. "
    "Тени требуют ручного измерения."
)

# Pillow is the preferred EXIF backend. The import is kept optional so a
# deployment without Pillow still returns a clear status instead of crashing.
try:
    from PIL import ExifTags, Image
    _PIL_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised only without Pillow
    ExifTags = None
    Image = None
    _PIL_AVAILABLE = False


# ============================================================
# JSON / EXIF HELPERS
# ============================================================

def _json_safe(value, depth: int = 0):
    """Converts EXIF/Pillow values into JSON-serializable primitives."""
    if depth > 5:
        return str(value)[:500]
    if value is None or isinstance(value, (bool, int, str)):
        return value[:2000] if isinstance(value, str) else value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip("\x00")
        return text[:1000]
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item, depth + 1) for item in list(value)[:200]]
    if isinstance(value, dict):
        result = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 200:
                break
            result[str(key)] = _json_safe(item, depth + 1)
        return result
    # Pillow's IFDRational and similar numeric wrappers.
    if hasattr(value, "numerator") and hasattr(value, "denominator"):
        try:
            return float(value)
        except (TypeError, ValueError, ZeroDivisionError):
            return str(value)
    return str(value)[:1000]


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00").strip()
    return str(value).strip()


def _as_float(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace").strip("\x00").strip()
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError):
        pass
    text = str(value).strip()
    if "/" in text:
        try:
            numerator, denominator = text.split("/", 1)
            return float(numerator) / float(denominator)
        except (TypeError, ValueError, ZeroDivisionError):
            return None
    return None


def _gps_coord(values, ref: str):
    """Converts ((d,1),(m,1),(s,100)) + N/S/E/W into decimal degrees."""
    if not isinstance(values, (list, tuple)) or len(values) < 3:
        return None
    degrees = _as_float(values[0])
    minutes = _as_float(values[1])
    seconds = _as_float(values[2])
    if degrees is None or minutes is None or seconds is None:
        return None
    decimal = degrees + minutes / 60.0 + seconds / 3600.0
    if _as_text(ref).upper() in {"S", "W"}:
        decimal = -decimal
    return round(decimal, 8)


def _gps_from_ifd(gps: dict) -> dict | None:
    if not isinstance(gps, dict) or not gps:
        return None

    def value(*keys):
        for key in keys:
            if key in gps:
                return gps[key]
        return None

    lat = _gps_coord(value(2, "GPSLatitude"), _as_text(value(1, "GPSLatitudeRef")))
    lon = _gps_coord(value(4, "GPSLongitude"), _as_text(value(3, "GPSLongitudeRef")))
    if lat is None or lon is None:
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None

    altitude = _as_float(value(6, "GPSAltitude"))
    altitude_ref = _as_float(value(5, "GPSAltitudeRef"))
    if altitude is not None and altitude_ref == 1:
        altitude = -altitude

    date_stamp = _as_text(value(29, "GPSDateStamp"))
    time_stamp = value(7, "GPSTimeStamp")
    gps_time = ""
    if isinstance(time_stamp, (list, tuple)) and len(time_stamp) >= 3:
        hour = _as_float(time_stamp[0])
        minute = _as_float(time_stamp[1])
        second = _as_float(time_stamp[2])
        if None not in (hour, minute, second):
            gps_time = f"{int(hour):02d}:{int(minute):02d}:{int(second):02d}"

    map_url = (
        "https://www.openstreetmap.org/"
        f"?mlat={lat}&mlon={lon}#map=15/{lat}/{lon}"
    )
    result = {
        "lat": lat,
        "lon": lon,
        "map_url": map_url,
        "altitude": round(altitude, 2) if altitude is not None else None,
        "gps_date": date_stamp or None,
        "gps_time": gps_time or None,
    }
    return result


def _extract_exif_pillow(path: str) -> dict:
    try:
        with Image.open(path) as image:
            exif = image.getexif()
            if not exif:
                return {
                    "available": False,
                    "reason": "EXIF не найден",
                    "gps": None,
                }

            raw = {}
            for index, (tag_id, value) in enumerate(exif.items()):
                if index >= 200:
                    break
                name = ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}")
                raw[str(name)] = _json_safe(value)

            gps_ifd = {}
            try:
                gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except (AttributeError, KeyError, TypeError, ValueError):
                try:
                    gps_ifd = exif.get_ifd(34853)
                except Exception:
                    gps_ifd = {}

            gps = _gps_from_ifd(gps_ifd)

            return {
                "available": True,
                "gps": gps,
                "datetime": (
                    _as_text(raw.get("DateTimeOriginal"))
                    or _as_text(raw.get("DateTime"))
                    or _as_text(raw.get("DateTimeDigitized"))
                    or None
                ),
                "make": _as_text(raw.get("Make")) or None,
                "model": _as_text(raw.get("Model")) or None,
                "lens": _as_text(raw.get("LensModel")) or None,
                "software": _as_text(raw.get("Software")) or None,
                "artist": _as_text(raw.get("Artist")) or None,
                "orientation": raw.get("Orientation"),
                "raw": raw,
            }
    except Exception as exc:
        logger.warning("EXIF: не удалось прочитать %s: %s", path, exc)
        return {
            "available": False,
            "reason": f"Не удалось прочитать EXIF: {exc}",
            "gps": None,
        }


def extract_exif(image_path: str) -> dict:
    """Extracts EXIF/GPS as factual data; never guesses a location."""
    if not _PIL_AVAILABLE:
        return {
            "available": False,
            "reason": "Pillow не установлен; EXIF недоступен",
            "gps": None,
        }
    return _extract_exif_pillow(image_path)


# ============================================================
# TESSERACT OCR
# ============================================================

def _resolve_binary(name: str) -> str | None:
    value = str(name or "").strip()
    if not value:
        return None
    if os.path.isfile(value) and os.access(value, os.X_OK):
        return value
    return shutil.which(value)


def _run_ocr(image_path: str) -> dict:
    binary = _resolve_binary(config.TESSERACT_BIN)
    if not binary:
        return {
            "available": False,
            "text": "",
            "reason": "OCR недоступен: Tesseract не найден",
        }

    command = [binary, image_path, "stdout"]
    language = str(config.TESSERACT_LANG or "").strip()
    if language:
        command.extend(["-l", language])

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=max(5, int(config.TESSERACT_TIMEOUT)),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("OCR: Tesseract не удался: %s", exc)
        return {
            "available": False,
            "text": "",
            "reason": f"OCR не удался: {exc}",
        }

    text = (completed.stdout or "").strip()
    limit = max(100, int(config.TESSERACT_MAX_CHARS))
    text = text[:limit]
    if completed.returncode != 0 and not text:
        reason = (completed.stderr or "").strip()[:500] or "Tesseract exit code"
        return {
            "available": False,
            "text": "",
            "reason": f"OCR не удался: {reason}",
        }
    return {
        "available": True,
        "text": text,
        "language": language or None,
        "exit_code": completed.returncode,
    }


# ============================================================
# GEOLENS (OPTIONAL SHADOW HELP)
# ============================================================

def _run_geolens(image_path: str) -> dict:
    binary = _resolve_binary(config.GEOLENS_BIN)
    manual_hint = (
        "Для теней требуется ручное измерение: высота объекта, длина и "
        "направление тени, время съёмки. Затем используйте "
        "`geolens shadow --height ... --shadow ... --when ...`."
    )

    if not binary:
        return {
            "available": False,
            "tool": "geolens",
            "shadow_estimated": False,
            "manual_measurement_required": True,
            "reason": "Анализ теней недоступен",
            "hint": manual_hint,
        }

    # geolens cannot estimate shadows from pixels alone. `exif` is used to pull
    # its structured view/hints; shadow estimation remains a manual step.
    command = [binary, "--format", "json", "exif", image_path]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=max(5, int(config.GEOLENS_TIMEOUT)),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("geolens: ошибка запуска: %s", exc)
        return {
            "available": False,
            "tool": "geolens",
            "shadow_estimated": False,
            "manual_measurement_required": True,
            "reason": f"Анализ теней недоступен: geolens ошибка ({exc})",
            "hint": manual_hint,
        }

    data = None
    text = (completed.stdout or "").strip()
    if text:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            logger.debug("geolens вернул не-JSON: %s", text[:300])

    if data is None and completed.returncode != 0:
        reason = (completed.stderr or "").strip()[:500] or "geolens exit code"
        return {
            "available": False,
            "tool": "geolens",
            "shadow_estimated": False,
            "manual_measurement_required": True,
            "reason": f"Анализ теней недоступен: {reason}",
            "hint": manual_hint,
            "exit_code": completed.returncode,
        }

    return {
        "available": True,
        "tool": "geolens",
        "shadow_estimated": False,
        "manual_measurement_required": True,
        "reason": (
            "geolens установлен и вернул EXIF/подсказки. "
            "Тени требуют ручного измерения."
        ),
        "hint": manual_hint,
        "data": _json_safe(data) if data is not None else None,
        "exit_code": completed.returncode,
    }


# ============================================================
# PUBLIC API
# ============================================================

def analyze_image_geo(image_path: str) -> dict:
    """
    Extracts factual image metadata for a human geolocation workflow.

    This function never guesses a location and never calls an LLM.
    """
    result = {
        "exif": {
            "available": False,
            "reason": "Файл не найден",
            "gps": None,
        },
        "shadow_analysis": {
            "available": False,
            "tool": "geolens",
            "shadow_estimated": False,
            "manual_measurement_required": True,
            "reason": "Анализ теней недоступен",
            "hint": (
                "Для теней требуется ручное измерение: высота объекта, длина "
                "и направление тени, время съёмки."
            ),
        },
        "ocr_text": "",
        "ocr": {
            "available": False,
            "text": "",
            "reason": "OCR не выполнялся",
        },
        "disclaimer": DISCLAIMER,
        "warnings": [DISCLAIMER],
        "note": "Данные предназначены для ручной проверки; приложение не угадывает место.",
    }

    path = os.path.abspath(str(image_path or ""))
    if not os.path.isfile(path):
        result["warnings"].append("Изображение не найдено.")
        return result

    try:
        result["exif"] = extract_exif(path)
    except Exception as exc:
        logger.error("EXIF: неожиданная ошибка: %s", exc, exc_info=True)
        result["exif"] = {
            "available": False,
            "reason": f"EXIF ошибка: {exc}",
            "gps": None,
        }

    try:
        result["shadow_analysis"] = _run_geolens(path)
    except Exception as exc:
        logger.error("geolens: неожиданная ошибка: %s", exc, exc_info=True)
        result["shadow_analysis"] = {
            "available": False,
            "tool": "geolens",
            "shadow_estimated": False,
            "manual_measurement_required": True,
            "reason": f"Анализ теней недоступен: {exc}",
        }

    try:
        ocr = _run_ocr(path)
    except Exception as exc:
        logger.error("OCR: неожиданная ошибка: %s", exc, exc_info=True)
        ocr = {
            "available": False,
            "text": "",
            "reason": f"OCR ошибка: {exc}",
        }
    result["ocr"] = ocr
    result["ocr_text"] = ocr.get("text", "")

    if not result["exif"].get("available"):
        result["warnings"].append("EXIF не найден или не читается.")
    elif not result["exif"].get("gps"):
        result["warnings"].append("GPS-координаты в EXIF отсутствуют.")
    if not result["shadow_analysis"].get("available"):
        result["warnings"].append("Анализ теней недоступен.")
    if not ocr.get("available"):
        result["warnings"].append("OCR недоступен.")

    logger.info(
        "Image geoloc: exif=%s gps=%s shadow=%s ocr=%s chars",
        bool(result["exif"].get("available")),
        bool(result["exif"].get("gps")),
        bool(result["shadow_analysis"].get("available")),
        len(result["ocr_text"]),
    )
    return result
