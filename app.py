# app.py — FastAPI server for Skyfall.
#
# What it does:
#   1. Starts an HTTP server on http://127.0.0.1:8000
#   2. Provides endpoints:
#        GET  /                — HTML page (form)
#        GET  /api/health      — check that everything works
#        POST /api/investigate — start a search
#        POST /api/reverse-image — reverse image search for an uploaded image
#        POST /api/geolocate-image — EXIF/OCR/geolens geolocation helper
#        GET  /api/logs       — the latest log file (plain text)
#        GET  /api/investigations… — "live" investigations (graph, nodes, edges)
#        GET  /pages/…         — saved HTML analysis pages
#        GET  /docs            — automatic documentation
#   3. Serves static files from /static
#
# Run: python3 app.py

import datetime
import mimetypes
import os
import shutil
import tempfile
import time

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# Logic from the CLI version
from main import (
    collect_by_username,
    collect_by_email,
    collect_by_domain,
    normalize,
    has_usable_data,
    filter_sites,
    analyze_filtered,
    raw_filtered,
    raw_analysis,
    save_report,
    finalize_authenticity,
    run_dork_stage,
)
import config
from api_models import (
    InvestigateRequest,
    InvestigateResponse,
    HealthResponse,
    InvestigationCreate,
    InvestigationUpdate,
    NodeCreate,
    NodeUpdate,
    EdgeCreate,
    EdgeUpdate,
    PositionsUpdate,
    ImportSearchRequest,
    ImportReportRequest,
    SavePageRequest,
    LLMSettingsUpdate,
    ReverseImageResponse,
    GeolocateImageResponse,
    BatchInvestigateResponse,
    BatchItemResult,
)

import investigations
import requests
import i18n
from tools.image_search import last_error as image_search_last_error
from tools.image_search import reverse_image_search
from tools.image_geoloc import analyze_image_geo
from utils.type_detector import clean_value, normalize_input
import web_i18n
from logger import get_logger, latest_log_file


# Server-wide interface language: `python app.py --lang en`, OSINT_LANG=en,
# or Russian by default even when the app is imported by uvicorn.
i18n.setup(i18n.parse_lang_arg())

logger = get_logger("api")
logger.info(
    "API старт: provider=%s model=%s use_ai=%s",
    config.LLM_PROVIDER, config.active_model(), config.USE_AI,
)


# Paths to templates and static files
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
SAVED_PAGES_DIR = investigations.SAVED_PAGES_DIR


app = FastAPI(
    title="Skyfall OSINT Helper API",
    description="Локальный OSINT-анализ через Sherlock, Maigret, Holehe, Diablinda, theHarvester, ThreatFox и LLM (Ollama / OpenAI / OpenRouter).",
    version="0.3.0",
)

# Mount the static files
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

# Jinja2 templates
templates = Jinja2Templates(directory=TEMPLATES_DIR)


def wt(text: str) -> str:
    """Translates a static web UI string for the active language."""
    return web_i18n.translate(text, i18n.current_lang())


def _web_msg(ru: str, en: str) -> str:
    return en if i18n.current_lang() == "en" else ru


templates.env.globals["wt"] = wt


# ============================================================
# MAIN HTML PAGE
# ============================================================

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Returns the HTML page with the form in the server's language."""
    lang = i18n.current_lang()
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "request": request,
            "lang": lang,
            "web_i18n": web_i18n.translations_for(lang),
        },
    )


# ============================================================
# API ENDPOINTS
# ============================================================

def _llm_status() -> dict:
    """Checks the availability of the selected LLM provider."""
    provider = config.LLM_PROVIDER
    model = config.active_model()
    ollama_ok = False
    llm_ok = False
    error = None

    if provider == "ollama":
        try:
            base = config.OLLAMA_URL.split("/api/")[0]
            r = requests.get(base, timeout=3)
            ollama_ok = r.status_code == 200
            if not ollama_ok:
                error = f"Ollama HTTP {r.status_code}"
        except Exception as exc:
            error = _web_msg(f"Ollama недоступна: {exc}", f"Ollama unavailable: {exc}")
        llm_ok = ollama_ok
    else:
        if not config.OPENAI_API_KEY:
            error = _web_msg(
                "Не задан API-ключ облачного провайдера",
                "Cloud provider API key is not set",
            )
        else:
            try:
                r = requests.get(
                    config.OPENAI_BASE_URL + "/models",
                    headers={"Authorization": f"Bearer {config.OPENAI_API_KEY}"},
                    timeout=5,
                )
                llm_ok = r.status_code < 400
                if not llm_ok:
                    error = f"{config.active_provider()} HTTP {r.status_code}"
            except Exception as exc:
                error = _web_msg(
                    f"{config.active_provider()} недоступен: {exc}",
                    f"{config.active_provider()} unavailable: {exc}",
                )
            llm_ok = bool(llm_ok)

    return {
        "ok": bool(llm_ok),
        "provider": provider,
        "provider_label": config.active_provider(),
        "model": model,
        "ollama_available": bool(ollama_ok),
        "error": error,
    }


@app.get("/api/health", response_model=HealthResponse)
async def health():
    status = _llm_status()
    return HealthResponse(
        status="ok",
        ollama_model=config.OLLAMA_MODEL,
        ollama_available=status["ollama_available"],
        llm_provider=status["provider"],
        llm_model=status["model"],
        llm_available=status["ok"],
        use_ai=config.USE_AI,
    )


# ============================================================
# LLM SETTINGS (WITHOUT EDITING FILES)
# ============================================================

@app.get("/api/settings/llm")
async def get_llm_settings():
    """Current LLM settings; the API key is returned only in masked form."""
    return config.get_llm_settings()


@app.post("/api/settings/llm")
async def save_llm_settings(req: LLMSettingsUpdate):
    """Saves the provider/key/URL/model to llm_settings.json."""
    try:
        settings = config.update_llm_settings(req.model_dump(exclude_unset=True))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    logger.info(
        "LLM настройки обновлены: provider=%s model=%s base=%s has_key=%s",
        settings.get("provider"), settings.get("model"),
        settings.get("openai_base_url"), settings.get("has_api_key"),
    )
    return {"settings": settings, "status": _llm_status()}


@app.post("/api/settings/llm/test")
async def test_llm_settings():
    """Checks the availability of the current provider (for the "Check" button)."""
    return _llm_status()


@app.post("/api/investigate", response_model=InvestigateResponse)
async def investigate(req: InvestigateRequest):
    """
    Runs the full cycle:
      1. Data collection via the appropriate tool.
      2. Normalization.
      3. Filtering via the LLM (if AI is enabled).
      4. Analysis via the LLM (if AI is enabled).
      5. Saving JSON to output/.
    Returns the full report.

    Raw Mode (use_ai=false or USE_AI=false) skips the LLM.
    If the LLM failed/did not finish within the timeout — automatic fallback
    to raw data so that the investigation is not lost.
    """
    value = req.value.strip()
    input_type = req.input_type
    scan_profile = config.resolve_scan_profile(req.scan_profile)
    use_ai = bool(req.use_ai and config.USE_AI)
    use_dorks = bool(req.use_dorks and use_ai and config.DORKS_ENABLED)
    if req.use_dorks and not use_dorks:
        logger.info(
            "AI Dorking запрошен, но пропущен: use_ai=%s, DORKS_ENABLED=%s",
            use_ai, config.DORKS_ENABLED,
        )
    started = time.perf_counter()

    logger.info(
        "API расследование: type=%s value=%s use_ai=%s use_dorks=%s "
        "profile=%s provider=%s model=%s",
        input_type, value, use_ai, use_dorks, scan_profile,
        config.LLM_PROVIDER, config.active_model(),
    )

    if not value:
        logger.warning("API: пустое значение запроса")
        raise HTTPException(status_code=400, detail="Пустое значение")

    # --- 1. Data collection ---
    try:
        logger.info("Сбор данных: type=%s value=%s", input_type, value)
        collector_kwargs = (
            {} if scan_profile == config.SCAN_PROFILE else {"scan_profile": scan_profile}
        )
        if input_type == "username":
            data = collect_by_username(value, **collector_kwargs)
        elif input_type == "email":
            data = collect_by_email(value, **collector_kwargs)
        elif input_type == "domain":
            data = collect_by_domain(value, **collector_kwargs)
        else:
            raise HTTPException(status_code=400, detail="Неверный тип входа")
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Ошибка сбора данных: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Ошибка сбора: {e}")

    # --- 2. Normalization ---
    try:
        normalized = normalize(data, input_type, value)
    except Exception as e:
        logger.error("Ошибка нормализации: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=f"Ошибка нормализации: {e}")

    logger.info(
        "Нормализация: sites=%s nicks=%s emails=%s observations=%s",
        len(normalized.get("sites") or []),
        len(normalized.get("nicks") or []),
        len(normalized.get("emails") or []),
        len(normalized.get("observations") or []),
    )

    # --- 2.0. AI Dorking (after collection, before filtering/analysis) ---
    dork_payload = None
    if use_dorks:
        try:
            dork_payload = run_dork_stage(input_type, value, normalized, data)
        except Exception as exc:
            logger.error("AI Dorking failed: %s", exc, exc_info=True)
            dork_payload = {
                "queries": [],
                "results": [],
                "error": f"AI Dorking: {exc}",
            }

    # --- 2.1. Protection against an empty result ---
    if not has_usable_data(normalized):
        logger.warning("Нет пригодных данных для %s", value)
        return InvestigateResponse(
            input=value,
            input_type=input_type,
            collected_at=datetime.datetime.now().isoformat(),
            language=req.language,
            raw_data=data,
            filtered={},
            analysis={},
            error=i18n.t("error.no_data", value=value),
            ai_used=False,
            mode="no_data",
            scan_profile=scan_profile,
            llm_provider=config.LLM_PROVIDER,
            llm_model=config.active_model(),
        )

    # --- 3-4. Filtering and analysis ---
    fallback_reason = ""
    mode = "ai"
    ai_used = False

    if not use_ai:
        mode = "raw"
        logger.info("Raw Mode: LLM-фильтрация и анализ пропущены")
        filtered = raw_filtered(normalized)
        analysis = raw_analysis(normalized, filtered)
    else:
        # --- 3. Filtering ---
        try:
            filtered = filter_sites(normalized)
        except Exception as e:
            logger.error("Ошибка фильтрации: %s", e, exc_info=True)
            filtered = {"error": str(e)}

        if "error" in filtered:
            fallback_reason = str(filtered.get("error"))
            logger.warning("Фильтрация LLM недоступна, Raw fallback: %s", fallback_reason)
            filtered = raw_filtered(normalized)
            analysis = raw_analysis(
                normalized,
                filtered,
                summary=_web_msg(
                    "LLM недоступна — показаны данные без AI-анализа",
                    "The LLM is unavailable; data is shown without AI analysis",
                ),
                mode="raw_fallback",
                reason=_web_msg(
                    f"Фильтрация LLM: {fallback_reason}",
                    f"LLM filtering: {fallback_reason}",
                ),
            )
            mode = "raw_fallback"
        else:
            # --- 4. Analysis ---
            try:
                analysis = analyze_filtered(normalized, filtered)
            except Exception as e:
                logger.error("Ошибка анализа: %s", e, exc_info=True)
                analysis = {"error": str(e)}

            if not isinstance(analysis, dict) or "error" in analysis:
                fallback_reason = str(
                    analysis.get("error") if isinstance(analysis, dict) else "empty analysis"
                )
                logger.warning("Анализ LLM недоступен, Raw fallback: %s", fallback_reason)
                analysis = raw_analysis(
                    normalized,
                    filtered,
                    summary=_web_msg(
                        "LLM недоступна — показаны данные без AI-анализа",
                        "The LLM is unavailable; data is shown without AI analysis",
                    ),
                    mode="raw_fallback",
                    reason=_web_msg(
                        f"Анализ LLM: {fallback_reason}",
                        f"LLM analysis: {fallback_reason}",
                    ),
                )
                mode = "raw_fallback"
            else:
                ai_used = True
                mode = "ai"

    if not isinstance(analysis, dict):
        analysis = raw_analysis(normalized, filtered)

    analysis.setdefault("input_type", input_type)
    analysis.setdefault("input_value", value)
    analysis.setdefault("mode", mode)
    if fallback_reason:
        analysis.setdefault("notice", fallback_reason)

    if dork_payload is not None:
        analysis["dorks"] = dork_payload
    analysis.setdefault("scan_profile", scan_profile)
    analysis["rule_correlations"] = normalized.get("correlations") or []
    analysis["leaks"] = normalized.get("leaks") or []
    data["scan_profile"] = scan_profile
    data["correlations"] = normalized.get("correlations") or []
    data["leaks"] = normalized.get("leaks") or []

    # --- 4.1. Fake Profile Detection (CAI + graph-theoretic pruning) ---
    # Deterministic scores are attached to every kept profile; if the LLM
    # returned per-profile verdicts, they are merged into the same field.
    finalize_authenticity(analysis, filtered)

    # --- 5. Saving ---
    try:
        path = save_report(value, data, filtered, analysis)
        logger.info("Отчёт сохранён: %s", path)
    except Exception as e:
        path = None
        logger.error("Не удалось сохранить отчёт: %s", e, exc_info=True)

    elapsed = time.perf_counter() - started
    logger.info(
        "API расследование завершено за %.1f сек: mode=%s, filtered=%s, report=%s",
        elapsed, mode, len(filtered.get("kept") or []), path,
    )

    return InvestigateResponse(
        input=value,
        input_type=input_type,
        collected_at=datetime.datetime.now().isoformat(),
        language=req.language,
        raw_data=data,
        filtered=filtered,
        analysis=analysis,
        report_path=path,
        ai_used=ai_used,
        mode=mode,
        scan_profile=scan_profile,
        llm_provider=config.LLM_PROVIDER,
        llm_model=config.active_model(),
    )


# ============================================================
# BATCH INVESTIGATION
# ============================================================

_BATCH_TYPES = {"auto", "username", "email", "domain"}


def _decode_batch(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ValueError("Не удалось прочитать файл как текст")


@app.post("/api/investigate-batch", response_model=BatchInvestigateResponse)
async def investigate_batch(
    file: UploadFile = File(...),
    input_type: str = Form("auto"),
    language: str = Form("ru"),
    use_ai: bool = Form(True),
    use_dorks: bool = Form(False),
    scan_profile: str = Form(""),
):
    """
    Processes a text file line by line.

    `input_type=auto` (or an empty value) detects the type of every line with
    `utils.type_detector`. A concrete type can still be forced for the whole
    file. Unknown lines are skipped and reported individually.
    """
    requested_type = (
        input_type if isinstance(input_type, str) else "auto"
    ).strip().lower()
    if requested_type not in _BATCH_TYPES:
        raise HTTPException(
            status_code=400,
            detail="input_type должен быть auto, username, email или domain",
        )
    requested_profile = (
        scan_profile if isinstance(scan_profile, str) else ""
    ).strip().lower()
    if requested_profile and requested_profile not in config.SCAN_PROFILES:
        raise HTTPException(
            status_code=400,
            detail="scan_profile должен быть fast, deep или passive",
        )

    max_bytes = int(config.BATCH_MAX_BYTES)
    try:
        data = await file.read(max_bytes + 1)
    finally:
        try:
            await file.close()
        except Exception:
            pass

    if len(data) > max_bytes:
        raise HTTPException(
            status_code=413,
            detail=(
                "Файл слишком большой. Лимит: "
                f"{max_bytes // 1024} КБ"
            ),
        )

    try:
        text = _decode_batch(data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    lines = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#"):
            lines.append(line)

    max_lines = max(0, int(config.BATCH_MAX_LINES))
    if max_lines and len(lines) > max_lines:
        lines = lines[:max_lines]

    total = len(lines)
    response = BatchInvestigateResponse(total=total)
    if not lines:
        return response

    request_language = language if language in {"ru", "en"} else "ru"
    detected_label = (
        "Detected as" if request_language == "en" else "Определено как"
    )

    for index, line in enumerate(lines, start=1):
        if requested_type == "auto":
            detected_type, value = normalize_input(line)
        else:
            detected_type = requested_type
            value = clean_value(line, requested_type)

        message = (
            f"[{index}/{total}] {line} -> {detected_label}: {detected_type}"
        )
        logger.info("Batch: %s", message)

        if detected_type not in {"username", "email", "domain"} or not value:
            response.skipped += 1
            response.results.append(BatchItemResult(
                index=index,
                input=line,
                input_type="unknown",
                value="",
                status="unknown",
                message=message,
                error="Тип не определён",
            ))
            continue

        try:
            item = await investigate(InvestigateRequest(
                input_type=detected_type,
                value=value,
                language=request_language,
                use_ai=bool(use_ai),
                use_dorks=bool(use_dorks),
                scan_profile=requested_profile or None,
            ))
            result_dict = item.model_dump()
            if item.error and item.mode == "no_data":
                response.skipped += 1
                status = "skipped"
            elif item.error:
                response.errors += 1
                status = "error"
            else:
                response.processed += 1
                status = "ok"
            response.results.append(BatchItemResult(
                index=index,
                input=line,
                input_type=detected_type,
                value=value,
                status=status,
                message=message,
                result=result_dict,
                error=item.error,
            ))
        except HTTPException as exc:
            response.errors += 1
            response.results.append(BatchItemResult(
                index=index,
                input=line,
                input_type=detected_type,
                value=value,
                status="error",
                message=message,
                error=str(exc.detail),
            ))
        except Exception as exc:
            response.errors += 1
            logger.error("Batch: ошибка для %s: %s", value, exc, exc_info=True)
            response.results.append(BatchItemResult(
                index=index,
                input=line,
                input_type=detected_type,
                value=value,
                status="error",
                message=message,
                error=str(exc),
            ))

    response.ok = response.errors == 0
    return response


# ============================================================
# REVERSE IMAGE SEARCH
# ============================================================

_ALLOWED_IMAGE_SUFFIXES = {
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".tif", ".tiff",
}
_FORBIDDEN_IMAGE_TYPES = {"image/svg+xml", "image/svg"}


def _reverse_image_and_error(image_path: str):
    """Runs the blocking search and reads its thread-local error together."""
    urls = reverse_image_search(image_path)
    return urls, image_search_last_error()


async def _save_uploaded_image(file: UploadFile, prefix: str):
    """Validates an uploaded image, stores it in a temp dir, and returns it."""
    filename = os.path.basename(file.filename or "image")[:255]
    suffix = os.path.splitext(filename)[1].lower()
    content_type = (file.content_type or "").split(";")[0].strip().lower()

    if content_type in _FORBIDDEN_IMAGE_TYPES:
        raise HTTPException(status_code=400, detail="SVG не поддерживается")
    if suffix not in _ALLOWED_IMAGE_SUFFIXES and not content_type.startswith("image/"):
        raise HTTPException(
            status_code=400,
            detail="Поддерживаются только изображения: JPG, PNG, WEBP, GIF, BMP, TIFF",
        )
    if suffix not in _ALLOWED_IMAGE_SUFFIXES:
        suffix = mimetypes.guess_extension(content_type) or ".img"
        if suffix not in _ALLOWED_IMAGE_SUFFIXES:
            raise HTTPException(
                status_code=400,
                detail="Не удалось определить формат изображения",
            )

    tmp_dir = tempfile.mkdtemp(prefix=prefix)
    tmp_path = os.path.join(tmp_dir, "upload" + suffix)
    total = 0
    try:
        with open(tmp_path, "wb") as handle:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > int(config.IMAGE_SEARCH_MAX_BYTES):
                    raise HTTPException(
                        status_code=413,
                        detail=(
                            "Файл слишком большой. Лимит: "
                            f"{config.IMAGE_SEARCH_MAX_BYTES // (1024 * 1024)} МБ"
                        ),
                    )
                handle.write(chunk)
        if total <= 0:
            raise HTTPException(status_code=400, detail="Загруженный файл пуст")
        return tmp_dir, tmp_path, filename, total
    except Exception:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise


@app.post("/api/reverse-image", response_model=ReverseImageResponse)
async def reverse_image(file: UploadFile = File(...)):
    """
    Uploads an image to a temporary folder and runs a reverse image search.

    The temporary file is removed in `finally`, regardless of the outcome.
    A non-empty result is returned both as a list of URLs and as graph-style
    connections with `type="image_match"`.
    """
    if not config.IMAGE_SEARCH_ENABLED:
        raise HTTPException(
            status_code=503,
            detail="Обратный поиск изображений отключён (IMAGE_SEARCH_ENABLED=0)",
        )

    tmp_dir = None
    try:
        tmp_dir, tmp_path, filename, total = await _save_uploaded_image(
            file, "skyfall_image_"
        )
        urls, error = await run_in_threadpool(_reverse_image_and_error, tmp_path)

        connections = [
            {
                "type": "image_match",
                "entity_a": filename,
                "entity_b": url,
                "confidence": "medium",
                "evidence": url,
                "reasoning": _web_msg(
                    "Изображение найдено в результатах обратного поиска",
                    "The image was found in reverse-image search results",
                ),
            }
            for url in urls
        ]

        logger.info(
            "Reverse image: file=%s size=%s provider=%s urls=%s error=%s",
            filename, total, config.IMAGE_SEARCH_PROVIDER, len(urls), error,
        )
        return ReverseImageResponse(
            ok=error is None,
            image=filename,
            provider=config.IMAGE_SEARCH_PROVIDER,
            count=len(urls),
            urls=urls,
            connections=connections,
            error=error,
        )
    finally:
        try:
            await file.close()
        except Exception:
            pass
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


@app.post("/api/geolocate-image", response_model=GeolocateImageResponse)
async def geolocate_image(file: UploadFile = File(...)):
    """
    Runs the Image Geolocation Helper (EXIF, OCR, optional geolens).

    This endpoint returns factual metadata for a human analyst; it does not
    guess a location from the image and does not call an LLM.
    """
    tmp_dir = None
    try:
        tmp_dir, tmp_path, filename, total = await _save_uploaded_image(
            file, "skyfall_geo_"
        )
        try:
            result = await run_in_threadpool(analyze_image_geo, tmp_path)
        except Exception as exc:
            logger.error("Image geoloc failed: %s", exc, exc_info=True)
            result = {
                "exif": {"available": False, "reason": str(exc), "gps": None},
                "shadow_analysis": {
                    "available": False,
                    "tool": "geolens",
                    "shadow_estimated": False,
                    "manual_measurement_required": True,
                    "reason": "Анализ теней недоступен",
                },
                "ocr_text": "",
                "ocr": {"available": False, "text": "", "reason": str(exc)},
                "disclaimer": (
                    "Это помощник. Точное место определяет человек. "
                    "Тени требуют ручного измерения."
                ),
                "warnings": [str(exc)],
                "error": str(exc),
            }

        logger.info(
            "Image geoloc: file=%s size=%s exif=%s gps=%s shadow=%s ocr_chars=%s",
            filename, total,
            bool(result.get("exif", {}).get("available")),
            bool(result.get("exif", {}).get("gps")),
            bool(result.get("shadow_analysis", {}).get("available")),
            len(result.get("ocr_text") or ""),
        )
        return GeolocateImageResponse(
            ok=not bool(result.get("error")),
            image=filename,
            exif=result.get("exif") or {},
            shadow_analysis=result.get("shadow_analysis") or {},
            ocr_text=str(result.get("ocr_text") or ""),
            ocr=result.get("ocr") or {},
            disclaimer=str(result.get("disclaimer") or ""),
            warnings=list(result.get("warnings") or []),
            note=str(result.get("note") or ""),
            error=result.get("error"),
        )
    finally:
        try:
            await file.close()
        except Exception:
            pass
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)


# ============================================================
# LOGS (for debugging via the browser)
# ============================================================

@app.get("/api/logs", response_class=PlainTextResponse)
async def get_logs():
    """Returns the contents of the latest log file as plain text."""
    path = latest_log_file()
    if not path:
        return PlainTextResponse("Лог-файл не найден.", status_code=404)
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        logger.error("Не удалось прочитать лог %s: %s", path, e, exc_info=True)
        return PlainTextResponse(f"Не удалось прочитать лог: {e}", status_code=500)
    return PlainTextResponse(content)


# ============================================================
# INVESTIGATIONS (a graph the user assembles by hand)
# ============================================================

def _get_investigation_or_404(inv_id: str) -> dict:
    try:
        inv = investigations.load_investigation(inv_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not inv:
        raise HTTPException(status_code=404, detail="Расследование не найдено")
    return inv


def _save(inv: dict):
    try:
        return investigations.save_investigation(inv)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/investigations")
async def list_investigations():
    """List of saved investigations."""
    return {"items": investigations.list_investigations()}


@app.post("/api/investigations", status_code=201)
async def create_investigation(req: InvestigationCreate):
    """Creates an empty investigation."""
    return investigations.create_investigation(req.title)


@app.get("/api/investigations/{inv_id}")
async def get_investigation(inv_id: str):
    """Full investigation: nodes, edges, searches."""
    return _get_investigation_or_404(inv_id)


@app.patch("/api/investigations/{inv_id}")
async def rename_investigation(inv_id: str, req: InvestigationUpdate):
    _get_investigation_or_404(inv_id)
    try:
        return investigations.update_investigation(inv_id, req.title)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/investigations/{inv_id}")
async def remove_investigation(inv_id: str):
    try:
        removed = investigations.delete_investigation(inv_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not removed:
        raise HTTPException(status_code=404, detail="Расследование не найдено")
    return {"ok": True}


# ---------- Nodes ----------

@app.post("/api/investigations/{inv_id}/nodes", status_code=201)
async def create_node(inv_id: str, req: NodeCreate):
    inv = _get_investigation_or_404(inv_id)
    try:
        node, created = investigations.add_node(
            inv,
            label=req.label,
            type=req.type,
            url=req.url,
            description=req.description,
            notes=req.notes,
            origin=_web_msg("Добавлено вручную", "Added manually"),
            role="manual",
            x=req.x,
            y=req.y,
        )
        _save(inv)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"node": node, "created": created, "investigation": inv}


@app.patch("/api/investigations/{inv_id}/nodes/{node_id}")
async def patch_node(inv_id: str, node_id: str, req: NodeUpdate):
    inv = _get_investigation_or_404(inv_id)
    try:
        investigations.update_node(inv, node_id, req.model_dump(exclude_unset=True))
        _save(inv)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "investigation": inv}


@app.delete("/api/investigations/{inv_id}/nodes/{node_id}")
async def remove_node(inv_id: str, node_id: str):
    inv = _get_investigation_or_404(inv_id)
    if not investigations.delete_node(inv, node_id):
        raise HTTPException(status_code=404, detail="Звено не найдено")
    _save(inv)
    return {"ok": True, "investigation": inv}


# ---------- Edges ----------

@app.post("/api/investigations/{inv_id}/edges", status_code=201)
async def create_edge(inv_id: str, req: EdgeCreate):
    inv = _get_investigation_or_404(inv_id)
    try:
        edge, created = investigations.add_edge(
            inv,
            source=req.source,
            target=req.target,
            label=req.label,
            confidence=req.confidence,
            evidence=req.evidence,
            reasoning=req.reasoning,
            notes=req.notes,
            origin=_web_msg("Добавлено вручную", "Added manually"),
        )
        _save(inv)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"edge": edge, "created": created, "investigation": inv}


@app.patch("/api/investigations/{inv_id}/edges/{edge_id}")
async def patch_edge(inv_id: str, edge_id: str, req: EdgeUpdate):
    inv = _get_investigation_or_404(inv_id)
    try:
        investigations.update_edge(inv, edge_id, req.model_dump(exclude_unset=True))
        _save(inv)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"ok": True, "investigation": inv}


@app.delete("/api/investigations/{inv_id}/edges/{edge_id}")
async def remove_edge(inv_id: str, edge_id: str):
    inv = _get_investigation_or_404(inv_id)
    if not investigations.delete_edge(inv, edge_id):
        raise HTTPException(status_code=404, detail="Связь не найдена")
    _save(inv)
    return {"ok": True, "investigation": inv}


@app.post("/api/investigations/{inv_id}/positions")
async def save_positions(inv_id: str, req: PositionsUpdate):
    inv = _get_investigation_or_404(inv_id)
    updated = investigations.set_positions(inv, req.positions)
    _save(inv)
    return {"ok": True, "updated": updated}


# ---------- Import a search into the current graph ----------

@app.post("/api/investigations/{inv_id}/import")
async def import_search(inv_id: str, req: ImportSearchRequest):
    inv = _get_investigation_or_404(inv_id)
    try:
        return investigations.import_search(inv, req.result, link_to=req.link_to)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/reports")
async def list_reports():
    """Old JSON reports from output/ — can be imported into an investigation."""
    return {"items": investigations.reports_available()}


@app.post("/api/investigations/{inv_id}/import-report")
async def import_report(inv_id: str, req: ImportReportRequest):
    inv = _get_investigation_or_404(inv_id)
    try:
        return investigations.import_report_file(inv, req.filename, link_to=req.link_to)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------- Saving an HTML page ----------

@app.post("/api/investigations/{inv_id}/save-page")
async def save_page(inv_id: str, req: SavePageRequest):
    inv = _get_investigation_or_404(inv_id)
    try:
        saved = investigations.save_page(inv, req.html, title=req.title)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return saved


@app.get("/api/pages")
async def list_pages():
    return {"items": investigations.list_saved_pages()}


@app.get("/pages/{filename}")
async def serve_saved_page(filename: str):
    try:
        path = investigations.saved_page_path(filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return FileResponse(path, media_type="text/html; charset=utf-8")


# ============================================================
# STARTUP
# ============================================================

if __name__ == "__main__":
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Skyfall web server")
    parser.add_argument(
        "--lang",
        choices=i18n.AVAILABLE_LANGS,
        default=i18n.current_lang(),
        help="Web interface language (ru or en)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=8000, help="Bind port")
    args = parser.parse_args()

    i18n.setup(args.lang)

    print("=" * 60)
    print("Skyfall OSINT Helper API")
    print("=" * 60)
    print(f"Language: {i18n.current_lang()}")
    print(f"URL:    http://{args.host}:{args.port}")
    print(f"Docs:   http://{args.host}:{args.port}/docs")
    print(f"Health: http://{args.host}:{args.port}/api/health")
    print("=" * 60)
    print("Stop:   Ctrl+C")
    print("=" * 60)
    print()

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        reload=False,
        log_level="info",
    )
