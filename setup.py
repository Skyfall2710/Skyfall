#!/usr/bin/env python3
"""Skyfall interactive installer.

Usage:
    python setup.py [--lang ru|en]

The installer detects the OS, offers Python dependencies and external OSINT
tools, prints every command before running it, checks existing binaries, and
prints a final report.

It deliberately uses only the Python standard library. It does not import
Skyfall itself, so it works before the project dependencies are installed.
"""

import argparse
import locale
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path


ROOT = Path(__file__).resolve().parent
REQUIREMENTS = ROOT / "requirements.txt"
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:7b")
OLLAMA_INSTALL_URL = "https://ollama.com/install.sh"
OLLAMA_WINDOWS_URL = "https://ollama.com/download/OllamaSetup.exe"
THEHARVESTER_REPO = "https://github.com/laramies/theHarvester.git"

# ============================================================
# LOCALIZATION (RU/EN)
# ============================================================

LANGUAGES = ("ru", "en")
LANG = "en"

MESSAGES = {
    "en": {
        "app.title": "Skyfall — interactive installer",
        "app.os": "OS: {name} ({family})",
        "app.python": "Python: {python}",
        "app.selected": "Selected steps: {items}",
        "app.start": "Start installation?",
        "app.cancelled": "Cancelled.",
        "app.interrupted": "Installation interrupted by user.",
        "app.unexpected": "Unexpected error: {error}",
        "app.python_in": "Python dependencies installed in: {python}",
        "app.activate": (
            "Activate the environment: source venv/bin/activate "
            "(Windows: venv\\Scripts\\activate)"
        ),
        "run.command": "Running: {command}",
        "run.not_found": "[ERROR] Command not found: {command} ({error})",
        "run.launch_failed": "[ERROR] Failed to start: {command} ({error})",
        "run.return_code": "[ERROR] Exit code: {code}",
        "skip.message": "[!] Step \"{step}\" failed.",
        "skip.prompt": "Skip this step and continue?",
        "python.section": "1. Python dependencies",
        "python.venv_failed": "[!] Could not create venv; using the current Python.",
        "python.python": "[i] Python: {python}",
        "python.requirements": "[i] requirements: {path}",
        "python.missing_requirements": "[ERROR] File not found: {path}",
        "python.skip": "Python dependencies",
        "system.no_brew": "[!] Homebrew not found; install the package manually.",
        "system.no_winget": "[!] winget not found; install the package manually.",
        "system.unknown_distro": "[!] Unknown distribution; install the package manually.",
        "system.step": "system package {packages}",
        "pipx.section": "2. pipx",
        "pipx.already": "[OK] pipx is already available: {command}",
        "pipx.retry": "Try installing pipx via pip --user?",
        "pipx.skipped": "[!] pipx is unavailable — Sherlock/Maigret/Holehe skipped.",
        "tools.section": "3. Sherlock + Maigret + Holehe (pipx)",
        "tools.already": "[OK] {name} is already installed: {path}",
        "tools.installed": "[OK] {name} installed",
        "tools.not_in_path": (
            "[!] {name} installed but not found in PATH. Restart the terminal "
            "or run `{command} ensurepath`."
        ),
        "node.not_found": "[!] Node.js/npm not found.",
        "node.install": "Install Node.js/npm?",
        "diablinda.section": "4. Diablinda (npm)",
        "diablinda.already": "[OK] Diablinda is already installed",
        "diablinda.no_node": "[!] Diablinda skipped: Node.js/npm missing.",
        "diablinda.sudo": "Retry Diablinda installation with sudo?",
        "diablinda.installed": "[OK] Diablinda installed globally",
        "diablinda.npx": "[OK] Diablinda is available via npx (no global install needed)",
        "diablinda.skip": "Diablinda",
        "git.not_found": "[!] git not found.",
        "git.install": "Install git?",
        "harvester.section": "5. theHarvester (git)",
        "harvester.already": "[OK] theHarvester is already installed: {path}",
        "harvester.no_git": "[!] theHarvester skipped: git unavailable.",
        "harvester.not_git": "[!] {path} exists but is not a git repository — skipping.",
        "harvester.skip_clone": "theHarvester",
        "harvester.skip_venv": "theHarvester venv",
        "harvester.skip_deps": "theHarvester dependencies",
        "harvester.ok": "[OK] theHarvester: {path}",
        "harvester.not_path": (
            "[!] theHarvester installed but the binary was not found. "
            "Check ~/theHarvester/.venv/bin/theHarvester."
        ),
        "ollama.section": "6. Ollama",
        "ollama.download": "Downloading: {url}",
        "ollama.destination": "Destination: {path}",
        "ollama.download_failed": "[ERROR] Could not download the installer: {error}",
        "ollama.not_installed": "[!] Ollama was not installed automatically.",
        "ollama.ok": "[OK] Ollama: {path}",
        "ollama.service": (
            "[!] The ollama service is not active. Try: sudo systemctl start ollama"
        ),
        "ollama.pull": "Download the {model} model via ollama pull?",
        "ollama.pull_failed": (
            "[!] The model was not downloaded. Make sure Ollama is running: "
            "`ollama serve` or `systemctl start ollama`."
        ),
        "menu.title": "What to install?",
        "menu.1": "  1. Python dependencies (required)",
        "menu.2": "  2. Sherlock + Maigret + Holehe (pipx)",
        "menu.3": "  3. Diablinda (npm)",
        "menu.4": "  4. theHarvester (git)",
        "menu.5": "  5. Ollama (local LLM)",
        "menu.all": "  all — everything above",
        "menu.prompt": "Choose [1,2,3,4,5 or all] (default 1)",
        "report.title": "FINAL REPORT",
        "report.python": "Python dependencies",
        "report.pipx": "pipx",
        "report.sherlock": "Sherlock",
        "report.maigret": "Maigret",
        "report.holehe": "Holehe",
        "report.diablinda": "Diablinda",
        "report.node": "Node.js/npx",
        "report.harvester": "theHarvester",
        "report.ollama": "Ollama",
        "report.line": "[{status}] {label}",
        "report.npx_note": (
            "[i] Diablinda is not installed globally, but is available via "
            "npx; Skyfall can use the email fallback."
        ),
        "report.missing_note": (
            "[i] Diablinda is unavailable. Skyfall will use Holehe for email; "
            "if Holehe is missing too, email search will not work."
        ),
        "report.missing": "[!] Not found: {items}",
        "report.restart": (
            "Restart the terminal after installing pipx/npm "
            "(PATH is refreshed in a new session)."
        ),
        "report.all_ok": "[OK] All key components are available in PATH.",
        "report.done": "Done. Start Skyfall with: python main.py or python app.py",
        "lang.invalid": "Please enter ru or en.",
    },
    "ru": {
        "app.title": "Skyfall — интерактивный установщик",
        "app.os": "ОС: {name} ({family})",
        "app.python": "Python: {python}",
        "app.selected": "Будут выполнены пункты: {items}",
        "app.start": "Начать установку?",
        "app.cancelled": "Отменено.",
        "app.interrupted": "Установка прервана пользователем.",
        "app.unexpected": "Непредвиденная ошибка: {error}",
        "app.python_in": "Python-зависимости установлены в: {python}",
        "app.activate": (
            "Активируйте окружение: source venv/bin/activate "
            "(Windows: venv\\Scripts\\activate)"
        ),
        "run.command": "Выполняю: {command}",
        "run.not_found": "[ОШИБКА] Команда не найдена: {command} ({error})",
        "run.launch_failed": "[ОШИБКА] Не удалось запустить: {command} ({error})",
        "run.return_code": "[ОШИБКА] Код возврата: {code}",
        "skip.message": "[!] Шаг «{step}» не выполнен.",
        "skip.prompt": "Пропустить этот шаг и продолжить?",
        "python.section": "1. Python-зависимости",
        "python.venv_failed": "[!] Не удалось создать venv; использую текущий Python.",
        "python.python": "[i] Python: {python}",
        "python.requirements": "[i] requirements: {path}",
        "python.missing_requirements": "[ОШИБКА] Файл не найден: {path}",
        "python.skip": "Python-зависимости",
        "system.no_brew": "[!] Homebrew не найден; установите пакет вручную.",
        "system.no_winget": "[!] winget не найден; установите пакет вручную.",
        "system.unknown_distro": "[!] Неизвестный дистрибутив; установите пакет вручную.",
        "system.step": "системный пакет {packages}",
        "pipx.section": "2. pipx",
        "pipx.already": "[OK] pipx уже доступен: {command}",
        "pipx.retry": "Попробовать установить pipx через pip --user?",
        "pipx.skipped": "[!] pipx недоступен — Sherlock/Maigret/Holehe пропущены.",
        "tools.section": "3. Sherlock + Maigret + Holehe (pipx)",
        "tools.already": "[OK] {name} уже установлен: {path}",
        "tools.installed": "[OK] {name} установлен",
        "tools.not_in_path": (
            "[!] {name} установлен, но не найден в PATH. Перезапустите терминал "
            "или выполните `{command} ensurepath`."
        ),
        "node.not_found": "[!] Node.js/npm не найден.",
        "node.install": "Установить Node.js/npm?",
        "diablinda.section": "4. Diablinda (npm)",
        "diablinda.already": "[OK] Diablinda уже установлена",
        "diablinda.no_node": "[!] Diablinda пропущена: нет Node.js/npm.",
        "diablinda.sudo": "Повторить установку Diablinda с sudo?",
        "diablinda.installed": "[OK] Diablinda установлена глобально",
        "diablinda.npx": "[OK] Diablinda доступна через npx (глобальная установка не нужна)",
        "diablinda.skip": "Diablinda",
        "git.not_found": "[!] git не найден.",
        "git.install": "Установить git?",
        "harvester.section": "5. theHarvester (git)",
        "harvester.already": "[OK] theHarvester уже установлен: {path}",
        "harvester.no_git": "[!] theHarvester пропущен: git недоступен.",
        "harvester.not_git": "[!] {path} существует, но это не git-репозиторий — пропускаю.",
        "harvester.skip_clone": "theHarvester",
        "harvester.skip_venv": "theHarvester venv",
        "harvester.skip_deps": "theHarvester dependencies",
        "harvester.ok": "[OK] theHarvester: {path}",
        "harvester.not_path": (
            "[!] theHarvester установлен, но бинарник не найден. "
            "Проверьте ~/theHarvester/.venv/bin/theHarvester."
        ),
        "ollama.section": "6. Ollama",
        "ollama.download": "Скачиваю: {url}",
        "ollama.destination": "Куда: {path}",
        "ollama.download_failed": "[ОШИБКА] Не удалось скачать установщик: {error}",
        "ollama.not_installed": "[!] Ollama не установилась автоматически.",
        "ollama.ok": "[OK] Ollama: {path}",
        "ollama.service": (
            "[!] Сервис ollama не активен. Попробуйте: sudo systemctl start ollama"
        ),
        "ollama.pull": "Скачать модель {model} через ollama pull?",
        "ollama.pull_failed": (
            "[!] Модель не скачалась. Проверьте, что Ollama запущена: "
            "`ollama serve` или `systemctl start ollama`."
        ),
        "menu.title": "Что установить?",
        "menu.1": "  1. Python-зависимости (обязательно)",
        "menu.2": "  2. Sherlock + Maigret + Holehe (pipx)",
        "menu.3": "  3. Diablinda (npm)",
        "menu.4": "  4. theHarvester (git)",
        "menu.5": "  5. Ollama (локальный LLM)",
        "menu.all": "  all — всё перечисленное",
        "menu.prompt": "Выбор [1,2,3,4,5 или all] (по умолчанию 1)",
        "report.title": "ИТОГОВЫЙ ОТЧЁТ",
        "report.python": "Python-зависимости",
        "report.pipx": "pipx",
        "report.sherlock": "Sherlock",
        "report.maigret": "Maigret",
        "report.holehe": "Holehe",
        "report.diablinda": "Diablinda",
        "report.node": "Node.js/npx",
        "report.harvester": "theHarvester",
        "report.ollama": "Ollama",
        "report.line": "[{status}] {label}",
        "report.npx_note": (
            "[i] Diablinda глобально не установлена, но доступна через npx; "
            "Skyfall сможет использовать email-fallback."
        ),
        "report.missing_note": (
            "[i] Diablinda недоступна. Skyfall будет работать с Holehe для email; "
            "если и Holehe отсутствует, email-поиск не будет работать."
        ),
        "report.missing": "[!] Не найдены: {items}",
        "report.restart": (
            "Перезапустите терминал после установки pipx/npm "
            "(PATH обновляется в новой сессии)."
        ),
        "report.all_ok": "[OK] Все ключевые компоненты доступны в PATH.",
        "report.done": "Готово. Запуск Skyfall: python main.py или python app.py",
        "lang.invalid": "Пожалуйста, введите ru или en.",
    },
}


def t(key: str, **kwargs) -> str:
    """Returns a translated installer string."""
    text = MESSAGES.get(LANG, {}).get(key)
    if text is None:
        text = MESSAGES["en"].get(key, key)
    if kwargs:
        try:
            return text.format(**kwargs)
        except (KeyError, IndexError):
            return text
    return text


def _system_language() -> str | None:
    for variable in ("LANG", "LC_ALL", "LC_MESSAGES"):
        code = os.environ.get(variable, "").strip().lower()[:2]
        if code in LANGUAGES:
            return code
    try:
        code = (locale.getdefaultlocale()[0] or "").lower()[:2]
    except (AttributeError, ValueError):
        code = ""
    return code if code in LANGUAGES else None


def _parse_lang_arg(argv=None) -> str | None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--lang", choices=list(LANGUAGES), default=None)
    args, _ = parser.parse_known_args(argv)
    return args.lang


def select_language(argv=None) -> str:
    """
    Language precedence:
      1. --lang ru|en (no prompt)
      2. OSINT_LANG=ru|en (no prompt)
      3. ask with the system locale as the default
    """
    global LANG
    explicit = _parse_lang_arg(argv)
    if explicit:
        LANG = explicit
        return LANG

    env_lang = os.environ.get("OSINT_LANG", "").strip().lower()
    if env_lang in LANGUAGES:
        LANG = env_lang
        return LANG

    default = _system_language() or "en"
    for _ in range(3):
        try:
            answer = input(
                f"Выберите язык / Choose language (ru/en) [{default}]: "
            ).strip().lower()
        except EOFError:
            LANG = default
            return LANG
        if not answer:
            LANG = default
            return LANG
        if answer in LANGUAGES:
            LANG = answer
            return LANG
        print(t("lang.invalid"))
    LANG = default
    return LANG


# ============================================================
# OS DETECTION
# ============================================================

def _read_os_release() -> str:
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            return Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return ""


def detect_os() -> dict:
    system = platform.system()
    info = {"system": system, "family": "unknown", "name": system}

    if system == "Darwin":
        info.update({"family": "macos", "name": "macOS"})
        return info

    if system == "Windows":
        info.update({"family": "windows", "name": "Windows"})
        return info

    if system == "Linux":
        text = _read_os_release()
        values = {}
        for line in text.splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
        distro_id = values.get("ID", "").lower()
        like = values.get("ID_LIKE", "").lower()
        name = values.get("PRETTY_NAME") or distro_id or "Linux"
        info["name"] = name
        debian_ids = {"debian", "ubuntu", "linuxmint", "pop", "elementary", "zorin"}
        arch_ids = {"arch", "manjaro", "endeavouros", "garuda"}
        if distro_id in debian_ids or "debian" in like or "ubuntu" in like:
            info["family"] = "debian"
        elif distro_id in arch_ids or "arch" in like:
            info["family"] = "arch"
        else:
            info["family"] = "linux"
        return info

    return info


# ============================================================
# CONSOLE / COMMANDS
# ============================================================

def ask_yes_no(prompt: str, default: bool = True) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    try:
        answer = input(f"{prompt} {suffix}: ").strip().lower()
    except EOFError:
        return default
    if not answer:
        return default
    return answer in {"y", "yes", "д", "да", "1"}


def display_command(cmd) -> str:
    if isinstance(cmd, str):
        return cmd
    return " ".join(shlex.quote(str(part)) for part in cmd)


def run_command(cmd, shell: bool = False, cwd=None, env=None,
                capture: bool = False) -> subprocess.CompletedProcess:
    """Prints and executes a command. Never raises for a normal exit code."""
    shown = display_command(cmd)
    print("\n" + t("run.command", command=shown))
    # Windows .cmd/.bat shims (npm, npx, pipx) need cmd.exe.
    if (os.name == "nt" and not shell and isinstance(cmd, (list, tuple))
            and str(cmd[0]).lower().endswith((".cmd", ".bat"))):
        cmd = subprocess.list2cmdline([str(part) for part in cmd])
        shell = True
    try:
        result = subprocess.run(
            cmd,
            shell=shell,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=capture,
            text=True,
        )
    except FileNotFoundError as exc:
        print(t("run.not_found", command=shown, error=exc))
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    except OSError as exc:
        print(t("run.launch_failed", command=shown, error=exc))
        return subprocess.CompletedProcess(cmd, 126, "", str(exc))

    if result.returncode != 0:
        print(t("run.return_code", code=result.returncode))
        if capture:
            if result.stdout:
                print(result.stdout.strip()[:1000])
            if result.stderr:
                print(result.stderr.strip()[:1000])
    return result


def ask_skip(step: str) -> bool:
    print("\n" + t("skip.message", step=step))
    try:
        answer = input(f"{t('skip.prompt')} [Y/n]: ").strip().lower()
    except EOFError:
        return True
    return answer not in {"n", "no", "нет"}


def run_step(step: str, commands: list) -> bool:
    for cmd in commands:
        result = run_command(cmd)
        if result.returncode != 0:
            ask_skip(step)
            return False
    return True


def _sudo() -> list:
    if os.name == "nt":
        return []
    try:
        if os.geteuid() == 0:
            return []
    except AttributeError:
        pass
    if shutil.which("sudo"):
        return ["sudo"]
    return []


def _bin_dirs() -> list:
    dirs = [Path(sys.executable).parent, ROOT / "venv" / "bin",
            ROOT / "venv" / "Scripts"]
    home = Path.home()
    dirs.extend([home / ".local" / "bin", home / "bin",
                 home / ".ollama" / "bin"])
    dirs.extend(list(home.glob("Library/Python/*/bin")))
    appdata = os.environ.get("APPDATA")
    localappdata = os.environ.get("LOCALAPPDATA")
    programfiles = os.environ.get("ProgramFiles")
    if appdata:
        dirs.append(Path(appdata) / "Python" / "Scripts")
    if localappdata:
        dirs.append(Path(localappdata) / "Programs" / "Ollama")
    if programfiles:
        dirs.append(Path(programfiles) / "Ollama")
    return [item for item in dirs if item]


def refresh_path() -> None:
    current = os.environ.get("PATH", "")
    parts = current.split(os.pathsep) if current else []
    for directory in _bin_dirs():
        try:
            text = str(directory)
        except OSError:
            continue
        if text and text not in parts and directory.is_dir():
            parts.append(text)
    os.environ["PATH"] = os.pathsep.join(parts)


def find_binary(name: str) -> str | None:
    refresh_path()
    found = shutil.which(name)
    if found:
        return found
    suffixes = [".exe", ".cmd", ".bat"] if os.name == "nt" else [""]
    for directory in _bin_dirs():
        for suffix in suffixes:
            candidate = directory / f"{name}{suffix}"
            if candidate.is_file():
                return str(candidate)
    return None


def find_theharvester() -> str | None:
    env_path = os.environ.get("THEHARVESTER_BIN", "").strip()
    if env_path and Path(env_path).is_file():
        return env_path
    found = find_binary("theHarvester")
    if found:
        return found
    home = Path.home()
    candidates = [
        home / "theHarvester" / ".venv" / "bin" / "theHarvester",
        home / "theHarvester" / ".venv" / "Scripts" / "theHarvester.exe",
        home / "theHarvester" / "bin" / "theHarvester",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def find_pipx() -> list | None:
    if find_binary("pipx"):
        return ["pipx"]
    for python in (sys.executable, ROOT / "venv" / "bin" / "python",
                   ROOT / "venv" / "Scripts" / "python.exe"):
        if not Path(python).is_file():
            continue
        try:
            result = subprocess.run(
                [str(python), "-m", "pipx", "--version"],
                capture_output=True, text=True,
            )
        except OSError:
            continue
        if result.returncode == 0:
            return [str(python), "-m", "pipx"]
    return None


# ============================================================
# INSTALL STEPS
# ============================================================

def ensure_python_deps() -> tuple:
    print("\n" + "=" * 60)
    print(t("python.section"))
    print("=" * 60)

    if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
        python = sys.executable
    else:
        venv_python = (
            ROOT / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        )
        if not venv_python.is_file():
            created = run_command(
                [sys.executable, "-m", "venv", str(ROOT / "venv")]
            ).returncode == 0
            if not created:
                print(t("python.venv_failed"))
                python = sys.executable
            else:
                python = str(venv_python)
        else:
            python = str(venv_python)

    print(t("python.python", python=python))
    print(t("python.requirements", path=REQUIREMENTS))

    # pip upgrade is best-effort; a failure should not block requirements.
    run_command([python, "-m", "pip", "install", "--upgrade", "pip"])

    if not REQUIREMENTS.is_file():
        print(t("python.missing_requirements", path=REQUIREMENTS))
        return python, False

    result = run_command(
        [python, "-m", "pip", "install", "-r", str(REQUIREMENTS)]
    )
    if result.returncode != 0:
        ask_skip(t("python.skip"))
        return python, False

    check = run_command([
        python, "-c",
        "import fastapi, uvicorn, jinja2, requests, networkx, pydantic, yaml",
    ])
    return python, check.returncode == 0


def _install_system_package(os_info: dict, packages: list) -> bool:
    family = os_info["family"]
    if family == "debian":
        commands = [[*_sudo(), "apt", "update"],
                    [*_sudo(), "apt", "install", "-y", *packages]]
    elif family == "arch":
        commands = [[*_sudo(), "pacman", "-S", "--needed", "--noconfirm", *packages]]
    elif family == "macos":
        if not find_binary("brew"):
            print(t("system.no_brew"))
            return False
        commands = [["brew", "install", *packages]]
    elif family == "windows":
        if not find_binary("winget"):
            print(t("system.no_winget"))
            return False
        commands = [["winget", "install", "--accept-source-agreements",
                     "--accept-package-agreements", *packages]]
    else:
        print(t("system.unknown_distro"))
        return False
    return run_step(t("system.step", packages=", ".join(packages)), commands)


def ensure_pipx(os_info: dict) -> list | None:
    print("\n" + "=" * 60)
    print(t("pipx.section"))
    print("=" * 60)
    pipx = find_pipx()
    if pipx:
        print(t("pipx.already", command=display_command(pipx)))
        return pipx

    family = os_info["family"]
    installed = False
    if family == "debian":
        installed = run_step("pipx", [
            [*_sudo(), "apt", "update"],
            [*_sudo(), "apt", "install", "-y", "pipx"],
        ])
    elif family == "arch":
        installed = run_step("pipx", [
            [*_sudo(), "pacman", "-S", "--needed", "--noconfirm", "python-pipx"],
        ])
    elif family == "macos":
        if find_binary("brew"):
            installed = run_step("pipx", [["brew", "install", "pipx"]])
        else:
            installed = run_step("pipx", [
                [sys.executable, "-m", "pip", "install", "--user", "pipx"],
            ])
    else:
        installed = run_step("pipx", [
            [sys.executable, "-m", "pip", "install", "--user", "pipx"],
        ])

    if not installed and not find_pipx():
        if ask_yes_no(t("pipx.retry")):
            run_step("pipx (pip --user)", [
                [sys.executable, "-m", "pip", "install", "--user", "pipx"],
            ])

    pipx = find_pipx()
    if pipx:
        run_command([*pipx, "ensurepath"])
    return pipx


def install_pipx_tools(pipx: list) -> dict:
    """Installs Sherlock, Maigret and Holehe. Returns binary -> status."""
    print("\n" + "=" * 60)
    print(t("tools.section"))
    print("=" * 60)
    results = {}
    tools = [
        ("Sherlock", "sherlock", "sherlock-project"),
        ("Maigret", "maigret", "maigret"),
        ("Holehe", "holehe", "holehe"),
    ]
    for label, binary, package in tools:
        existing = find_binary(binary)
        if existing:
            print(t("tools.already", name=label, path=existing))
            results[binary] = "installed"
            continue
        result = run_command([*pipx, "install", package])
        refresh_path()
        if result.returncode != 0:
            ask_skip(label)
            results[binary] = "skipped"
            continue
        if find_binary(binary):
            results[binary] = "installed"
            print(t("tools.installed", name=label))
        else:
            print(t("tools.not_in_path", name=label,
                    command=display_command(pipx)))
            results[binary] = "installed_not_in_path"
    return results


def ensure_node(os_info: dict) -> bool:
    if find_binary("npm") or find_binary("npx"):
        return True
    print("\n" + t("node.not_found"))
    if not ask_yes_no(t("node.install"), default=False):
        return False
    if os_info["family"] == "windows":
        return _install_system_package(os_info, ["OpenJS.NodeJS.LTS"])
    if os_info["family"] == "macos":
        return _install_system_package(os_info, ["node"])
    return _install_system_package(os_info, ["nodejs", "npm"])


def install_diablinda(os_info: dict) -> str:
    print("\n" + "=" * 60)
    print(t("diablinda.section"))
    print("=" * 60)
    if find_binary("diablinda"):
        print(t("diablinda.already"))
        return "installed"

    if not ensure_node(os_info):
        print(t("diablinda.no_node"))
        return "skipped"

    npm = find_binary("npm")
    if npm:
        result = run_command([npm, "install", "-g", "diablinda"])
        refresh_path()
        if result.returncode != 0 and os_info["family"] not in {"windows"}:
            if _sudo() and ask_yes_no(t("diablinda.sudo")):
                run_command([*_sudo(), npm, "install", "-g", "diablinda"])
                refresh_path()
        if find_binary("diablinda"):
            print(t("diablinda.installed"))
            return "installed"

    npx = find_binary("npx")
    if npx:
        # Skyfall's Diablinda wrapper already supports the npx fallback.
        result = run_command([npx, "--yes", "diablinda", "--help"], capture=True)
        if result.returncode == 0:
            print(t("diablinda.npx"))
            return "npx"

    ask_skip(t("diablinda.skip"))
    return "skipped"


def ensure_git(os_info: dict) -> bool:
    if find_binary("git"):
        return True
    print("\n" + t("git.not_found"))
    if not ask_yes_no(t("git.install"), default=False):
        return False
    if os_info["family"] == "debian":
        return _install_system_package(os_info, ["git"])
    if os_info["family"] == "arch":
        return _install_system_package(os_info, ["git"])
    if os_info["family"] == "macos":
        return _install_system_package(os_info, ["git"])
    if os_info["family"] == "windows":
        return _install_system_package(os_info, ["Git.Git"])
    return False


def install_theharvester(os_info: dict) -> str:
    print("\n" + "=" * 60)
    print(t("harvester.section"))
    print("=" * 60)
    if find_theharvester():
        print(t("harvester.already", path=find_theharvester()))
        return "installed"

    if not ensure_git(os_info):
        print(t("harvester.no_git"))
        return "skipped"

    repo = Path.home() / "theHarvester"
    if repo.exists():
        if (repo / ".git").exists():
            run_command([find_binary("git"), "-C", str(repo), "pull", "--ff-only"])
        else:
            print(t("harvester.not_git", path=repo))
            return "skipped"
    else:
        result = run_command(["git", "clone", THEHARVESTER_REPO, str(repo)])
        if result.returncode != 0:
            ask_skip(t("harvester.skip_clone"))
            return "skipped"

    venv = repo / ".venv"
    venv_python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not venv_python.is_file():
        if run_command([sys.executable, "-m", "venv", str(venv)]).returncode != 0:
            ask_skip(t("harvester.skip_venv"))
            return "skipped"

    req = repo / "requirements.txt"
    if req.is_file():
        result = run_command([
            str(venv_python), "-m", "pip", "install", "-r", str(req),
        ])
        if result.returncode != 0:
            ask_skip(t("harvester.skip_deps"))
            return "skipped"

    binary = find_theharvester()
    if binary:
        print(t("harvester.ok", path=binary))
        return "installed"
    print(t("harvester.not_path"))
    return "installed_not_in_path"


def install_ollama(os_info: dict) -> str:
    print("\n" + "=" * 60)
    print(t("ollama.section"))
    print("=" * 60)

    if not find_binary("ollama"):
        if os_info["family"] == "windows":
            destination = Path(tempfile.gettempdir()) / "OllamaSetup.exe"
            print("\n" + t("ollama.download", url=OLLAMA_WINDOWS_URL))
            print(t("ollama.destination", path=destination))
            try:
                urllib.request.urlretrieve(OLLAMA_WINDOWS_URL, destination)
            except Exception as exc:
                print(t("ollama.download_failed", error=exc))
                ask_skip("Ollama")
                return "skipped"
            result = run_command([str(destination), "/S"])
        else:
            cmd = f"curl -fsSL {OLLAMA_INSTALL_URL} | sh"
            result = run_command(cmd, shell=True)
        refresh_path()
        if result.returncode != 0 or not find_binary("ollama"):
            print(t("ollama.not_installed"))
            ask_skip("Ollama")
            return "skipped"

    ollama = find_binary("ollama")
    print(t("ollama.ok", path=ollama))

    if os_info["system"] == "Linux" and find_binary("systemctl"):
        status = run_command(["systemctl", "status", "ollama", "--no-pager"])
        if status.returncode != 0:
            print(t("ollama.service"))

    model = DEFAULT_MODEL
    if ask_yes_no(t("ollama.pull", model=model), default=True):
        result = run_command([ollama, "pull", model])
        if result.returncode != 0:
            print(t("ollama.pull_failed"))
    return "installed"


# ============================================================
# MENU / REPORT
# ============================================================

def parse_menu_choice(raw: str) -> set:
    text = (raw or "").strip().lower()
    if not text:
        return {1}
    if text in {"all", "все", "*", "a"}:
        return {1, 2, 3, 4, 5}
    selected = set()
    for token in re.split(r"[\s,;]+", text):
        if token.isdigit() and 1 <= int(token) <= 5:
            selected.add(int(token))
    if not selected:
        return {1}
    selected.add(1)  # Python dependencies are mandatory
    return selected


def print_menu() -> set:
    print("\n" + t("menu.title"))
    for index in range(1, 6):
        print(t(f"menu.{index}"))
    print(t("menu.all"))
    try:
        raw = input(f"\n{t('menu.prompt')}: ")
    except EOFError:
        raw = "1"
    return parse_menu_choice(raw)


def print_report(python_ok: bool) -> None:
    print("\n" + "=" * 60)
    print(t("report.title"))
    print("=" * 60)

    checks = [
        ("report.python", python_ok),
        ("report.pipx", find_pipx() is not None),
        ("report.sherlock", find_binary("sherlock") is not None),
        ("report.maigret", find_binary("maigret") is not None),
        ("report.holehe", find_binary("holehe") is not None),
        ("report.diablinda", find_binary("diablinda") is not None),
        ("report.node", find_binary("npx") is not None),
        ("report.harvester", find_theharvester() is not None),
        ("report.ollama", find_binary("ollama") is not None),
    ]
    missing = []
    for key, ok in checks:
        label = t(key)
        print(t("report.line", status="OK" if ok else "  ", label=label))
        if not ok:
            missing.append(label)

    if find_binary("diablinda") is None and find_binary("npx"):
        print("\n" + t("report.npx_note"))
    elif find_binary("diablinda") is None:
        print("\n" + t("report.missing_note"))

    if missing:
        print("\n" + t("report.missing", items=", ".join(missing)))
        print(t("report.restart"))
    else:
        print("\n" + t("report.all_ok"))
    print("\n" + t("report.done"))


def main() -> int:
    select_language()

    print("=" * 60)
    print(t("app.title"))
    print("=" * 60)

    os_info = detect_os()
    print(t("app.os", name=os_info["name"], family=os_info["family"]))
    print(t("app.python", python=sys.executable))

    selected = print_menu()
    print("\n" + t("app.selected", items=", ".join(str(i) for i in sorted(selected))))
    if not ask_yes_no(t("app.start"), default=True):
        print(t("app.cancelled"))
        return 0

    python = sys.executable
    python_ok = False
    try:
        if 1 in selected:
            python, python_ok = ensure_python_deps()

        if 2 in selected:
            pipx = ensure_pipx(os_info)
            if pipx:
                install_pipx_tools(pipx)
            else:
                print(t("pipx.skipped"))

        if 3 in selected:
            install_diablinda(os_info)

        if 4 in selected:
            install_theharvester(os_info)

        if 5 in selected:
            install_ollama(os_info)
    except KeyboardInterrupt:
        print("\n" + t("app.interrupted"))
    except Exception as exc:
        print("\n" + t("app.unexpected", error=exc))

    print_report(python_ok)
    if python and python != sys.executable:
        print("\n" + t("app.python_in", python=python))
        print(t("app.activate"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
