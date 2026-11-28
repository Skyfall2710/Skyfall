#!/usr/bin/env python3
"""Skyfall interactive installer.

Usage:
    python setup.py

The installer detects the OS, offers Python dependencies and external OSINT
tools, prints every command before running it, checks existing binaries, and
prints a final report.

It deliberately uses only the Python standard library. It does not import
Skyfall itself, so it works before the project dependencies are installed.
"""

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
    print(f"\nВыполняю: {shown}")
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
        print(f"[ОШИБКА] Команда не найдена: {shown} ({exc})")
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    except OSError as exc:
        print(f"[ОШИБКА] Не удалось запустить: {shown} ({exc})")
        return subprocess.CompletedProcess(cmd, 126, "", str(exc))

    if result.returncode != 0:
        print(f"[ОШИБКА] Код возврата: {result.returncode}")
        if capture:
            if result.stdout:
                print(result.stdout.strip()[:1000])
            if result.stderr:
                print(result.stderr.strip()[:1000])
    return result


def ask_skip(step: str) -> bool:
    print(f"\n[!] Шаг «{step}» не выполнен.")
    try:
        answer = input("Пропустить этот шаг и продолжить? [Y/n]: ").strip().lower()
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
    print("1. Python-зависимости")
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
                print("[!] Не удалось создать venv; использую текущий Python.")
                python = sys.executable
            else:
                python = str(venv_python)
        else:
            python = str(venv_python)

    print(f"[i] Python: {python}")
    print(f"[i] requirements: {REQUIREMENTS}")

    # pip upgrade is best-effort; a failure should not block requirements.
    run_command([python, "-m", "pip", "install", "--upgrade", "pip"])

    if not REQUIREMENTS.is_file():
        print(f"[ОШИБКА] Файл не найден: {REQUIREMENTS}")
        return python, False

    result = run_command(
        [python, "-m", "pip", "install", "-r", str(REQUIREMENTS)]
    )
    if result.returncode != 0:
        ask_skip("Python-зависимости")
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
            print("[!] Homebrew не найден; установите пакет вручную.")
            return False
        commands = [["brew", "install", *packages]]
    elif family == "windows":
        if not find_binary("winget"):
            print("[!] winget не найден; установите пакет вручную.")
            return False
        commands = [["winget", "install", "--accept-source-agreements",
                     "--accept-package-agreements", *packages]]
    else:
        print("[!] Неизвестный дистрибутив; установите пакет вручную.")
        return False
    return run_step("системный пакет " + ", ".join(packages), commands)


def ensure_pipx(os_info: dict) -> list | None:
    print("\n" + "=" * 60)
    print("2. pipx")
    print("=" * 60)
    pipx = find_pipx()
    if pipx:
        print(f"[OK] pipx уже доступен: {display_command(pipx)}")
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
        if ask_yes_no("Попробовать установить pipx через pip --user?"):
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
    print("3. Sherlock + Maigret + Holehe (pipx)")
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
            print(f"[OK] {label} уже установлен: {existing}")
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
            print(f"[OK] {label} установлен")
        else:
            print(f"[!] {label} установлен, но не найден в PATH. "
                  f"Перезапустите терминал или выполните `{display_command(pipx)} ensurepath`.")
            results[binary] = "installed_not_in_path"
    return results


def ensure_node(os_info: dict) -> bool:
    if find_binary("npm") or find_binary("npx"):
        return True
    print("\n[!] Node.js/npm не найден.")
    if not ask_yes_no("Установить Node.js/npm?", default=False):
        return False
    if os_info["family"] == "windows":
        return _install_system_package(os_info, ["OpenJS.NodeJS.LTS"])
    if os_info["family"] == "macos":
        return _install_system_package(os_info, ["node"])
    return _install_system_package(os_info, ["nodejs", "npm"])


def install_diablinda(os_info: dict) -> str:
    print("\n" + "=" * 60)
    print("4. Diablinda (npm)")
    print("=" * 60)
    if find_binary("diablinda"):
        print("[OK] Diablinda уже установлена")
        return "installed"

    if not ensure_node(os_info):
        print("[!] Diablinda пропущена: нет Node.js/npm.")
        return "skipped"

    npm = find_binary("npm")
    if npm:
        result = run_command([npm, "install", "-g", "diablinda"])
        refresh_path()
        if result.returncode != 0 and os_info["family"] not in {"windows"}:
            if _sudo() and ask_yes_no("Повторить установку Diablinda с sudo?"):
                run_command([*_sudo(), npm, "install", "-g", "diablinda"])
                refresh_path()
        if find_binary("diablinda"):
            print("[OK] Diablinda установлена глобально")
            return "installed"

    npx = find_binary("npx")
    if npx:
        # Skyfall's Diablinda wrapper already supports the npx fallback.
        result = run_command([npx, "--yes", "diablinda", "--help"], capture=True)
        if result.returncode == 0:
            print("[OK] Diablinda доступна через npx (глобальная установка не нужна)")
            return "npx"

    ask_skip("Diablinda")
    return "skipped"


def ensure_git(os_info: dict) -> bool:
    if find_binary("git"):
        return True
    print("\n[!] git не найден.")
    if not ask_yes_no("Установить git?", default=False):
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
    print("5. theHarvester (git)")
    print("=" * 60)
    if find_theharvester():
        print(f"[OK] theHarvester уже установлен: {find_theharvester()}")
        return "installed"

    if not ensure_git(os_info):
        print("[!] theHarvester пропущен: git недоступен.")
        return "skipped"

    repo = Path.home() / "theHarvester"
    if repo.exists():
        if (repo / ".git").exists():
            run_command([find_binary("git"), "-C", str(repo), "pull", "--ff-only"])
        else:
            print(f"[!] {repo} существует, но это не git-репозиторий — пропускаю.")
            return "skipped"
    else:
        result = run_command(["git", "clone", THEHARVESTER_REPO, str(repo)])
        if result.returncode != 0:
            ask_skip("theHarvester")
            return "skipped"

    venv = repo / ".venv"
    venv_python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not venv_python.is_file():
        if run_command([sys.executable, "-m", "venv", str(venv)]).returncode != 0:
            ask_skip("theHarvester venv")
            return "skipped"

    req = repo / "requirements.txt"
    if req.is_file():
        result = run_command([
            str(venv_python), "-m", "pip", "install", "-r", str(req),
        ])
        if result.returncode != 0:
            ask_skip("theHarvester dependencies")
            return "skipped"

    binary = find_theharvester()
    if binary:
        print(f"[OK] theHarvester: {binary}")
        return "installed"
    print("[!] theHarvester установлен, но бинарник не найден. "
          "Проверьте ~/theHarvester/.venv/bin/theHarvester.")
    return "installed_not_in_path"


def install_ollama(os_info: dict) -> str:
    print("\n" + "=" * 60)
    print("6. Ollama")
    print("=" * 60)

    if not find_binary("ollama"):
        if os_info["family"] == "windows":
            destination = Path(tempfile.gettempdir()) / "OllamaSetup.exe"
            print(f"\nСкачиваю: {OLLAMA_WINDOWS_URL}")
            print(f"Куда: {destination}")
            try:
                urllib.request.urlretrieve(OLLAMA_WINDOWS_URL, destination)
            except Exception as exc:
                print(f"[ОШИБКА] Не удалось скачать установщик: {exc}")
                ask_skip("Ollama")
                return "skipped"
            result = run_command([str(destination), "/S"])
        else:
            cmd = f"curl -fsSL {OLLAMA_INSTALL_URL} | sh"
            result = run_command(cmd, shell=True)
        refresh_path()
        if result.returncode != 0 or not find_binary("ollama"):
            print("[!] Ollama не установилась автоматически.")
            ask_skip("Ollama")
            return "skipped"

    ollama = find_binary("ollama")
    print(f"[OK] Ollama: {ollama}")

    if os_info["system"] == "Linux" and find_binary("systemctl"):
        status = run_command(["systemctl", "status", "ollama", "--no-pager"])
        if status.returncode != 0:
            print("[!] Сервис ollama не активен. Попробуйте: "
                  "sudo systemctl start ollama")

    model = DEFAULT_MODEL
    if ask_yes_no(f"Скачать модель {model} через ollama pull?", default=True):
        result = run_command([ollama, "pull", model])
        if result.returncode != 0:
            print("[!] Модель не скачалась. Проверьте, что Ollama запущена: "
                  "`ollama serve` или `systemctl start ollama`.")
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
    print("\nЧто установить?")
    print("  1. Python-зависимости (обязательно)")
    print("  2. Sherlock + Maigret + Holehe (pipx)")
    print("  3. Diablinda (npm)")
    print("  4. theHarvester (git)")
    print("  5. Ollama (локальный LLM)")
    print("  all — всё перечисленное")
    try:
        raw = input("\nВыбор [1,2,3,4,5 или all] (по умолчанию 1): ")
    except EOFError:
        raw = "1"
    return parse_menu_choice(raw)


def print_report(python_ok: bool) -> None:
    print("\n" + "=" * 60)
    print("ИТОГОВЫЙ ОТЧЁТ")
    print("=" * 60)

    checks = [
        ("Python-зависимости", python_ok),
        ("pipx", find_pipx() is not None),
        ("Sherlock", find_binary("sherlock") is not None),
        ("Maigret", find_binary("maigret") is not None),
        ("Holehe", find_binary("holehe") is not None),
        ("Diablinda", find_binary("diablinda") is not None),
        ("Node.js/npx", find_binary("npx") is not None),
        ("theHarvester", find_theharvester() is not None),
        ("Ollama", find_binary("ollama") is not None),
    ]
    missing = []
    for label, ok in checks:
        print(f"[{'OK' if ok else '  '}] {label}")
        if not ok:
            missing.append(label)

    if find_binary("diablinda") is None and find_binary("npx"):
        print("\n[i] Diablinda глобально не установлена, но доступна через npx; "
              "Skyfall сможет использовать email-fallback.")
    elif find_binary("diablinda") is None:
        print("\n[i] Diablinda недоступна. Skyfall будет работать с Holehe для email; "
              "если и Holehe отсутствует, email-поиск не будет работать.")

    if missing:
        print("\n[!] Не найдены: " + ", ".join(missing))
        print("    Перезапустите терминал после установки pipx/npm "
              "(PATH обновляется в новой сессии).")
    else:
        print("\n[OK] Все ключевые компоненты доступны в PATH.")
    print("\nГотово. Запуск Skyfall: python main.py или python app.py")


def main() -> int:
    print("=" * 60)
    print("Skyfall — интерактивный установщик")
    print("=" * 60)

    os_info = detect_os()
    print(f"ОС: {os_info['name']} ({os_info['family']})")
    print(f"Python: {sys.executable}")

    selected = print_menu()
    print("\nБудут выполнены пункты: " + ", ".join(str(i) for i in sorted(selected)))
    if not ask_yes_no("Начать установку?", default=True):
        print("Отменено.")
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
                print("[!] pipx недоступен — Sherlock/Maigret/Holehe пропущены.")

        if 3 in selected:
            install_diablinda(os_info)

        if 4 in selected:
            install_theharvester(os_info)

        if 5 in selected:
            install_ollama(os_info)
    except KeyboardInterrupt:
        print("\n[!] Установка прервана пользователем.")
    except Exception as exc:
        print(f"\n[ОШИБКА] Непредвиденная ошибка: {exc}")

    print_report(python_ok)
    if python and python != sys.executable:
        print(f"\n[i] Python-зависимости установлены в: {python}")
        print("    Активируйте окружение: source venv/bin/activate "
              "(Windows: venv\\Scripts\\activate)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
