"""EtherShield - scanner Slither (Person 1).

Format partage des findings (ne pas renommer les cles) :

    {
        "title": "Authorization through tx.origin",
        "severity": "High",            # Critical / High / Medium / Low / Info
        "swc": "SWC-115",
        "lines": "18",
        "desc": "Short plain-language description.",
        "fix": "What to change.",
        "source": "Slither"            # ou "Manual review (heuristic)"
    }

Interface optionnelle attendue dans checks.py (a confirmer avec Person 2) :

    DETECTORS = {
        "tx-origin": {"title": ..., "severity": ..., "swc": ..., "desc": ..., "fix": ...},
    }

Usage : python tools/scanner.py <contrat.sol>
"""

import json
import os
import re
import shutil
import subprocess
import sys

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
TIMEOUT_SECONDS = 180

# Impact Slither -> severite du format partage
_IMPACTS = {
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Info",
    "Optimization": "Info",
}


def _entry(title, severity, swc, desc, fix):
    return {"title": title, "severity": severity, "swc": swc, "desc": desc, "fix": fix}


# Utilise quand checks.py est absent ou ne connait pas le detecteur
FALLBACK_DETECTORS = {
    "tx-origin": _entry(
        "Authorization through tx.origin", "High", "SWC-115",
        "A malicious contract can act on behalf of the owner who calls it.",
        "Use msg.sender instead of tx.origin for authorization.",
    ),
    "reentrancy-eth": _entry(
        "Reentrancy", "High", "SWC-107",
        "An external call can re-enter before the state is updated.",
        "Apply Checks-Effects-Interactions or use ReentrancyGuard.",
    ),
    "arbitrary-send-eth": _entry(
        "Ether sent to an arbitrary address", "High", "SWC-105",
        "A function may let an unauthorized caller move Ether.",
        "Restrict who can call it and validate the recipient.",
    ),
    "low-level-calls": _entry(
        "Low-level call", "Info", "N/A",
        "A low-level call is used; errors must be handled manually.",
        "Check the return value and consider reentrancy.",
    ),
    "solc-version": _entry(
        "Compiler version constraint", "Info", "SWC-102",
        "The allowed compiler versions may contain known bugs.",
        "Use a recent, fixed compiler version.",
    ),
}


# Raison du dernier echec de run_slither (None si l'analyse a reussi)
last_error = None


def _fail(message):
    """Memorise l'echec, affiche un warning et retourne une liste vide."""
    global last_error
    last_error = message
    _warn(message)
    return []


def _warn(message):
    print(f"[scanner] WARNING: {message}", file=sys.stderr)


def _format_lines(numbers):
    """[18] -> "18", [17, 18, 19, 23] -> "17-19, 23"."""
    ranges = []
    for n in sorted(set(numbers)):
        if ranges and n == ranges[-1][1] + 1:
            ranges[-1][1] = n
        else:
            ranges.append([n, n])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in ranges)


def _extract_lines(result):
    """Lignes les plus precises : les instructions ('node'), sinon le 1er element."""
    elements = result.get("elements") or []
    targets = [e for e in elements if e.get("type") == "node"] or elements[:1]
    numbers = []
    for element in targets:
        numbers.extend((element.get("source_mapping") or {}).get("lines") or [])
    return _format_lines(numbers)


def _read_source(path):
    """Code du contrat sans les commentaires ("" si illisible, ex: dossier)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            source = handle.read()
    except OSError:
        return ""
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


def _pinned_version(source):
    """"0.8.24" pour un pragma exact, None pour ^, >= ou une plage."""
    match = re.search(r"pragma\s+solidity\s+=?\s*(\d+\.\d+\.\d+)\s*;", source)
    return match.group(1) if match else None


def _openzeppelin_root(path):
    """Remonte depuis le contrat jusqu'au dossier qui contient OpenZeppelin."""
    folder = os.path.dirname(os.path.abspath(path))
    while True:
        if os.path.isdir(os.path.join(folder, "lib", "openzeppelin-contracts", "contracts")):
            return folder
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent


def _parse_json(text):
    """Trouve le JSON de Slither, meme entoure de warnings. None si absent."""
    decoder = json.JSONDecoder()
    start = text.find("{")
    while start != -1:
        try:
            value, _ = decoder.raw_decode(text, start)
        except json.JSONDecodeError:
            pass
        else:
            if isinstance(value, dict) and "success" in value:
                return value
        start = text.find("{", start + 1)
    return None


def _execute(command, cwd, env):
    return subprocess.run(
        command, cwd=cwd, env=env, capture_output=True,
        encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS,
    )


def _diagnose(process, command, cwd, env, version):
    """Construit un message d'erreur lisible apres un echec de Slither."""
    output = (process.stderr.strip() or process.stdout.strip())
    if not output:
        # Avec --json -, Slither peut echouer sans rien ecrire : on relance sans.
        try:
            retry = _execute(command[:2] + command[4:], cwd, env)
            output = (retry.stderr.strip() or retry.stdout.strip())
        except (OSError, subprocess.TimeoutExpired) as exc:
            output = str(exc)
    message = f"Slither failed (exit code {process.returncode}).\n{output[-1500:]}"
    if version:
        message += (f"\nHint: this contract needs solc {version}. "
                    f"Run: solc-select install {version}")
    return message


def run_slither(path, impacts=None):
    """Execute `slither <path> --json -` et retourne [(detector, lines), ...].

    Retourne [] avec un warning si Slither est absent ou echoue.
    Si un dict `impacts` est fourni, il recoit {detector: impact Slither}.
    La version exacte du pragma est transmise a solc-select via SOLC_VERSION.
    """
    global last_error
    last_error = None

    if not os.path.exists(path):
        return _fail(f"path not found: {path}")

    executable = shutil.which("slither")
    if executable is None:
        return _fail("Slither is not installed or not in PATH (pip install slither-analyzer).")

    source = _read_source(path)
    env = dict(os.environ, PYTHONUTF8="1")  # evite les erreurs d'encodage sous Windows
    version = _pinned_version(source)
    if version:
        env.setdefault("SOLC_VERSION", version)  # un choix manuel reste prioritaire

    command = [executable, path, "--json", "-"]
    cwd = None
    root = _openzeppelin_root(path) if "@openzeppelin/" in source else None
    if root:
        cwd = root
        command[1] = os.path.relpath(path, root)
        command += ["--solc-remaps",
                    "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/"]

    try:
        process = _execute(command, cwd, env)
    except subprocess.TimeoutExpired:
        return _fail(f"Slither timed out after {TIMEOUT_SECONDS} seconds.")
    except OSError as exc:
        return _fail(f"could not run Slither: {exc}")

    # Code de retour non nul = normal quand il y a des findings : le JSON decide.
    data = _parse_json(process.stdout)
    if data is None:
        return _fail(_diagnose(process, command, cwd, env, version))
    if not data.get("success"):
        return _fail(f"Slither failed: {data.get('error')}")

    pairs = []
    for result in (data.get("results") or {}).get("detectors") or []:
        pair = (result.get("check", "unknown"), _extract_lines(result))
        if impacts is not None:
            impacts[pair[0]] = result.get("impact")
        if pair not in pairs:
            pairs.append(pair)
    return pairs


def _load_check_definitions():
    """Retourne checks.DETECTORS si disponible, sinon {}."""
    try:
        try:
            from tools import checks  # import en tant que package
        except ImportError:
            import checks  # lancement direct du script
    except ModuleNotFoundError as exc:
        if exc.name != "checks":
            _warn(f"checks.py could not be imported: {exc}")
        return {}
    except Exception as exc:  # un bug dans checks.py ne doit pas bloquer le scan
        _warn(f"checks.py could not be imported: {exc}")
        return {}
    definitions = getattr(checks, "DETECTORS", {})
    return definitions if isinstance(definitions, dict) else {}


def to_findings(path):
    """Convertit les resultats Slither en findings au format partage."""
    impacts = {}
    pairs = run_slither(path, impacts)
    definitions = _load_check_definitions()

    findings = []
    for detector, lines in pairs:
        info = _entry(
            f"Slither: {detector}",
            _IMPACTS.get(impacts.get(detector), "Info"),
            "N/A",
            f"Reported by the Slither detector '{detector}'.",
            "Review this code manually.",
        )
        info.update(FALLBACK_DETECTORS.get(detector, {}))
        info.update(definitions.get(detector, {}))
        severity = info["severity"] if info["severity"] in SEVERITIES else "Info"

        findings.append({
            "title": info["title"],
            "severity": severity,
            "swc": info["swc"],
            "lines": lines,
            "desc": info["desc"],
            "fix": info["fix"],
            "source": "Slither",
        })

    findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    return findings


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python tools/scanner.py <contract.sol>")
    print(json.dumps(to_findings(sys.argv[1]), indent=2))
    sys.exit(1 if last_error else 0)
