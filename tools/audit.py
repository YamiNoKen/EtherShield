"""EtherShield - point d'entree de l'audit (Person 1).

Pipeline : scanner -> checks -> fixer -> report.
Les modules absents sont ignores avec un warning.

Interface de checks.py (Person 2) :

    checks.manual_checks(source)          -> liste de findings

Interfaces supposees (a confirmer avec Person 3) :

    fixer.apply_fixes(path, findings)     -> resultat libre
    report.generate_report(path, findings)

Usage : python tools/audit.py <contrat.sol>
"""

import argparse
import importlib
import os
import sys

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)


def _warn(message):
    print(f"[audit] WARNING: {message}", file=sys.stderr)


def _load(name):
    """Importe un module du pipeline, ou retourne None."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as exc:
        if exc.name == name:
            _warn(f"{name}.py not found, step skipped.")
        else:
            _warn(f"{name}.py needs a missing module: {exc.name}")
    except Exception as exc:
        _warn(f"{name}.py could not be imported: {exc}")
    return None


def _call(module, function_name, *args):
    """Appelle module.function_name(*args). Retourne (succes, resultat)."""
    if module is None:
        return False, None
    function = getattr(module, function_name, None)
    if not callable(function):
        _warn(f"{module.__name__}.{function_name}() not found, step skipped.")
        return False, None
    try:
        return True, function(*args)
    except Exception as exc:
        _warn(f"{module.__name__}.{function_name}() failed: {exc!r}")
        return False, None


def _print_findings(path, findings):
    """Affichage de secours quand report.py n'est pas disponible."""
    print(f"\nAudit of {path}: {len(findings)} finding(s)")
    for f in findings:
        print(f"\n[{f.get('severity')}] {f.get('title')} ({f.get('swc')})")
        print(f"  Lines : {f.get('lines')}")
        print(f"  Issue : {f.get('desc')}")
        print(f"  Fix   : {f.get('fix')}")
        print(f"  Source: {f.get('source')}")


def audit(path):
    """Lance le pipeline et retourne un code de sortie."""
    scanner = _load("scanner")
    checks = _load("checks")
    fixer = _load("fixer")
    report = _load("report")

    scanned, findings = _call(scanner, "to_findings", path)
    findings = list(findings or [])

    # manual_checks attend le code source, pas le chemin
    with open(path, encoding="utf-8", errors="replace") as handle:
        source = handle.read()
    checked, extra = _call(checks, "manual_checks", source)
    for finding in extra or []:
        if finding not in findings:
            findings.append(finding)

    # Un echec ne doit jamais passer pour un contrat sans faille
    scan_failed = not scanned or getattr(scanner, "last_error", None) is not None
    checks_failed = not checked and os.path.isfile(os.path.join(TOOLS_DIR, "checks.py"))
    if scan_failed and not checked and not findings:
        _warn("AUDIT FAILED: no analysis could run. This is NOT a clean result.")
        return 1

    _call(fixer, "apply_fixes", path, findings)

    reported, _ = _call(report, "generate_report", path, findings)
    if not reported:
        _print_findings(path, findings)
    if scan_failed:
        _warn("AUDIT INCOMPLETE: the Slither scan failed.")
    if checks_failed:
        _warn("MANUAL CHECKS FAILED: checks.py could not run.")
    return 1 if scan_failed or checks_failed else 0


def main():
    parser = argparse.ArgumentParser(description="EtherShield smart contract audit")
    parser.add_argument("contract", help="path to a Solidity contract")
    args = parser.parse_args()

    if not os.path.isfile(args.contract):
        parser.error(f"contract not found: {args.contract}")
    return audit(args.contract)


if __name__ == "__main__":
    sys.exit(main())
