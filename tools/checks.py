"""
Two jobs:
1. DETECTORS: for each Slither detector, the title, severity, SWC ID and fix note.
   scanner.py reads this dict and merges it into its findings.
   
2. manual_checks(source): heuristic checks for bugs Slither does not report.
   Every result is a candidate for human review, not a confirmed bug.

Each finding uses the shared format described in scanner.py.
Usage: python3 tools/checks.py <contract.sol>
"""

import re
import sys

SOURCE = "Manual review (heuristic)"

# Slither detector name -> title, severity, SWC ID, description, fix note.
DETECTORS = {
    "tx-origin": {
        "title": "Authorization through tx.origin",
        "severity": "High",
        "swc": "SWC-115",
        "desc": "The check uses tx.origin, the account that started the transaction, "
                "so a malicious contract in the middle can pass it.",
        "fix": "Replace tx.origin with msg.sender in the check.",
    },
    "reentrancy-eth": {
        "title": "Reentrancy through ETH transfer",
        "severity": "High",
        "swc": "SWC-107",
        "desc": "ETH is sent before the state is updated, so the receiver can call back in.",
        "fix": "Update state before the external call (Checks-Effects-Interactions), "
               "or use ReentrancyGuard.",
    },
    "arbitrary-send-eth": {
        "title": "ETH sent to a changeable address (candidate)",
        "severity": "Medium",
        "swc": "SWC-105",
        "desc": "Slither reports ETH sent to an address that can be changed. This is a pattern "
                "to review, not a confirmed bug: check who can change the address, and whether "
                "the destination can be the attacker.",
        "fix": "Restrict who can change the destination.",
    },
    "ecrecover": {
        "title": "ecrecover without malleability check",
        "severity": "Low",
        "swc": "SWC-117",
        "desc": "ecrecover accepts more than one valid form of the same signature.",
        "fix": "Use OpenZeppelin ECDSA.recover, which rejects malleable signatures.",
    },
    "low-level-calls": {
        "title": "Low-level call",
        "severity": "Info",
        "swc": "N/A",
        "desc": "A low-level call is used. This is normal in the lab and not a vulnerability on its own.",
        "fix": "Check the return value, and update state before the call.",
    },
    "immutable-states": {
        "title": "State variable could be immutable",
        "severity": "Info",
        "swc": "N/A",
        "desc": "The variable is only set in the constructor. This is a style note, not a bug.",
        "fix": "Declare it immutable.",
    },
    "solc-version": {
        "title": "Compiler version constraint",
        "severity": "Info",
        "swc": "SWC-102",
        "desc": "The allowed compiler versions may contain known bugs.",
        "fix": "Pin a recent, fixed compiler version.",
    },
}

# Function names that usually change a privileged setting.
ADMIN_NAME = re.compile(  # matches names starting with set, change, update, ... or containing withdrawAll
    r"^(set|change|update|grant|revoke|transfer|mint|pause)|withdrawAll", re.IGNORECASE
)
# A check on the caller: require(... msg.sender ...) or an if on the caller.
CALLER_CHECK = re.compile(  # finds require or if that mentions msg.sender or tx.origin
    r"(require|if)\s*\([^;]*\b(msg\.sender|tx\.origin)\b"
)
# An ETH transfer whose success flag is then checked with require(ok, ...).
FAILED_CALL = re.compile(  # finds: (bool ok, ) = something.call{value...
    r"\(bool\s+(\w+)\s*,\s*\)\s*=\s*([\w.\[\]]+)\.call\{value"
)


def _line_of(source, position):
    """Convert a character position in the source into a 1-based line number."""
    return source[:position].count("\n") + 1  # count the newlines before the position, then add 1


def _finding(title, severity, swc, lines, desc, fix):
    """Build one finding in the shared format. Every manual check uses this."""
    return {
        "title": title,
        "severity": severity,
        "swc": swc,
        "lines": str(lines),  # the scanner expects text, not a number
        "desc": desc,
        "fix": fix,
        "source": SOURCE,  # marks this as a manual result, not a Slither result
    }


def _function_blocks(source):
    """Yield (name, header, body, line) for each function in the source.

    The header is the text between the parameter list and the opening brace,
    so it holds modifiers such as external, view or onlyOwner. The body is the
    text inside the braces. Braces are counted to find the closing brace, so a
    brace inside a comment or string can confuse the result.
    """
    for m in re.finditer(r"function\s+(\w+)\s*\([^)]*\)([^{;]*)\{", source):  # each function header
        depth, i = 1, m.end()  # depth 1: we are already inside the opening brace
        while i < len(source) and depth:  # walk forward until the matching closing brace
            if source[i] == "{":
                depth += 1  # a nested block, such as an if
            elif source[i] == "}":
                depth -= 1  # one block closed
            i += 1
        yield m.group(1), m.group(2), source[m.end():i - 1], _line_of(source, m.start())


def _missing_access_control(source):
    """Flag admin-style functions that have no caller check.

    A function is reported only if all of these hold:
    - it can be called from outside (external or public),
    - it can change state (not view or pure),
    - its name suggests an admin action (setX, changeX, withdrawAll, ...),
    - it has no onlyX modifier and no require or if on msg.sender or tx.origin.
    """
    findings = []
    for name, header, body, line in _function_blocks(source):
        if not re.search(r"\b(external|public)\b", header):
            continue  # internal or private: not callable from outside
        if re.search(r"\b(view|pure)\b", header):
            continue  # cannot change state
        if not ADMIN_NAME.search(name):
            continue  # the name does not suggest a privileged action
        if re.search(r"\bonly\w*", header) or CALLER_CHECK.search(body):
            continue  # a modifier or a caller check is present, so it is protected
        findings.append(_finding(
            f"Possible missing access control in {name}()", "High", "SWC-284", line,
            f"{name}() looks like an admin action, but no caller check was found.",
            "Add an owner or role check (onlyOwner or onlyRole) before the state change.",
        ))
    return findings


def _failed_call_dos(source):
    """Flag ETH transfers whose failure makes the whole function revert.

    The pattern is: send ETH with .call, store the success flag, then check that
    flag with require. If the receiver refuses ETH, the require reverts the whole
    function, which is the denial-of-service setup.

    Transfers to owner or msg.sender are skipped: a refusal there only affects
    the owner or the caller, not other users.
    """
    findings = []
    for m in FAILED_CALL.finditer(source):  # every ETH transfer that stores its success flag
        ok_name, target = m.group(1), m.group(2)  # ok_name is the flag, target is the receiver
        if target in ("owner", "msg.sender"):
            continue  # paying the owner, or the caller, cannot block other users
        window = source[m.end():m.end() + 200]  # look at the next 200 characters for the check
        if not re.search(rf"require\(\s*{ok_name}\b", window):
            continue  # the flag is not checked with require, so it cannot revert
        findings.append(_finding(
            f"Possible denial of service through a failing call to {target}",
            "Medium", "SWC-113", _line_of(source, m.start()),
            f"The ETH transfer to {target} is checked with require. If the receiver refuses "
            "ETH, the whole function reverts. Check whether a third party can choose the receiver.",
            "Use pull payments: record the amount and let the receiver withdraw it.",
        ))
    return findings


def _secret_in_calldata(source):
    """Flag a secret answer sent as plain text and checked against a hash.

    If the answer is a string parameter and the contract hashes it to compare it
    with a stored value, the answer is visible in the mempool before the
    transaction is mined. Anyone can copy it and send it with a higher gas price.
    """
    if not re.search(r"string\s+calldata\s+\w+", source):
        return []  # the input is not a string sent in calldata, so no plain-text answer
    m = re.search(r"keccak256\(bytes\(\w+\)\)", source)  # find the hash of that string
    if not m:
        return []  # the input is not hashed, so there is no secret to compare
    return [_finding(
        "Possible front-running of a secret answer", "High", "SWC-114",
        _line_of(source, m.start()),
        "The answer is passed as plain text in the transaction. It is visible in the mempool "
        "before the transaction is mined, so a bot can copy it and pay a higher gas price.",
        "Use commit-reveal: submit a hash of the answer first, then reveal it in a later block.",
    )]


def manual_checks(source):
    """Run every manual check on one contract and return all findings.

    The result is a list in the shared format. Each entry is a candidate for a
    person to review, not a confirmed bug.
    """
    return (_missing_access_control(source)  # check 1: admin functions with no caller check
            + _failed_call_dos(source)  # check 2: refund-style calls that can block everyone
            + _secret_in_calldata(source))  # check 3: answers visible in the mempool


if __name__ == "__main__":
    # Command-line use: print one line per manual finding for a contract file.
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 tools/checks.py <contract.sol>")  # stop with a usage message
    with open(sys.argv[1], encoding="utf-8") as fh:  # read the whole file as text
        for f in manual_checks(fh.read()):
            print(f"{f['severity']:<7} line {f['lines']:<4} {f['title']}")  # one line per finding