import math
import string
from dataclasses import dataclass

ONLINE_GUESSES_PER_HOUR = 100 #used to identify how long it would take from phishing
OFFLINE_FAST_GUESSES_PER_SEC = 1_000_000_000  #used to identify how long it would take from brute force
OFFLINE_MASSIVE_GUESSES_PER_SEC = 1_000_000_000_000  #similar to fast guesses but it's when you have a stronger rig

def selection(choice):
    COMMON_PATTERNS = []
    if choice == 1:
        path = "rockyou.txt"
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                word = line.rstrip("\r\n")
                if not word:
                    continue
                COMMON_PATTERNS.append(word)
    elif choice == 2:
        COMMON_PATTERNS = ["password", "letmein", "welcome", "qwerty", "asdf", "admin", "12345", "123456", "1234567", "12345678", "123456789", "111111", "000000"]
    return COMMON_PATTERNS


@dataclass
class AuditResult:
    length: int
    charset_size: int
    entropy_bits: float
    space_size: int
    expected_guesses: float
    est_online_seconds: float
    est_offline_fast_seconds: float
    est_offline_massive_seconds: float
    notes: list

def human_time(seconds: float) -> str:
    if seconds < 1:
        return "< 1s"
    units = [
        ("year", 365*24*3600),
        ("day", 24*3600),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1),
    ]
    parts = []
    for name, unit in units:
        if seconds >= unit:
            qty = int(seconds // unit)
            seconds -= qty * unit
            parts.append(f"{qty} {name}{'' if qty == 1 else 's'}")
        if len(parts) >= 2:
            break
    return " ".join(parts) if parts else "< 1s"

def estimate_charset_size(pw: str) -> int:
    has_lower = any(c.islower() for c in pw)
    has_upper = any(c.isupper() for c in pw)
    has_digit = any(c.isdigit() for c in pw)
    has_symbol = any(c in string.punctuation for c in pw)
    has_space  = any(c.isspace() for c in pw)
    size = 0
    if has_lower:  size += 26 #26 letters
    if has_upper:  size += 26 # 26 letters
    if has_digit:  size += 10 # 10 digits
    if has_symbol: size += len(string.punctuation) #there's about 32 symbols
    if has_space:  size += 1
    return size or 26

def estimate_penalties(pw: str, COMMON_PATTERNS) -> tuple[float, list]:
    notes = []
    penalty = 1.0
    lcpw = pw.lower()
    for pat in COMMON_PATTERNS:
        if pat in lcpw:
            notes.append(f"Contains common pattern/word: '{pat}'")
            penalty *= 1/1000
            break
    for seq in ["123", "234", "345", "456", "qwerty", "asdf"]:
        if seq in lcpw:
            notes.append(f"Contains sequence: '{seq}'")
            penalty *= 1/100
            break
    if len(set(pw)) <= max(1, len(pw)//2):
        notes.append("Low variety of unique characters")
        penalty *= 1/10
    for y in [str(y) for y in range(1990, 2031)]:
        if y in pw:
            notes.append(f"Contains year: {y}")
            penalty *= 1/50
            break
    return max(penalty, 1e-12), notes

@dataclass
class AuditResult:
    length: int #Length of password
    charset_size: int
    entropy_bits: float
    space_size: int
    expected_guesses: float
    est_online_seconds: float
    est_offline_fast_seconds: float
    est_offline_massive_seconds: float
    notes: list

def audit_password(pw: str, COMMON_PATTERNS) -> AuditResult:
    L = len(pw)
    A = estimate_charset_size(pw)
    space = A ** L if L > 0 else 0
    penalty, notes = estimate_penalties(pw, COMMON_PATTERNS)
    effective_space = max(1, int(space * penalty))
    expected = effective_space / 2.0
    online_sec = expected / max(1, ONLINE_GUESSES_PER_HOUR/3600)
    offline_fast_sec = expected / OFFLINE_FAST_GUESSES_PER_SEC
    offline_massive_sec = expected / OFFLINE_MASSIVE_GUESSES_PER_SEC
    entropy_bits = math.log2(space) + math.log2(penalty) if space > 0 else 0.0
    return AuditResult(
        length=L,
        charset_size=A,
        entropy_bits=max(0.0, entropy_bits),
        space_size=effective_space,
        expected_guesses=expected,
        est_online_seconds=online_sec,
        est_offline_fast_seconds=offline_fast_sec,
        est_offline_massive_seconds=offline_massive_sec,
        notes=notes,
    )

def summarize(result: AuditResult) -> str:
    lines = []
    lines.append("=== Password Strength Audit (Estimate) ===\n")
    lines.append(f"Length: {result.length}\n")
    lines.append(f"Estimated charset size: {result.charset_size}\n")
    lines.append(f"Approx entropy: {result.entropy_bits:.1f} bits\n")
    lines.append("")
    lines.append("Estimated time to crack (expected time, not worst-case):\n")
    lines.append(f"  - Online throttled (login forms): {human_time(result.est_online_seconds)}\n")
    lines.append(f"  - Offline fast (single GPU):       {human_time(result.est_offline_fast_seconds)}\n")
    lines.append(f"  - Offline massive (big rigs):      {human_time(result.est_offline_massive_seconds)}\n")
    if result.notes:
        lines.append("Notes:")
        for n in result.notes:
            lines.append(f"  • {n}")
    lines.append("")
    lines.append("Tip: Use at least 3 random words or 14–16+ random chars; avoid names, years, and keyboard sequences.")
    return "\n".join(lines)

def main():
    while True:
        print("=========== Password Strength Audit (Estimate) ===========")
        print("                 Select a mode of simulation:             ")
        print("1.stolen database filled with passwords")
        print("2.list of passwords from a previous passwords")
        while True:
            try:
                choice = int(input("Enter your choice: "))
                if choice in [1, 2]:
                    try:
                        pw = input("Enter a password to audit (input is visible): ")
                    except KeyboardInterrupt:
                        print("\\nCanceled.")
                        return
                    break
                else:
                    print("Invalid choice. Please enter 1 or 2.")
            except ValueError:
                print("Invalid input. Please enter a number.")
        commonpass = selection(choice)
        res = audit_password(pw, commonpass)
        print(summarize(res))
        choice = input("Would you like to check another password?")
        if choice.upper() == "Y":
            continue
        if choice.upper() == "N":
            break

if __name__ == "__main__":
    main()
