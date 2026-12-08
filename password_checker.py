"""Password Strength Checker - Cyber Security Capstone Project.
Analyzes a password and suggests ways to make it stronger.
Run:  python password_checker.py
"""
import getpass
import re

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "qwerty", "abc123", "password1",
    "111111", "iloveyou", "admin", "welcome", "letmein", "monkey",
    "dragon", "football", "123456789", "qwerty123", "admin123",
}
SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl"]


def has_sequence(pw, length=4):
    """Return True if the password has a run like 'abcd', '1234' or 'qwer'."""
    low = pw.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - length + 1):
            chunk = seq[i:i + length]
            if chunk in low or chunk[::-1] in low:
                return True
    return False


def check_password(pw):
    """Return (score 0-100, label, list_of_suggestions)."""
    score, tips = 0, []

    # Length
    if len(pw) >= 16:
        score += 35
    elif len(pw) >= 12:
        score += 28
    elif len(pw) >= 8:
        score += 15
    else:
        tips.append("Use at least 12 characters (16+ is even better).")
    if 8 <= len(pw) < 12:
        tips.append("Make it longer: 12 or more characters.")

    # Character variety
    checks = [
        (r"[a-z]", "Add lowercase letters."),
        (r"[A-Z]", "Add uppercase letters."),
        (r"\d", "Add numbers."),
        (r"[^A-Za-z0-9]", "Add special characters like ! @ # $ %."),
    ]
    for pattern, tip in checks:
        if re.search(pattern, pw):
            score += 12
        else:
            tips.append(tip)

    # Variety bonus
    if len(set(pw)) >= 10:
        score += 17

    # Penalties
    if pw.lower() in COMMON_PASSWORDS:
        score = min(score, 10)
        tips.append("This is a very common password. Attackers try it first!")
    if re.search(r"(.)\1{2,}", pw):
        score -= 10
        tips.append("Avoid repeated characters like 'aaa' or '111'.")
    if has_sequence(pw):
        score -= 10
        tips.append("Avoid sequences like 'abcd', '1234' or 'qwer'.")

    score = max(0, min(100, score))
    if score < 30:
        label = "Very Weak"
    elif score < 50:
        label = "Weak"
    elif score < 70:
        label = "Medium"
    elif score < 85:
        label = "Strong"
    else:
        label = "Very Strong"
    return score, label, tips


def main():
    print("=== Password Strength Checker ===")
    print("(Your password is hidden as you type and is never saved.)\n")
    while True:
        pw = getpass.getpass("Enter a password (or press Enter to quit): ")
        if not pw:
            print("Goodbye! Stay safe online.")
            break
        score, label, tips = check_password(pw)
        bar = "#" * (score // 5) + "-" * (20 - score // 5)
        print(f"\nStrength: [{bar}] {score}/100 - {label}")
        if tips:
            print("Suggestions:")
            for t in tips:
                print(f"  - {t}")
        else:
            print("Great password! No suggestions.")
        print()


if __name__ == "__main__":
    main()
