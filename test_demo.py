# Password Strength Checker

A simple Python tool that analyzes how strong a password is and suggests improvements.
Built for the Lenovo LEAP NextGen Scholar Cyber Security Capstone Project.

## Problem
Many users are unaware of how to create strong passwords, making their accounts vulnerable to hacking.

## Features
- Scores a password from 0 to 100 with a strength label
- Checks length, uppercase, lowercase, numbers and special characters
- Detects common passwords, repeated characters and keyboard/number sequences
- Gives clear suggestions to improve the password
- Hides typed input and never stores or sends passwords

## How to run
1. Install Python 3.8 or higher
2. Run: `python password_checker.py`
3. Demo with sample passwords: `python test_demo.py`

## Technology
Python 3 (standard library only: re, getpass)

## Future scope
Web/mobile version, breached-password check, passphrase generator.
