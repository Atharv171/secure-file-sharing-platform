# 🔒 Secure File Sharing Platform

A Flask web application that lets authenticated users upload, encrypt, store, and securely download files — using envelope encryption, the same pattern used by real cloud storage providers like AWS S3 and Google Cloud Storage.

> Industrial Training 1 — Cybersecurity Internship, Codec Technologies

## Overview

Each uploaded file gets its own unique, randomly generated AES-256 encryption key. That file-specific key is then itself encrypted using a separate master key before being stored — meaning even if the database were compromised, an attacker would still need the master key to decrypt any individual file's key, and even then, each file must be decrypted separately with its own unique key.

## Features

- User registration and login with securely hashed passwords (PBKDF2-SHA256)
- Per-file AES-256-GCM encryption (authenticated encryption — detects tampering)
- Envelope encryption: each file key is itself encrypted with a master key
- Files are never stored in plaintext on disk
- Only the uploading user can see or download their own files
- Parameterized SQL queries throughout (no SQL injection risk)

## Security Architecture

1. **Upload:** A random AES-256 key is generated for the file. The file is encrypted with this key and saved to disk under a random filename (never the original name).
2. **Key wrapping:** The file's AES key is itself encrypted using a separate master key (envelope encryption), and only this encrypted version is stored in the database.
3. **Download:** The user's ownership is verified, the file's key is decrypted using the master key, and only then is the actual file decrypted and served.
4. **Storage separation:** The database stores metadata and encrypted keys; the filesystem stores encrypted file bytes. Neither alone reveals the original file.

## Tech Stack

- Python 3.9+, Flask
- SQLite (built into Python)
- `cryptography` library (AES-256-GCM)
- Werkzeug security utilities for password hashing

## Installation (macOS)

git clone https://github.com/Atharv171/secure-file-sharing-platform.git
cd secure-file-sharing-platform
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py

Then open http://127.0.0.1:5000 in your browser.

## Usage

1. Register an account at `/register`
2. Log in at `/login`
3. On the dashboard, upload any file — it is automatically encrypted before being saved
4. Click "Download" next to any file to retrieve and decrypt it

## Author

Atharv Pratap Singh
B.Tech CSE, Sikkim Manipal Institute of Technology
Cybersecurity Intern, Codec Technologies
