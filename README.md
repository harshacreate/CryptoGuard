CryptoGuard
===========

CryptoGuard is a local app for checking password strength and encrypting files. It shows how repeated words and predictable patterns affect a password estimate.

I built CryptoGuard for Design Project I in my cybersecurity degree at Hindustan Institute of Technology and Science.

What it does
------------

- Explains password strength estimates and generates passwords or passphrases.
- Encrypts files with AES-256-GCM and checks for changes before decryption.
- Compares the time different password storage methods take on your computer.

[Watch the demo](demo/cryptoguard-demo.gif) · [View the workbench](docs/screenshots/01-hero.png)

Run locally
-----------

Install Docker with Docker Compose. From the project folder, run this command.

    docker compose up -d --build

Open [CryptoGuard](http://127.0.0.1:8101). Use a sample password and a disposable file. Keep your original file and avoid entering any password you use elsewhere.

To stop the services, run this command.

    docker compose down

Tests
-----

On macOS or Linux, run these commands from the project folder with Python 3.12.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m pytest -q

The tests check that a file survives encryption and decryption and that changes to an encrypted file are detected. The password estimates are approximate.

[File format](docs/CGUARD_FORMAT.md) · [Benchmark results](docs/ARGON2ID_BENCHMARK.md) · [Evaluation guide](docs/evaluation-guide.md) · [Security notes](SECURITY.md) · [Project overview](PROJECT_OVERVIEW.md)
