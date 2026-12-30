"""
scanner_cli.py
---------------
Dipanggil oleh hook `pre-push`. Mengambil file-file yang akan di-push
(diff antara local branch dan remote, atau staged files), mengirimkannya
ke API server (/api/v1/scan), lalu menampilkan hasilnya.

Exit code:
  0 -> SAFE, push boleh lanjut
  1 -> SENSITIVE terdeteksi, push diblokir

Pemakaian manual (debug):
    python client/scanner_cli.py file1.py file2.env
"""

from __future__ import annotations

import subprocess
import sys

import requests

API_URL = "http://localhost:8000/api/v1/scan"
REQUEST_TIMEOUT = 360  # perlu longgar karena server bisa manggil LLM lokal (Ollama) per baris temuan


EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # git "empty tree" magic hash


def _files_changed_between(remote_sha: str, local_sha: str) -> list[str]:
    """Daftar file yang berbeda antara remote_sha dan local_sha."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", remote_sha, local_sha],
            capture_output=True, text=True, check=True,
        )
        return [f for f in result.stdout.splitlines() if f.strip()]
    except subprocess.CalledProcessError:
        return []


def get_files_from_pre_push_stdin() -> list[str]:
    """Git pre-push hook menerima baris via stdin dengan format:
        <local ref> <local sha> <remote ref> <remote sha>
    untuk tiap branch yang di-push. Ini cara resmi/robust untuk tahu
    file apa saja yang berubah di commit-commit yang MAU di-push,
    tanpa bergantung pada staging area (yang sudah kosong saat
    pre-push jalan, karena commit sudah selesai)."""
    all_files: set[str] = set()
    for line in sys.stdin:
        parts = line.split()
        if len(parts) != 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = parts
        if local_sha == "0" * 40:
            continue  # branch dihapus, tidak ada yang perlu discan
        base = remote_sha if remote_sha != "0" * 40 else EMPTY_TREE_SHA
        all_files.update(_files_changed_between(base, local_sha))
    return sorted(all_files)


def get_staged_files() -> list[str]:
    """Fallback untuk pemakaian manual (bukan dari hook): scan apa yang
    sedang staged (`git add`), berguna buat cek cepat sebelum commit."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only"],
            capture_output=True, text=True, check=True,
        )
        return [f for f in result.stdout.splitlines() if f.strip()]
    except subprocess.CalledProcessError:
        return []


def read_files(filenames: list[str]) -> list[dict]:
    payload = []
    for fname in filenames:
        try:
            with open(fname, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            payload.append({"filename": fname, "content": content})
        except (FileNotFoundError, IsADirectoryError):
            continue  # file terhapus/dir, skip
    return payload


def scan_files(file_payload: list[dict]) -> dict:
    resp = requests.post(API_URL, json={"files": file_payload}, timeout=REQUEST_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def print_findings(result: dict):
    print("\n==============================================")
    print(" DETEKSI DATA SENSITIF - PUSH DIBLOKIR")
    print("==============================================")
    for finding in result.get("findings", []):
        print(f"\nFile : {finding['filename']}:{finding['line_number']}")
        print(f"Baris: {finding['line_text'].strip()}")
        if finding.get("suggestion"):
            print(f"Saran: {finding['suggestion']}")
    print("\nPerbaiki baris di atas (pindahkan ke .env / secret manager), lalu push ulang.")
    print("==============================================\n")


def main():
    if len(sys.argv) > 1:
        # Pemakaian manual: python scanner_cli.py file1.py file2.env
        filenames = sys.argv[1:]
    elif not sys.stdin.isatty():
        # Dipanggil dari hook pre-push: Git mengirim info lewat stdin.
        filenames = get_files_from_pre_push_stdin()
    else:
        # Dipanggil manual tanpa argumen: fallback ke staged files.
        filenames = get_staged_files()

    if not filenames:
        print("[scanner_cli] Tidak ada file untuk discan, lanjutkan push.")
        sys.exit(0)

    file_payload = read_files(filenames)
    if not file_payload:
        print("[scanner_cli] Tidak ada file yang bisa dibaca, lanjutkan push.")
        sys.exit(0)

    try:
        result = scan_files(file_payload)
    except requests.exceptions.RequestException as e:
        # Server scan API tidak bisa dihubungi. Kebijakan: jangan blok push,
        # tapi beri peringatan jelas ke user (fail-open agar tidak mengganggu
        # workflow kalau API down; bisa diubah ke fail-closed sesuai kebijakan).
        print(f"[scanner_cli][WARNING] Tidak bisa menghubungi API scan ({API_URL}): {e}")
        print("[scanner_cli][WARNING] Push dilanjutkan tanpa pengecekan otomatis.")
        sys.exit(0)

    if result.get("verdict") == "SENSITIVE":
        print_findings(result)
        sys.exit(1)

    print("[scanner_cli] Tidak ada data sensitif terdeteksi. Push dilanjutkan.")
    sys.exit(0)


if __name__ == "__main__":
    main()