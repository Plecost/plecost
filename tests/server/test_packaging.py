import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_wheel_ships_server_license() -> None:
    out = Path(tempfile.mkdtemp(prefix="plecost-wheel-"))
    try:
        subprocess.run(
            ["uv", "build", "--wheel", "-o", str(out)], cwd=ROOT, check=True, capture_output=True
        )
        (wheel,) = out.glob("plecost-*.whl")
        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            assert "plecost/server/LICENSE" in names
            meta = next(n for n in names if n.endswith("METADATA"))
            text = zf.read(meta).decode()
        assert "LicenseRef-Plecost-Server-1.1" in text
        assert "Provides-Extra: server" in text
    finally:
        shutil.rmtree(out, ignore_errors=True)


def test_script_and_extra_declared() -> None:
    text = (ROOT / "pyproject.toml").read_text()
    assert 'plecost-server = "plecost.server.cli:main"' in text
    assert 'server = ["fastapi>=0.120", "uvicorn>=0.37", "streaq>=8,<9"]' in text


MISSING_EXTRA = 'plecost was installed without the server feature: pip install "plecost[server]"\n'


def test_wheel_installed_without_extras_prints_the_message_and_exits_2() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="plecost-noextra-"))
    try:
        subprocess.run(["uv", "build", "--wheel", "-o", str(tmp / "dist")], cwd=ROOT, check=True, capture_output=True)
        (wheel,) = (tmp / "dist").glob("plecost-*.whl")
        venv = tmp / "venv"
        subprocess.run(["uv", "venv", "--python", "3.12", str(venv)], check=True, capture_output=True)
        subprocess.run(
            ["uv", "pip", "install", "--python", str(venv / "bin" / "python"), str(wheel)],
            check=True, capture_output=True, timeout=600,
        )  # fmt: skip
        for args in (["--help"], ["api"]):
            res = subprocess.run(
                [str(venv / "bin" / "plecost-server"), *args], check=False, capture_output=True, text=True, timeout=60
            )
            assert (res.returncode, res.stderr) == (2, MISSING_EXTRA), (args, res.stdout)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
